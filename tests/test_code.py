from __future__ import annotations

import os
import re
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from cryptoscan.cli import EXIT_ERROR, EXIT_FINDINGS, EXIT_OK, main
from cryptoscan.code import scan_code
from cryptoscan.code.rules import load_rules, role_for
from cryptoscan.models import EndpointResult, Observation, Role, Severity
from cryptoscan.store import Status, Store


def write(root: Path, name: str, text: str) -> None:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def find(result: EndpointResult, file: str, name: str) -> Observation:
    for obs in result.observations:
        if obs.context == file and obs.name == name:
            return obs
    raise AssertionError(f"{name!r} not found in {file}: {[o.key for o in result.observations]}")


def names(result: EndpointResult) -> set[str]:
    return {o.name for o in result.observations}


def test_rules_load_and_every_fixed_rule_is_complete() -> None:
    rules = load_rules()
    assert len(rules.rules) > 50 and len({r.id for r in rules.rules}) == len(rules.rules)
    for rule in rules.rules:
        assert ("alg" in rule.pattern.groupindex) == bool(rule.use)


@pytest.mark.parametrize(
    ("captured", "use", "role", "severity"),
    [
        ("RSA", "keygen", Role.PUBLIC_KEY, "medium"),
        ("RSA/ECB/OAEPWithSHA-256AndMGF1Padding", "cipher", Role.KEY_EXCHANGE, "high"),
        ("SHA256withRSA", "signature", Role.AUTHENTICATION, "medium"),
        ("ECDH", "key_agreement", Role.KEY_EXCHANGE, "high"),
        ("X25519", "auto", Role.KEY_EXCHANGE, "high"),
        ("RS256", "signature", Role.AUTHENTICATION, "medium"),
        ("ed25519", "signature", Role.AUTHENTICATION, "medium"),
        ("AES/ECB/PKCS5Padding", "cipher", Role.ENCRYPTION, "low"),
        ("DESede/CBC/PKCS5Padding", "cipher", Role.ENCRYPTION, "low"),
        ("des-cbc", "cipher", Role.ENCRYPTION, "high"),
        ("rc4", "cipher", Role.ENCRYPTION, "high"),
        ("aes-128-gcm", "cipher", Role.ENCRYPTION, "info"),
        ("aes-256-gcm", "cipher", Role.ENCRYPTION, "none"),
        ("AES/GCM/NoPadding", "cipher", Role.ENCRYPTION, "none"),
        ("MD5", "digest", Role.INTEGRITY, "low"),
        ("SHA-1", "digest", Role.INTEGRITY, "low"),
        ("SHA-256", "digest", Role.INTEGRITY, "none"),
        ("sha512", "digest", Role.INTEGRITY, "none"),
        ("HmacSHA256", "mac", Role.INTEGRITY, "none"),
        ("HS256", "signature", Role.INTEGRITY, "none"),
        ("ML-KEM-768", "keygen", Role.KEY_EXCHANGE, "none"),
        ("ML-DSA-65", "signature", Role.AUTHENTICATION, "none"),
        ("TLSv1.3", "protocol", Role.PROTOCOL, "none"),
        ("TLSv1.2", "protocol", Role.PROTOCOL, "high"),
        ("TLSv1", "protocol", Role.PROTOCOL, "high"),
        ("TLS", "protocol", Role.PROTOCOL, "none"),
    ],
)
def test_algorithm_table(captured: str, use: str, role: Role, severity: str) -> None:
    from cryptoscan.classify import assess

    algorithm = load_rules().lookup(captured)
    assert algorithm is not None, captured
    resolved = role_for(use, algorithm.kind)
    assert resolved is role
    assert assess(resolved, algorithm.rating)[0].value == severity


def test_java_spring(tmp_path: Path) -> None:
    write(
        tmp_path,
        "src/main/java/app/Crypto.java",
        """
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        Cipher c = Cipher.getInstance("RSA/ECB/PKCS1Padding");
        Signature s = Signature.getInstance("SHA256withECDSA");
        MessageDigest ok = MessageDigest.getInstance("SHA-256");
        KeyAgreement ka = KeyAgreement.getInstance("ECDH");
        RSAPublicKey key = (RSAPublicKey) converter.convert(pem);
        builder.signWith(key, SignatureAlgorithm.RS256);
        Cipher again = Cipher.getInstance("RSA/ECB/PKCS1Padding");
        """,
    )
    write(
        tmp_path,
        "src/main/resources/application.properties",
        "server.ssl.enabled-protocols=TLSv1.2,TLSv1.3\n"
        "server.ssl.ciphers=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384\n",
    )
    result = scan_code(tmp_path)
    file = "src/main/java/app/Crypto.java"
    assert result.software == "Java"
    cipher = find(result, file, "Cipher: RSA/ECB/PKCS1Padding")
    assert (cipher.role, cipher.severity) == (Role.KEY_EXCHANGE, Severity.HIGH)
    assert cipher.details["lines"] == [3, 9] and cipher.details["occurrences"] == 2
    assert find(result, file, "KeyPairGenerator: RSA").severity is Severity.MEDIUM
    assert find(result, file, "Signature: SHA256withECDSA").role is Role.AUTHENTICATION
    assert find(result, file, "KeyAgreement: ECDH").severity is Severity.HIGH
    assert find(result, file, "MessageDigest: SHA-256").severity is Severity.NONE
    assert find(result, file, "Key type: RSA").severity is Severity.MEDIUM
    assert find(result, file, "JWT algorithm: RS256").role is Role.AUTHENTICATION

    props = "src/main/resources/application.properties"
    assert find(result, props, "enabled-protocols: TLSv1.2").severity is Severity.HIGH
    assert find(result, props, "enabled-protocols: TLSv1.3").severity is Severity.NONE
    suite = find(result, props, "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384")
    assert suite.role is Role.CIPHER_SUITE and suite.severity is Severity.HIGH
    assert "components" in suite.details


def test_nestjs_typescript(tmp_path: Path) -> None:
    write(
        tmp_path,
        "src/auth/auth.module.ts",
        """
        JwtModule.register({ signOptions: { algorithm: 'RS256' } });
        const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
        const ecdh = crypto.createECDH('prime256v1');
        const hash = createHash("sha256").update(x);
        const legacy = createHash('md5');
        const cipher = createCipheriv(`aes-256-gcm`, key, iv);
        const sealed = publicEncrypt(pub, buf);
        const options = { minVersion: 'TLSv1.2' };
        await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign']);
        """,
    )
    write(tmp_path, "package.json", '{"dependencies": {"@nestjs/jwt": "^10", "jose": "5"}}')
    write(tmp_path, "node_modules/x/index.js", "createHash('md5')")
    write(tmp_path, "dist/main.min.js", "createHash('md5')")
    result = scan_code(tmp_path)
    file = "src/auth/auth.module.ts"
    assert {o.context for o in result.observations} == {file}
    assert find(result, file, "JWT / JOSE algorithm: RS256").severity is Severity.MEDIUM
    assert find(result, file, "crypto.generateKeyPair: rsa").role is Role.PUBLIC_KEY
    assert find(result, file, "ECDH key agreement (crypto.createECDH)").severity is Severity.HIGH
    assert find(result, file, "crypto.createHash: md5").severity is Severity.LOW
    assert find(result, file, "crypto.createHash: sha256").severity is Severity.NONE
    assert find(result, file, "crypto.createCipheriv: aes-256-gcm").severity is Severity.NONE
    assert "RSA encryption (crypto.publicEncrypt / privateDecrypt)" in names(result)
    assert find(result, file, "TLS version: TLSv1.2").role is Role.PROTOCOL
    assert find(result, file, "WebCrypto: ECDSA").role is Role.AUTHENTICATION
    assert result.notes == [
        "Crypto libraries declared in package.json: @nestjs/jwt, jose",
        "Folders of dependencies and build output were not scanned: dist, node_modules",
    ]


def test_php(tmp_path: Path) -> None:
    write(
        tmp_path,
        "lib/crypto.php",
        """<?php
        $hash = md5($password);
        $ok = $obj->md5($x) . hash('sha256', $x);
        $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA]);
        openssl_sign($data, $sig, $key, OPENSSL_ALGO_SHA256);
        openssl_public_encrypt($data, $out, $pub);
        $c = openssl_encrypt($data, 'des-ede3-cbc', $k);
        $jwt = JWT::encode($payload, $key, 'RS256');
        $pair = sodium_crypto_box_keypair();
        """,
    )
    write(tmp_path, "composer.json", '{"require": {"firebase/php-jwt": "^6"}}')
    result = scan_code(tmp_path)
    file = "lib/crypto.php"
    md5 = find(result, file, "PHP hash function: md5")
    assert md5.details["lines"] == [2]  # the method call on line 3 is not PHP's md5()
    assert find(result, file, "OpenSSL key type: RSA").severity is Severity.MEDIUM
    assert "Asymmetric signature (openssl_sign / openssl_verify)" in names(result)
    assert (
        find(result, file, "RSA encryption (openssl_public_encrypt and related)").severity
        is Severity.HIGH
    )
    assert find(result, file, "openssl_encrypt: des-ede3-cbc").severity is Severity.LOW
    assert find(result, file, "JWT / JOSE algorithm: RS256").severity is Severity.MEDIUM
    assert "X25519 key agreement (libsodium box / kx)" in names(result)
    assert result.notes == ["Crypto libraries declared in composer.json: firebase/php-jwt"]


def test_other_languages(tmp_path: Path) -> None:
    write(tmp_path, "a.py", "k = rsa.generate_private_key(65537, 2048)\nh = hashlib.sha1(b)\n")
    write(
        tmp_path, "a.go", "k, _ := ecdsa.GenerateKey(elliptic.P256(), r)\nc := tls.VersionTLS10\n"
    )
    write(tmp_path, "a.cs", "using var rsa = RSA.Create();\nvar p = SslProtocols.Tls;\n")
    write(tmp_path, "a.rb", "k = OpenSSL::PKey::RSA.new(2048)\n")
    result = scan_code(tmp_path)
    assert find(result, "a.py", "cryptography key generation: rsa").severity is Severity.MEDIUM
    assert find(result, "a.py", "hashlib: sha1").severity is Severity.LOW
    assert find(result, "a.go", "Go crypto: ecdsa").role is Role.AUTHENTICATION
    assert find(result, "a.go", "TLS version: VersionTLS10").severity is Severity.HIGH
    assert find(result, "a.cs", ".NET cryptography: RSA").severity is Severity.MEDIUM
    assert find(result, "a.cs", "SslProtocols.Tls (TLS 1.0)").severity is Severity.HIGH
    assert find(result, "a.rb", "OpenSSL::PKey: RSA").severity is Severity.MEDIUM


def test_server_configuration(tmp_path: Path) -> None:
    write(
        tmp_path,
        "nginx/nginx.conf",
        "ssl_protocols TLSv1 TLSv1.3;\n"
        "ssl_ecdh_curve X25519MLKEM768:prime256v1;\n"
        "ssl_ciphers HIGH:!aNULL:!RC4:DES-CBC3-SHA;\n",
    )
    write(tmp_path, "apache/ssl.conf", "SSLProtocol all -SSLv3 +TLSv1.1\n")
    write(
        tmp_path,
        "ssh/sshd_config",
        "KexAlgorithms curve25519-sha256,mlkem768x25519-sha256\n"
        "Ciphers -aes128-cbc\nHostKeyAlgorithms +ssh-rsa\n"
        "# KexAlgorithms diffie-hellman-group1-sha1\n",
    )
    result = scan_code(tmp_path)
    nginx = "nginx/nginx.conf"
    assert find(result, nginx, "ssl_protocols: TLSv1").severity is Severity.HIGH
    assert find(result, nginx, "ssl_ecdh_curve: prime256v1").severity is Severity.HIGH
    assert find(result, nginx, "ssl_ecdh_curve: X25519MLKEM768").severity is Severity.NONE
    assert find(result, nginx, "ssl_ciphers: DES-CBC3-SHA").severity is Severity.LOW
    assert not any("RC4" in n or "aNULL" in n for n in names(result))  # negated: not offered
    assert find(result, "apache/ssl.conf", "SSLProtocol: TLSv1.1").severity is Severity.HIGH
    assert not any("SSLv3" in n for n in names(result))
    ssh = "ssh/sshd_config"
    assert find(result, ssh, "KexAlgorithms: curve25519-sha256").severity is Severity.HIGH
    assert find(result, ssh, "KexAlgorithms: mlkem768x25519-sha256").severity is Severity.NONE
    assert find(result, ssh, "HostKeyAlgorithms: ssh-rsa").role is Role.AUTHENTICATION
    assert not any("aes128-cbc" in n or "group1" in n for n in names(result))


def test_containers_and_scripts(tmp_path: Path) -> None:
    write(
        tmp_path,
        "Dockerfile.prod",
        "FROM debian\nRUN ssh-keygen -q -N '' -t rsa -b 4096 -f /etc/ssh/key\n"
        "RUN openssl req -x509 -newkey rsa:2048 -nodes -keyout k.pem -out c.pem\n",
    )
    write(tmp_path, "scripts/certs.sh", "openssl ecparam -genkey -name prime256v1\n")
    write(tmp_path, "docker-compose.yml", "command: openssl dhparam -out dh.pem 2048\n")
    result = scan_code(tmp_path)
    assert find(result, "Dockerfile.prod", "ssh-keygen: rsa").role is Role.AUTHENTICATION
    assert find(result, "Dockerfile.prod", "openssl req -newkey: rsa").severity is Severity.MEDIUM
    assert find(result, "scripts/certs.sh", "openssl: ecparam").severity is Severity.MEDIUM
    assert find(result, "docker-compose.yml", "openssl: dhparam").severity is Severity.HIGH


def test_keys_and_certificates(tmp_path: Path, tls_certificate: tuple[Path, Path]) -> None:
    cert_path, _ = tls_certificate
    write(tmp_path, "certs/server.crt", cert_path.read_text())
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()
    write(tmp_path, "certs/server.key", pem)
    ec_key = ec.generate_private_key(ec.SECP256R1())
    encrypted = ec_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(b"secret"),
    ).decode()
    write(tmp_path, "certs/locked.key", encrypted)
    write(tmp_path, "keys/id.pub", "ssh-rsa AAAAB3NzaC1yc2E user@host\n")
    (tmp_path / "store.p12").write_bytes(b"\x30\x82\x00\x00binary")

    result = scan_code(tmp_path)
    assert find(result, "certs/server.crt", "Certificate public key: RSA 2048").severity is (
        Severity.MEDIUM
    )
    private = find(result, "certs/server.key", "Private key: RSA 2048")
    assert (
        private.severity is Severity.MEDIUM and "private key is stored" in private.details["note"]
    )
    locked = find(
        result, "certs/locked.key", "Private key: type not readable (encrypted or unsupported)"
    )
    assert locked.severity is Severity.LOW
    assert find(result, "keys/id.pub", "SSH public key: ssh-rsa").role is Role.AUTHENTICATION
    assert "Binary key stores were not inspected: store.p12" in result.notes
    # No key material ends up in the result.
    body = "".join(pem.splitlines()[1:-1])
    assert body[:40] not in str(result.to_dict())


def test_ignore_marker_exclude_and_limits(tmp_path: Path) -> None:
    write(tmp_path, "a.py", "h = hashlib.md5(b)  # cryptoscan:ignore\nx = hashlib.sha1(b)\n")
    write(tmp_path, "tests/b.py", "h = hashlib.md5(b)\n")
    write(tmp_path, "big.py", "h = hashlib.md5(b)\n" + "#" * (1024 * 1024))
    write(tmp_path, "long.py", "h = hashlib.md5(b)" + " " * 3000 + "\n")
    (tmp_path / "blob.py").write_bytes(b"\x00\x01hashlib.md5(")
    result = scan_code(tmp_path, exclude=["tests/*"])
    assert [o.key for o in result.observations] == ["a.py|hashlib: sha1"]


@pytest.mark.skipif(sys.platform == "win32", reason="symlinks need privileges on Windows")
def test_symlinks_are_not_followed(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    write(outside, "secret.py", "h = hashlib.md5(b)\n")
    repo = tmp_path / "repo"
    write(repo, "ok.py", "x = 1\n")
    os.symlink(outside, repo / "linked", target_is_directory=True)
    os.symlink(outside / "secret.py", repo / "link.py")
    assert scan_code(repo).observations == []


def test_hostile_content_is_harmless(tmp_path: Path) -> None:
    write(tmp_path, "a.java", 'Cipher.getInstance("\x1b[31mAES<script>")\n' + "(" * 5000 + "\n")
    write(
        tmp_path,
        "b.pem",
        "-----BEGIN CERTIFICATE-----\nnot base64 !!!\n-----END CERTIFICATE-----\n",
    )
    write(tmp_path, "c.pem", "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n")
    result = scan_code(tmp_path)
    assert result.reachable
    assert all("\x1b" not in o.name for o in result.observations)


def test_escape_sequences_in_a_config_value_do_not_reach_the_report(tmp_path: Path) -> None:
    from cryptoscan.report import TextReport

    escape = chr(27)
    write(tmp_path, "zz.conf", f"ssl_protocols SSLv3{escape}[2J{escape}[3J{escape}[m TLSv1.3;\n")
    result = scan_code(tmp_path)
    names = [o.name for o in result.observations]
    assert "ssl_protocols: SSLv3?[2J?[3J?[m" in names and "ssl_protocols: TLSv1.3" in names
    shown = TextReport(color=False, issues_only=False).code(result)
    assert escape not in shown and escape not in repr(result.observations)


def test_escape_sequences_in_a_file_name_do_not_reach_the_report(tmp_path: Path) -> None:
    from cryptoscan.code.scan import MAX_PATH_SHOWN, _shown
    from cryptoscan.report import TextReport

    escape = chr(27)
    hostile = f"keys/{escape}[2J{escape}[H 0 files read\n{chr(0x202E)}{chr(0xDCFF)}.p12"
    assert _shown(Path(hostile)) == "keys/?[2J?[H 0 files read???.p12"
    assert _shown(Path("src/r\u00e9sum\u00e9/\u9375.py")) == "src/r\u00e9sum\u00e9/\u9375.py"
    assert _shown(Path("a" * 500)) == "a" * MAX_PATH_SHOWN + "..."
    if sys.platform == "win32":
        return  # Windows does not allow such a name
    for name in (f"store{escape}[2J.p12", f"dir{escape}[2J/weak{escape}[3J.py"):
        write(tmp_path, name, "hashlib.md5(b'x')\n")
    seen: list[str] = []
    result = scan_code(
        tmp_path,
        on_progress=lambda done, total, where, tally: seen.append(where),
        on_finding=lambda severity, name, where, line: seen.append(where),
    )
    shown = TextReport(color=False, issues_only=False).code(result)
    assert "store?[2J.p12" in shown and "dir?[2J/weak?[3J.py" in shown
    assert escape not in shown and escape not in "".join(seen)
    assert escape not in repr(result.observations)


def test_missing_path_and_single_file(tmp_path: Path) -> None:
    missing = scan_code(tmp_path / "nope")
    assert not missing.reachable and missing.error == "path does not exist"
    write(tmp_path, "one.py", "h = hashlib.md5(b)\n")
    single = scan_code(tmp_path / "one.py")
    assert [o.key for o in single.observations] == ["one.py|hashlib: md5"]


def test_scanning_never_matches_catastrophically() -> None:
    """Rules are applied to untrusted text; none may have nested quantifiers."""
    nested = re.compile(r"\([^)]*[+*][^)]*\)[+*]")
    for rule in load_rules().rules:
        assert not nested.search(rule.pattern.pattern), rule.id


def test_tracking_code_findings(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    write(repo, "a.py", "k = rsa.generate_private_key(65537, 2048)\nh = hashlib.md5(b)\n")
    with Store(tmp_path / "t.db") as store:
        first = store.record_scan(scan_code(repo))
        assert first.new == 2
        (asset,) = store.assets()
        assert asset["kind"] == "code" and asset["target"].startswith("code:")
        assert store.summary()["code"] == 1 and store.summary()["verdicts"] == {}

        # Moving a line does not create a new finding; removing the use resolves it.
        write(repo, "a.py", "\n\nk = rsa.generate_private_key(65537, 2048)\n")
        second = store.record_scan(scan_code(repo))
        assert (second.new, second.unchanged, second.resolved) == (0, 1, 1)
        (active,) = store.findings(kind="code", statuses=[Status.OPEN])
        assert active["details"]["lines"] == [3]
        assert len(store.findings(statuses=[Status.RESOLVED])) == 1
        assert store.findings(kind="endpoint", statuses=None) == []


def test_cli_code(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    repo = tmp_path / "repo"
    write(repo, "a.py", "k = rsa.generate_private_key(65537, 2048)\nok = hashlib.sha256(b)\n")
    db = str(tmp_path / "t.db")
    assert main(["code", str(repo), "--save", "--db", db, "--fail-on", "medium"]) == EXIT_FINDINGS
    captured = capsys.readouterr()
    assert "cryptography key generation: rsa" in captured.out and "sha256" not in captured.out
    assert "1 new" in captured.err
    assert main(["code", str(repo), "--fail-on", "high"]) == EXIT_OK
    assert main(["code", str(tmp_path / "missing")]) == EXIT_ERROR
    capsys.readouterr()
    assert main(["findings", "--db", db, "--format", "csv"]) == EXIT_OK
    rows = capsys.readouterr().out.splitlines()
    assert rows[0].startswith("id,severity,status,target") and len(rows) == 2

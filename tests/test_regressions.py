"""Defects found by the December 2026 code review, one test each."""

from __future__ import annotations

import socket
import struct
import time
from pathlib import Path

import pytest
from cryptography import x509

from cryptoscan import policy
from cryptoscan.catalog import load_catalog
from cryptoscan.classify import observe
from cryptoscan.cli import EXIT_ERROR, main
from cryptoscan.code import scan_code
from cryptoscan.code.rules import load_rules
from cryptoscan.discover import is_network
from cryptoscan.models import ClassicalStatus, EndpointResult, Role, Verdict
from cryptoscan.probes.net import Connection, Dialer
from cryptoscan.probes.target import TargetError, parse_target
from cryptoscan.probes.tls.certs import describe_certificate
from cryptoscan.probes.tls.wire import ReplyKind, read_server_reply
from cryptoscan.store import Status, Store

from .conftest import TcpServer
from .test_web import Client, web  # noqa: F401  (the fixture)

KEX = Role.KEY_EXCHANGE
TARGET = "ssh://host.example:22"


def ssh_result(*kex: str, complete: bool = True) -> EndpointResult:
    catalog = load_catalog()
    r = EndpointResult(TARGET, "host.example", 22, "ssh", reachable=True, complete=complete)
    r.verdict = Verdict.CLASSICAL_ONLY
    r.observations = [
        observe(KEX, name, "SSH key exchange", catalog.ssh(KEX, name)) for name in kex
    ]
    return r


def write(root: Path, name: str, text: str, encoding: str = "utf-8") -> Path:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding=encoding)
    return path


# -- store ---------------------------------------------------------------------------


def test_a_cut_short_scan_adds_to_the_weak_options_and_removes_none(tmp_path: Path) -> None:
    with Store(tmp_path / "t.db") as store:
        store.record_scan(ssh_result("curve25519-sha256", "diffie-hellman-group1-sha1"))
        store.record_scan(ssh_result("ecdh-sha2-nistp256", complete=False))
        (finding,) = store.findings()
        assert {i["name"] for i in finding["details"]["items"]} == {
            "curve25519-sha256",
            "diffie-hellman-group1-sha1",
            "ecdh-sha2-nistp256",
        }
        assert finding["classical"] == "broken" and finding["context"] == "3 weak options"


def test_a_new_weak_option_reopens_a_decided_finding(tmp_path: Path) -> None:
    with Store(tmp_path / "t.db") as store:
        store.record_scan(ssh_result("curve25519-sha256"))
        (finding,) = store.findings()
        store.update_finding(finding["id"], status=Status.ACCEPTED_RISK)
        assert store.record_scan(ssh_result("curve25519-sha256")).reopened == 0
        changes = store.record_scan(ssh_result("curve25519-sha256", "diffie-hellman-group1-sha1"))
        assert changes.reopened == 1
        assert store.finding(finding["id"])["status"] == "open"


def test_a_scan_that_failed_before_detection_belongs_to_the_same_asset(tmp_path: Path) -> None:
    def failed() -> EndpointResult:
        return EndpointResult("auto://host.example:9000", "host.example", 9000, "auto", error="x")

    good = EndpointResult("tls://host.example:9000", "host.example", 9000, "tls", reachable=True)
    with Store(tmp_path / "t.db") as store:
        store.record_scan(failed())  # known only as auto:// so far
        store.record_scan(good)  # the same endpoint, now named
        store.record_scan(failed())
        (asset,) = store.assets()
        assert asset["target"] == "tls://host.example:9000" and asset["scans"] == 3


# -- code scanner --------------------------------------------------------------------


def test_a_file_that_cannot_be_read_does_not_resolve_its_findings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "repo"
    locked = write(repo, "src/a.py", "import hashlib\nhashlib.md5(b'x')\n")
    write(repo, "b.py", "import hashlib\nhashlib.sha1(b'x')\n")
    with Store(tmp_path / "t.db") as store:
        store.record_scan(scan_code(repo))
        assert len(store.findings()) == 2

        read_bytes = Path.read_bytes

        def refuse(self: Path) -> bytes:
            if self == locked:
                raise PermissionError(13, "locked", str(self))
            return read_bytes(self)

        monkeypatch.setattr(Path, "read_bytes", refuse)
        write(repo, "b.py", "print('fixed')\n")
        result = scan_code(repo)
        assert result.unread == ["src/a.py"] and result.complete
        assert any("could not be read: 1" in note for note in result.notes)
        assert store.record_scan(result).resolved == 1  # b.py only
        (left,) = store.findings(statuses=[Status.OPEN])
        assert left["details"]["file"] == "src/a.py"


def test_excluding_files_resolves_nothing(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    write(repo, "tests/a.py", "import hashlib\nhashlib.md5(b'x')\n")
    with Store(tmp_path / "t.db") as store:
        store.record_scan(scan_code(repo))
        assert store.record_scan(scan_code(repo, exclude=["tests/*"])).resolved == 0


def test_begin_lines_without_an_end_do_not_stall_the_scan(tmp_path: Path) -> None:
    write(tmp_path, "a.txt", "-----BEGIN A-----\n" * 40_000)
    write(tmp_path, "b.txt", "-----BEGIN A-----\n" * 40_000 + "-----END B-----\n")
    started = time.monotonic()
    scan_code(tmp_path)
    assert time.monotonic() - started < 2


def test_utf16_and_dot_env_files_are_read(tmp_path: Path) -> None:
    write(tmp_path, "a.cs", "var h = MD5.Create();\n", encoding="utf-16")
    write(tmp_path, ".env.production", "JWT_ALG=RS256\n")
    result = scan_code(tmp_path)
    assert {o.context for o in result.observations} == {"a.cs", ".env.production"}


def test_everyday_settings_and_comments_are_not_tls_settings(tmp_path: Path) -> None:
    write(tmp_path, "a.yml", "description: Bezier curves for the chart\n")
    write(tmp_path, "b.ini", "Groups = admins, staff\n; MinProtocol = TLSv1\n")
    write(tmp_path, "c.yml", "# enabled-protocols: TLSv1\n")
    write(tmp_path, "dockerfile-notes.md", "RUN openssl genrsa -out key.pem 1024\n")
    assert scan_code(tmp_path).observations == []
    write(tmp_path, "openssl.cnf", "Groups = secp256r1:X25519MLKEM768\nMinProtocol = TLSv1\n")
    write(tmp_path, "haproxy.cfg", "  bind :443 ssl crt x.pem curves secp384r1\n")
    assert {o.name for o in scan_code(tmp_path).observations} >= {
        "Groups: secp256r1",
        "MinProtocol: TLSv1",
        "curves: secp384r1",
    }


def test_line_numbers_follow_the_editor(tmp_path: Path) -> None:
    write(
        tmp_path,
        "a.py",
        "import hashlib\n# page\x0c break\nx = '" + chr(0x2028) + "'\nhashlib.md5(b'x')\n",
    )
    (finding,) = scan_code(tmp_path).observations
    assert finding.details["lines"] == [4]


def test_folders_are_skipped_whatever_their_case_and_said_so(tmp_path: Path) -> None:
    write(tmp_path, "Build/a.py", "import hashlib\nhashlib.md5(b'x')\n")
    result = scan_code(tmp_path)
    assert result.observations == []
    assert result.notes == ["Folders of dependencies and build output were not scanned: build"]


@pytest.mark.parametrize(
    ("captured", "family", "classical"),
    [
        ("SHA", "SHA-1", ClassicalStatus.WEAK),
        ("PBEWithMD5AndDES", None, ClassicalStatus.WEAK),
        ("crc32b", "Checksum (not cryptographic)", ClassicalStatus.OK),
        ("TripleDES", "Triple DES", ClassicalStatus.WEAK),
    ],
)
def test_algorithm_names(captured: str, family: str | None, classical: ClassicalStatus) -> None:
    algorithm = load_rules().lookup(captured)
    assert algorithm is not None and algorithm.rating.classical is classical
    assert family is None or algorithm.rating.family == family


def test_go_triple_des_is_not_reported_as_des(tmp_path: Path) -> None:
    write(tmp_path, "a.go", "block, _ := des.NewTripleDESCipher(key)\n")
    (finding,) = scan_code(tmp_path).observations
    assert finding.family == "Triple DES"


# -- targets and connections ---------------------------------------------------------


@pytest.mark.parametrize("text", ["256.1.1.1", "127.1", "1234", "0x7f.0.0.1", "host.123"])
def test_numbers_that_are_not_addresses_are_not_host_names(text: str) -> None:
    with pytest.raises(TargetError):
        parse_target(text)


def test_host_names_are_one_asset_whatever_their_case() -> None:
    assert parse_target("Example.COM:443") == parse_target("example.com:443")
    assert not is_network("example.com/") and is_network("10.0.0.0/24")


def test_the_second_address_of_a_name_is_tried(monkeypatch: pytest.MonkeyPatch) -> None:
    server = TcpServer(lambda conn: None)
    closed = socket.create_server(("127.0.0.1", 0))
    dead = closed.getsockname()[1]
    closed.close()
    stream = (socket.AF_INET, socket.SOCK_STREAM, 6, "")
    answers = [(*stream, ("127.0.0.1", dead)), (*stream, ("127.0.0.1", server.port))]
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: answers)
    dialer = Dialer("two.example", 1, timeout=2, delay=0)
    try:
        dialer.connect().close()
        dialer.connect().close()
        assert dialer._candidates == [(socket.AF_INET, ("127.0.0.1", server.port))]
    finally:
        server.close()


def test_a_certificate_the_library_chokes_on_is_only_unparsed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def choke(der: bytes) -> x509.Certificate:
        raise TypeError("oid must be X500_UNIQUE_IDENTIFIER for BitString type")

    monkeypatch.setattr(x509, "load_der_x509_certificate", choke)
    assert describe_certificate(b"0", 0) is None


def test_a_close_after_server_hello_keeps_the_servers_choice() -> None:
    body = b"\x03\x03" + bytes(32) + b"\x00" + b"\x00\x2f" + b"\x00"
    message = b"\x02" + len(body).to_bytes(3, "big") + body
    record = b"\x16\x03\x03" + struct.pack(">H", len(message)) + message

    def handler(conn: socket.socket) -> None:
        conn.sendall(record)

    server = TcpServer(handler)
    try:
        sock = socket.create_connection(("127.0.0.1", server.port), timeout=2)
        with Connection(sock, time.monotonic() + 2) as conn:
            reply = read_server_reply(conn, key_exchange_of=lambda suite: "RSA")
        assert reply.kind is ReplyKind.SERVER_HELLO and reply.cipher_suite == 0x002F
    finally:
        server.close()


# -- policy --------------------------------------------------------------------------


def test_an_exact_override_beats_a_family_one_and_replaces_the_judgement(
    own_settings: Path,
) -> None:
    name = "curve25519-sha256"
    rating = load_catalog().ssh(KEX, name)
    assert rating is not None
    policy.save(
        {
            "overrides": [
                {"name": rating.family, "classical": "broken"},
                {"name": name, "classical": "ok"},
            ]
        }
    )
    obs = observe(KEX, name, "SSH key exchange", rating)
    assert obs.classical is ClassicalStatus.OK and obs.note == rating.note


# -- command line --------------------------------------------------------------------


def test_targets_file_from_windows_tools(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    file = tmp_path / "targets.txt"
    file.write_text("127.0.0.1:1\n", encoding="utf-16")
    assert main(["scan", "--targets-file", str(file)]) == EXIT_ERROR
    assert "save it as UTF-8" in capsys.readouterr().err
    with pytest.raises(SystemExit):
        main(["scan", "127.0.0.1:1", "--timeout", "nan"])


# -- web -----------------------------------------------------------------------------


def test_cookies_of_other_programs_do_not_sign_the_user_out(web: Client) -> None:  # noqa: F811
    mine = web.cookie
    web.cookie = f"other=a b; flag; {mine}; path=x"
    assert web.get("/")[0] == 200
    web.cookie = mine.split("=")[0] + "=wrong"
    assert web.get("/")[0] == 403


def test_errors_before_sign_in_do_not_say_where_the_data_is(web: Client) -> None:  # noqa: F811
    status, _, text = web.get("/", headers={"Host": "evil.example"}, raw=True)
    assert status == 403 and "web.db" not in text
    web.cookie = ""
    status, _, text = web.get("/?" + "&".join(f"a{n}=1" for n in range(2000)), raw=True)
    assert status == 400 and "web.db" not in text


def test_every_asset_of_a_page_can_be_selected(web: Client) -> None:  # noqa: F811
    query = "&".join(f"id={n}" for n in range(1, 301))
    assert web.get(f"/assets?{query}")[0] == 200


def test_bad_bulk_requests_are_refused_not_crashed_on(web: Client) -> None:  # noqa: F811
    assert web.post("/findings/bulk", {"status": "bogus", "id": "1"})[0] == 400
    assert web.post("/assets/bulk/delete", {})[0] == 404

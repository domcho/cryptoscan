# The algorithm catalogue

The classification of network algorithms comes from the YAML files in
`src/cryptoscan/catalog/data`, and the judgements that follow advice from the
policy (below). Probes collect names and code points; the only ratings made in
code are the size floors and cipher-string tokens listed under
[Matching](#matching). To change how something is rated, edit the catalogue.

| File | Contents |
|---|---|
| `ssh.yaml` | SSH key exchange, host key, cipher and MAC names; client profiles. |
| `tls.yaml` | TLS groups, cipher suites and their components, signature schemes, protocol versions. |
| `x509.yaml` | Certificate public key and signature algorithms, by OID. |

Code scanning has its own file, `src/cryptoscan/code/data/rules.yaml`: the
patterns that find cryptography in source and configuration, and a table that
rates the algorithm names those patterns capture. Its header explains the
fields. Ratings use the same values as below.

## Ratings

Each entry has two independent ratings.

`pq`, against an attacker with a large quantum computer:

| Value | Meaning | Examples |
|---|---|---|
| `vulnerable` | Broken by Shor's algorithm. | RSA, DH, ECDH, ECDSA, Ed25519 |
| `hybrid` | A classical and a post-quantum algorithm combined; safe if either holds. | X25519MLKEM768, mlkem768x25519-sha256 |
| `pqc` | Post-quantum only. | ML-KEM, ML-DSA, SLH-DSA |
| `safe` | Symmetric or hash with adequate margin. | AES-256, ChaCha20, SHA-384 |
| `reduced` | Symmetric with 128-bit keys. Grover's algorithm reduces the margin; NIST still accepts these, some policies (CNSA 2.0) do not. | AES-128 |

`classical`, against today's attacks: `ok`, `weak` (deprecated or below
current minimums: SHA-1, CBC in SSH, 64-bit block ciphers) or `broken`
(practical attacks: RC4, DES, MD5 signatures, 1024-bit DH). Curves and key sizes are rated by
the policy, below.

## Facts and policy

Some ratings never change: RC4 is broken whatever anyone advises. Those are
written in the catalogue as `classical: weak` or `broken`.

Others follow published advice and are expected to change: which elliptic
curves are acceptable, how large an RSA key must be, whether a given
post-quantum algorithm still stands. For those the catalogue records only the
fact, and the **policy** decides the rating:

| Catalogue field | Meaning |
|---|---|
| `curve: x25519` | A classical elliptic-curve algorithm on this curve. Names are listed in `CURVES` in `src/cryptoscan/policy.py`; `other` is a curve not listed. |
| `bits: 2048` | RSA key or finite-field DH group size. |

The policy is `src/cryptoscan/policy.yaml`:

| Setting | Default (2026-12-10) |
|---|---|
| `accepted_curves` | P-384 and P-521. Any other curve is rated `weak`. |
| `min_public_key_bits` | 3072. Smaller RSA keys and DH groups are rated `weak`. |
| `curve_note`, `size_note` | The note shown on what those two rules flag. |
| `advice` | The recommendations shown under "What to do" on a finding. |
| `overrides` | Ratings for single algorithms, by name or family (case is ignored; a name wins over a family). A TLS 1.2 cipher suite is rated by its parts: name the part (`ECDHE`, `3DES_EDE_CBC`) or its family, not the suite. Empty by default. |
| `as_of`, `basis` | When the defaults were last brought up to date, and from what. |

A hybrid is never downgraded for its classical half: it is safe if either
half holds. Sizes are read where they are visible (certificate keys, TLS 1.2
curves, DH groups); an SSH RSA host key named only `rsa-sha2-256`, or `ECDH`
in code with no curve, has no fact to judge and keeps `ok`.

A user changes all of this on the **Settings** page of the web interface.
Their changes are kept in `policy.yaml` in the per-user data folder (next to
the default database, whatever `--db` says; `CRYPTOSCAN_POLICY` names another file), which holds only the
values that differ from the defaults. Command-line scans read the same file.
A changed policy applies to scans made after the change.

### Sources of the defaults

| Default | Source |
|---|---|
| Only P-384 and P-521 are acceptable curves; EdDSA is not. | NSA cybersecurity advisory "Immediate Actions to Push Toward Post-Quantum" (PP-26-4956, 1 December 2026; press release 2 December). Its first action is an inventory that checks for algorithms outside CNSA 1.0 and 2.0, naming DSA, elliptic curves other than P-384 or P-521 for ECDH or ECDSA, EdDSA and deprecated Diffie-Hellman groups. The joint statement of ONCD, NSA and CISA (2 December 2026) says AI companies disclosed discoveries affecting "some cryptography currently in use". The New York Times reports that the discoveries concern elliptic curves. Chrome, Edge and Firefox will stop trusting certificate authority keys on P-256 on 15 March 2027 (leaf keys are not affected). |
| RSA and finite-field DH need at least 3072 bits. | Same advisory: CNSA 1.0 as the interim choice (P-384, or RSA and DH of at least 3072 bits; 2048-bit RSA only for legacy support). Chrome and Edge point certificate users to CNSA 1.0; Mozilla names P-384 and RSA-3072; Let's Encrypt recommends 384-bit ECDSA and 3072-bit RSA as client defaults (all 3 to 10 December 2026). |
| Hybrids are not downgraded. | The labs state the discoveries do not affect the NIST post-quantum standards (joint statement of Anthropic and OpenAI, 5 December 2026). Chrome, Edge and the advisory recommend hybrid ML-KEM key exchange. |
| ML-KEM-512 and ML-DSA-44 keep `pqc` but carry a note to prefer larger sets. | Anthropic's lattice papers of 30 November 2026 (a quantum algorithm with asymptotic bounds, not practical for any ML-KEM or ML-DSA parameter set). The Cryptography Incident Review Group's assessment of them advises the highest security level each application can support. NIST IR 8547 recommends ML-KEM-768 as the default; BSI TR-02102-1 recommends only ML-KEM-768 and ML-KEM-1024. |
| Quantum-vulnerable public-key algorithms are `vulnerable` whatever the key size. | NIST IR 8547 (final, 27 October 2026): deprecated after 2030, disallowed after 2035, at every strength. |

What this means for the ratings: `weak` covers both algorithms with a known
weakness (SHA-1, CBC) and those that current advisories say to move off
(X25519, P-256, Ed25519, 2048-bit RSA); the note on each finding says which.
The agencies describe the threat behind the December 2026 advice as not
immediate, so these are findings to plan for, in the order the severity gives.

P-384 and P-521 are the curves named as acceptable by those who have seen the
findings (NSA; Mozilla says the same of P-384), so they are the default. If
you follow guidance that lists other large curves (BSI TR-02102 for Brainpool,
FIPS 186-5 for Ed448), accept them on the Settings page.

When you change a default, update `as_of` and `basis` in `policy.yaml` and
this table in the same pull request.

## Matching

- **SSH**: `name` is an exact match and wins. `pattern` is a regular
  expression that must match the whole name; patterns are tried in file
  order, so put specific ones first.
- **SSH, Terrapin**: `strict_kex` in `ssh.yaml` describes the one rating that
  depends on what else a server offers. A server that does not offer strict
  key exchange is open to the Terrapin attack (CVE-2023-48795) through
  ChaCha20-Poly1305, or a CBC cipher with an encrypt-then-MAC MAC; those
  ciphers are then rated `weak` (Low), with a note. Low because the attack
  needs someone in the path of the connection and its effect is limited
  (Shadowserver rates it low; NVD scores it 5.9).
- **TLS**: by IANA code point (`id`). TLS 1.2 suite names are split into
  key exchange, authentication, encryption and integrity, and each part is
  looked up under `components`. Loading fails if a suite uses a part that has
  no entry.
- **X.509**: by `oid`, or by `oid_prefix` with `oid_range` for a block of
  consecutive OIDs.

Keys that are too small whatever the advice are rated in code when the size
is read: RSA and DSA certificate keys and TLS 1.2 DH groups under 2048 bits
are `weak`, and at 1024 bits or less `broken`; elliptic-curve keys under 224
bits are `weak`, and under 160 bits `broken`. Larger sizes are recorded as
facts for the policy. The code scanner also rates the tokens of an OpenSSL
cipher string in server configuration (RC4, DES, 3DES, NULL, export suites,
MD5) in `code/artefacts.py`.

## Adding an entry

1. Add it to the right file, with a source for the rating in your pull
   request (standard, RFC, IANA registry).
2. For a TLS group or signature scheme, the probe starts offering it
   automatically. To also read certificates through a new *key exchange*
   group, add it to `_KEY_SHARES` in `probes/tls/handshake13.py`.
3. Run `pytest tests/test_catalog.py`. The loader validates values,
   duplicates and suite components.
4. If you can, add a lab target that exercises it.

## Client profiles

`ssh.yaml` lists the key exchange preferences of representative clients.
They produce the "what a client ends up with" section for SSH (the three TLS
clients are fixed in `probes/tls/probe.py`). Update them when a
major client changes its defaults.

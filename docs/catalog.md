# The algorithm catalogue

Every classification CryptoScan makes comes from the YAML files in
`src/cryptoscan/catalog/data`. Probes only collect names and code points; they
hold no opinions. To change how something is rated, edit the catalogue.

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
(practical attacks: RC4, MD5, 1024-bit DH). Curves and key sizes are rated by
the policy, below.

## Facts and policy

Some ratings never change: MD5 is broken whatever anyone advises. Those are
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

| Setting | Default (2026-12-09) |
|---|---|
| `accepted_curves` | P-384 and P-521. Any other curve is rated `weak`. |
| `min_public_key_bits` | 3072. Smaller RSA keys and DH groups are rated `weak`. |
| `curve_note`, `size_note` | The note shown on what those two rules flag. |
| `advice` | The recommendations shown under "What to do" on a finding. |
| `overrides` | Ratings for single algorithms, by name or family. Empty by default. |
| `as_of`, `basis` | When the defaults were last brought up to date, and from what. |

A hybrid is never downgraded for its classical half: it is safe if either
half holds. Sizes are read where they are visible (certificate keys, TLS 1.2
curves, DH groups); an SSH RSA host key named only `rsa-sha2-256`, or `ECDH`
in code with no curve, has no fact to judge and keeps `ok`.

A user changes all of this on the **Settings** page of the web interface.
Their changes are kept in `policy.yaml` in the per-user data folder (next to
the database; `CRYPTOSCAN_POLICY` names another file), which holds only the
values that differ from the defaults. Command-line scans read the same file.
A changed policy applies to scans made after the change.

### Sources of the defaults

| Default | Source |
|---|---|
| Only P-384 and P-521 are acceptable curves; EdDSA is not. | NSA advisory "Immediate Actions to Push Toward Post-Quantum" (1 December 2026), as reported; it followed the joint statement of ONCD, NSA and CISA (2 December 2026) that AI companies had disclosed discoveries affecting "some cryptography currently in use". Neither names the affected algorithm; press reports point to elliptic curves. Chrome, Edge and Mozilla have announced moves away from P-256. |
| RSA and finite-field DH need at least 3072 bits. | Same advisory (P-384 or 3072-bit RSA as the interim choice); browser vendors ask for RSA of at least 3072 bits. |
| Hybrids are not downgraded. | The labs state the discoveries do not affect the NIST post-quantum standards (joint statement of Anthropic and OpenAI, 5 December 2026). |
| ML-KEM-512 and ML-DSA-44 keep `pqc` but carry a note to prefer larger sets. | Lattice papers of 30 November 2026 (theoretical quantum attack, not practical); advice from the IRTF crypto group and the Cloud Security Alliance. |
| Quantum-vulnerable public-key algorithms are `vulnerable` whatever the key size. | NIST IR 8547 (final, 27 October 2026): deprecated after 2030, disallowed after 2035. |

The advisory itself could not be retrieved when these defaults were set; the
first two rows rest on press coverage of it. When you change a default, update
`as_of` and `basis` in `policy.yaml` and this table in the same pull request.

## Matching

- **SSH**: `name` is an exact match and wins. `pattern` is a regular
  expression that must match the whole name; patterns are tried in file
  order, so put specific ones first.
- **TLS**: by IANA code point (`id`). TLS 1.2 suite names are split into
  key exchange, authentication, encryption and integrity, and each part is
  looked up under `components`. Loading fails if a suite uses a part that has
  no entry.
- **X.509**: by `oid`, or by `oid_prefix` with `oid_range` for a block of
  consecutive OIDs.

Keys that are too small whatever the advice (RSA under 2048 bits, curves
under 224 bits) are rated in code when the size is read; larger sizes are
recorded as facts for the policy.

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
They produce the "what a client ends up with" section. Update them when a
major client changes its defaults.

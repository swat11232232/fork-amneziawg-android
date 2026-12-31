# ML-KEM-768 test vectors

`tunnel/rust/src/pq.rs` derives the AmneziaWG pre-shared key from an ML-KEM-768
shared secret. `mlkem768_vectors.json` pins what that derivation must produce, and
this directory explains where the numbers came from and how to check them again.

```
mlkem768_vectors.json    embedded into the test binary with include_str!
generate_vectors.py      regenerate (--acvp-dir) or re-verify (--check) the fixture
requirements.txt         the independent implementation CI installs
```

## Why a fixture at all

Because the crate under test is the thing being asserted, its own output is worthless
as an expected value. So every number here comes from one of three external sources:

1. **NIST ACVP** sample vectors, vendored in the `ml-kem` repository
   (`tests/key-gen.json`, `tests/encap-decap.json`). These pin KeyGen (seed `d || z`
   → encapsulation/decapsulation keys) and *deterministic* encapsulation (fixed coins
   `m` → ciphertext and shared secret). They are the reason a wrong parameter set or a
   mis-specified NTT cannot pass CI.
2. **PyPI `mlkem` 0.2.0** — Cisco's independent FIPS 203 implementation — for values
   ACVP cannot give us: decapsulation of a ciphertext against a key imported from the
   ACVP data, the implicit-rejection key `J(z || c)`, and the hybrid pre-shared keys.
   Agreement across two implementations is what `--check` re-verifies on every run.
3. **This repo's own Python** for the X25519 half (`RFC 7748` arithmetic in pure
   Python, self-tested by `generate_vectors.py`) and the SHA3-256 combiner (`hashlib`),
   so the derivation in `pq.rs` is checked against a second language's implementation
   rather than against itself.

## Layout

`schema` is `awg-pq-vectors/1`; `pq.rs` asserts it, so a regenerated fixture with a
different shape fails loudly instead of silently dropping cases. Every case carries
`source`, `provenance` and `verified_by`. Groups share `tcId` (26/27/28 — the NIST
ACVP case numbers, kept so the ACVP-derived values are traceable to the published
sample file):

| group                | contents                                                        |
| -------------------- | --------------------------------------------------------------- |
| `keygen`             | ACVP `d`, `z`, `dk` (expanded), `ek`                             |
| `encap`              | ACVP `ek`, coins `m`, expected `ct`, `ss`                        |
| `decap`              | oracle ciphertexts against the *ACVP* keys, expected `ss`        |
| `implicit_rejection` | tampered ciphertexts and the FIPS 203 rejection key `kbar`       |
| `hybrid`             | both static private keys, `context`, expected 32-byte PSK        |

## Running it

```bash
# Re-verify the committed fixture (needs only requirements.txt).
python3 generate_vectors.py --check

# Regenerate from scratch, e.g. after changing the derivation:
python3 generate_vectors.py \
  --acvp-dir ~/KEMs/ml-kem/tests --out mlkem768_vectors.json
```

`--check` is a CI step (`.github/workflows/post-quantum.yml`, job `vectors`), and the
same values are asserted from the Rust side in `pq::tests`. If you change the
derivation in `pq.rs`, regenerate here first — the Rust tests will otherwise fail
against a stale fixture, which is the intended behaviour, not a test bug.

## Deliberate limitations

- ACVP's keygen/encap/decap groups share no encapsulation key (0 of 25 overlap), which
  is why `decap` and `implicit_rejection` use oracle-generated ciphertexts against the
  ACVP keys rather than ACVP's own decapsulation cases. Chaining them would have been
  tidier and is not available.
- X25519 known answers are *not* in the fixture: `awgtun::x25519` is the only
  implementation this sandbox can run, so its RFC 7748 coverage lives in Rust
  (`key.rs`) instead. The fixture therefore pins the combiner, not the field arithmetic.
- `pq.rs` asserts `to_seed() != None` for keys built from a seed, which mirrors an
  assertion in the crate's own ACVP test suite; the published crate excludes the ACVP
  JSON files, so the vectors are vendored here rather than read from the dependency.

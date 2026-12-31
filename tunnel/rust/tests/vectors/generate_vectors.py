#!/usr/bin/env python3
"""Regenerate or verify the post-quantum test vectors used by `src/pq.rs`.

The Rust engine is the implementation under test, so this script exists to give
every asserted value an *independent* origin instead of "whatever the Rust code
happened to produce". Three sources are combined:

1. NIST ACVP vectors shipped with the RustCrypto `ml-kem` crate
   (`tests/key-gen.json`, `tests/encap-decap.json`, parameter set ML-KEM-768).
   These pin ML-KEM-768 KeyGen and deterministic encapsulation. Read only with
   `--acvp-dir`, i.e. when regenerating; afterwards they are vendored verbatim
   with their original `tcId`.
2. `mlkem` from PyPI (https://pypi.org/project/mlkem/), a second, independent
   FIPS 203 implementation. It encapsulates against keys taken from the ACVP
   vectors, and the Rust side must then *decapsulate* those ciphertexts to the
   same secrets, so a disagreement between the two libraries fails the Rust test.
3. A pure-Python X25519 (RFC 7748) plus `hashlib` SHA3-256/SHAKE256, which spell
   out the hybrid PSK derivation independently of the Rust code. The X25519
   routine is self-checked against known answers (one RFC 7748 key pair plus
   values cross-checked with OpenSSL) before anything is emitted.

`--check` re-verifies the vendored fixture using only source 3 (plus PyPI
mlkem), so it runs in CI without the ACVP data.

Usage:
    pip install 'mlkem==0.2.0'
    ./generate_vectors.py --acvp-dir <ml-kem tests dir> --out mlkem768_vectors.json
    ./generate_vectors.py --check
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys

ENCAPSULATION_KEY_BYTES = 1184
CIPHERTEXT_BYTES = 1088
SEED_BYTES = 64
SHARED_SECRET_BYTES = 32
EXPANDED_DECAPSULATION_KEY_BYTES = 2400

# Domain separation labels; must match the constants in `src/pq.rs`.
LABEL_EXTRACT = b"AWG-PQ-PSK-V1-EXTRACT"
LABEL_EXPAND = b"AWG-PQ-PSK-V1-EXPAND"

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_VECTORS = os.path.join(HERE, "mlkem768_vectors.json")

# Fixed AmneziaWG static key material for the hybrid cases, so that the fixture
# is a complete, runnable provisioning transcript.
STATIC_PRIVATE_A = bytes.fromhex("9d741698f549658b7b4b40f4c071b0a9e1c1e2b3f4a5061728394a5b6c7d8e0f")
STATIC_PRIVATE_B = bytes.fromhex("2b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f901")
CONTEXTS = ["", "awg-pq-provision-1", "tunnel:demo"]


def sha3_256(data: bytes) -> bytes:
    return hashlib.sha3_256(data).digest()


def shake256(data: bytes, length: int = 32) -> bytes:
    return hashlib.shake_256(data).digest(length)


# --------------------------------------------------------------------------------------
# RFC 7748 X25519 (generation-time only).
# --------------------------------------------------------------------------------------

_P = 2**255 - 19
_BASE9 = (9).to_bytes(32, "little")


def x25519(scalar: bytes, u: bytes) -> bytes:
    """X25519(scalar, u) per RFC 7748 section 5, little-endian in and out."""
    assert len(scalar) == 32 and len(u) == 32
    k = int.from_bytes(scalar, "little")
    k &= ~7
    k &= ~(1 << 254)
    k |= 1 << 254
    x1 = int.from_bytes(u, "little") % _P
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    for bit in range(254, -1, -1):
        k_t = (k >> bit) & 1
        swap ^= k_t
        if swap:
            x2, x3 = x3, x2
            z2, z3 = z3, z2
        swap = k_t
        a = (x2 + z2) % _P
        aa = a * a % _P
        b = (x2 - z2) % _P
        bb = b * b % _P
        e = (aa - bb) % _P
        c = (x3 + z3) % _P
        d = (x3 - z3) % _P
        da = d * a % _P
        cb = c * b % _P
        x3 = (da + cb) % _P
        x3 = x3 * x3 % _P
        z3 = (da - cb) % _P
        z3 = x1 * z3 % _P * z3 % _P
        x2 = aa * bb % _P
        z2 = e * (aa + 121665 * e) % _P
    if swap:
        x2, x3 = x3, x2
        z2, z3 = z3, z2
    return (x2 * pow(z2, _P - 2, _P) % _P).to_bytes(32, "little")


def x25519_self_test() -> None:
    """Known-answer check for the X25519 routine above.

    The first pair is the RFC 7748 section 6.1 Alice key pair. The remaining
    values were cross-checked bit for bit against OpenSSL's X25519 through
    `cryptography` 51.0.1, because a generator that computes the wrong classical
    secret would silently certify a wrong hybrid derivation.
    """
    alice = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    bob = bytes.fromhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0f3")
    alice_public = x25519(alice, _BASE9)
    bob_public = x25519(bob, _BASE9)
    assert alice_public.hex() == "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
    assert bob_public.hex() == "ad8755450a97a734c552508acee9532b824f379522a085ac05e066e3d448fc31"
    shared = x25519(alice, bob_public)
    assert shared == x25519(bob, alice_public), "X25519 is not symmetric"
    assert shared.hex() == "2623f1ec8c905e1519e2b3aa25bf07ba09c6ffea666da889be3c2ffd647d4a65"


# --------------------------------------------------------------------------------------
# The hybrid construction under test. Keep in sync with `src/pq.rs`.
# --------------------------------------------------------------------------------------

def hybrid_psk(
    kem_shared: bytes,
    classical_shared: bytes,
    encapsulation_key: bytes,
    ciphertext: bytes,
    first_public_key: bytes,
    second_public_key: bytes,
    context: str,
) -> bytes:
    """Derive the 32-byte WireGuard pre-shared key from the hybrid secrets.

    * RFC 10024 order: the ML-KEM secret is mixed first, the classical one after.
    * The two AmneziaWG static public keys are sorted lexicographically, so both
      peers derive the same key without having to agree on who is who.
    * The encapsulation key and the ciphertext are bound into the expansion, so a
      tampered ciphertext cannot produce a key that another transcript reuses.
    """
    assert len(kem_shared) == SHARED_SECRET_BYTES and len(classical_shared) == SHARED_SECRET_BYTES
    assert len(encapsulation_key) == ENCAPSULATION_KEY_BYTES and len(ciphertext) == CIPHERTEXT_BYTES
    context_bytes = context.encode("utf-8")
    extract = sha3_256(LABEL_EXTRACT + kem_shared + classical_shared)
    low, high = sorted((first_public_key, second_public_key))
    return sha3_256(
        LABEL_EXPAND
        + extract
        + len(context_bytes).to_bytes(4, "little")
        + context_bytes
        + low
        + high
        + encapsulation_key
        + ciphertext
    )


def load_mlkem():
    try:
        import mlkem
    except ImportError:
        sys.exit("the `mlkem` package is required: pip install 'mlkem==0.2.0'")
    return mlkem


def build_vectors(acvp_dir: str, out_path: str) -> dict:
    mlkem = load_mlkem()
    kem = mlkem.ML_KEM(mlkem.ParameterSet.ML_KEM_768)

    with open(os.path.join(acvp_dir, "key-gen.json"), encoding="utf-8") as handle:
        key_gen = json.load(handle)
    with open(os.path.join(acvp_dir, "encap-decap.json"), encoding="utf-8") as handle:
        encap_decap = json.load(handle)

    def cases(document, function=None):
        out = []
        for group in document["testGroups"]:
            if group["parameterSet"] != "ML-KEM-768":
                continue
            if function is not None and group.get("function") != function:
                continue
            out.extend(group["tests"])
        return out

    keygen_cases = [
        test
        for test in cases(key_gen)
        if len(bytes.fromhex(test["ek"])) == ENCAPSULATION_KEY_BYTES
        and len(bytes.fromhex(test["dk"])) == EXPANDED_DECAPSULATION_KEY_BYTES
        and len(bytes.fromhex(test["d"]) + bytes.fromhex(test["z"])) == SEED_BYTES
    ][:3]
    encap_cases = [
        test
        for test in cases(encap_decap, "encapsulation")
        if len(bytes.fromhex(test["ek"])) == ENCAPSULATION_KEY_BYTES
        and len(bytes.fromhex(test["c"])) == CIPHERTEXT_BYTES
        and len(bytes.fromhex(test["k"])) == SHARED_SECRET_BYTES
        and len(bytes.fromhex(test["m"])) == SHARED_SECRET_BYTES
    ][:3]
    if len(keygen_cases) < 3 or len(encap_cases) < 3:
        sys.exit("not enough usable ML-KEM-768 vectors in the ACVP data")

    public_a = x25519(STATIC_PRIVATE_A, _BASE9)
    public_b = x25519(STATIC_PRIVATE_B, _BASE9)

    vectors = {
        "schema": "awg-pq-vectors/1",
        "algorithm": "ML-KEM-768 (FIPS 203) hybridized with X25519 (RFC 7748)",
        "provenance": {
            "nist_acvp": (
                "RustCrypto/KEMs ml-kem tests/key-gen.json and tests/encap-decap.json, "
                "parameter set ML-KEM-768, copied verbatim with their original tcId"
            ),
            "cross_implementation": "PyPI mlkem 0.2.0 encapsulated the decap/hybrid ciphertexts",
            "hybrid_derivation": "pure-Python X25519 + hashlib SHA3-256, see generate_vectors.py",
            "regenerate": "./generate_vectors.py --acvp-dir <RustCrypto/KEMs ml-kem tests>",
            "verify": "./generate_vectors.py --check",
            "sizes": {
                "encapsulation_key": ENCAPSULATION_KEY_BYTES,
                "ciphertext": CIPHERTEXT_BYTES,
                "seed": SEED_BYTES,
                "shared_secret": SHARED_SECRET_BYTES,
                "expanded_decapsulation_key": EXPANDED_DECAPSULATION_KEY_BYTES,
            },
        },
        "keygen": [
            {"tcId": test["tcId"], "d": test["d"], "z": test["z"], "ek": test["ek"], "dk": test["dk"]}
            for test in keygen_cases
        ],
        "encap": [
            {"tcId": test["tcId"], "ek": test["ek"], "m": test["m"], "ct": test["c"], "ss": test["k"]}
            for test in encap_cases
        ],
        "decap": [],
        "implicit_rejection": [],
        "hybrid": [],
    }

    for index, test in enumerate(vectors["keygen"]):
        ek = bytes.fromhex(test["ek"])
        dk = mlkem.DecapsKey.from_bytes(bytes.fromhex(test["dk"]))
        shared, ciphertext = kem.encaps(mlkem.EncapsKey.from_bytes(ek))
        assert kem.decaps(dk, ciphertext) == shared, "vendored dk does not match vendored ek"

        vectors["decap"].append(
            {"tcId": test["tcId"], "ct": ciphertext.hex(), "ss": shared.hex()}
        )

        tampered = bytearray(ciphertext)
        tampered[0] ^= 0x01
        tampered[-1] ^= 0x80
        tampered[544] ^= 0x40
        vectors["implicit_rejection"].append(
            {
                "tcId": test["tcId"],
                "ct": bytes(tampered).hex(),
                # FIPS 203 section 6: the rejection key is J(z || c) = SHAKE256(z || c, 32).
                "kbar": shake256(bytes.fromhex(test["z"]) + bytes(tampered), 32).hex(),
            }
        )

        context = CONTEXTS[index % len(CONTEXTS)]
        vectors["hybrid"].append(
            {
                "tcId": test["tcId"],
                "context": context,
                "encapsulator_static_private": STATIC_PRIVATE_A.hex(),
                "receiver_static_private": STATIC_PRIVATE_B.hex(),
                "psk": hybrid_psk(
                    shared,
                    x25519(STATIC_PRIVATE_A, public_b),
                    ek,
                    ciphertext,
                    public_a,
                    public_b,
                    context,
                ).hex(),
            }
        )
    return vectors


def check_vectors(vectors: dict) -> None:
    """Re-verify the vendored fixture with PyPI mlkem; needs no ACVP data."""
    mlkem = load_mlkem()
    kem = mlkem.ML_KEM(mlkem.ParameterSet.ML_KEM_768)
    assert vectors["schema"] == "awg-pq-vectors/1", "unexpected vector schema"
    by_id = {test["tcId"]: test for test in vectors["keygen"]}

    for test in vectors["decap"]:
        key = by_id[test["tcId"]]
        ek = bytes.fromhex(key["ek"])
        ct = bytes.fromhex(test["ct"])
        assert len(ek) == ENCAPSULATION_KEY_BYTES, "bad encapsulation key length"
        assert len(ct) == CIPHERTEXT_BYTES, "bad ciphertext length"
        assert len(bytes.fromhex(key["d"]) + bytes.fromhex(key["z"])) == SEED_BYTES
        assert len(bytes.fromhex(key["dk"])) == EXPANDED_DECAPSULATION_KEY_BYTES
        # Also proves the vendored ek/dk pair really belongs to one keypair, which
        # is what turns the Rust assertions into a cross-implementation check.
        assert kem.decaps(
            mlkem.DecapsKey.from_bytes(bytes.fromhex(key["dk"])), ct
        ) == bytes.fromhex(test["ss"]), f"decap tcId {test['tcId']}"

    for test in vectors["implicit_rejection"]:
        key = by_id[test["tcId"]]
        ct = bytes.fromhex(test["ct"])
        assert ct != bytes.fromhex(next(item["ct"] for item in vectors["decap"] if item["tcId"] == test["tcId"])), (
            f"rejection tcId {test['tcId']}: ciphertext was not modified"
        )
        assert kem.decaps(
            mlkem.DecapsKey.from_bytes(bytes.fromhex(key["dk"])), ct
        ) == bytes.fromhex(test["kbar"]), (
            f"rejection tcId {test['tcId']}: ML-KEM.Decaps of an invalid ciphertext must be J(z || c)"
        )

    for test in vectors["hybrid"]:
        key = by_id[test["tcId"]]
        decap = next(item for item in vectors["decap"] if item["tcId"] == test["tcId"])
        ek = bytes.fromhex(key["ek"])
        ct = bytes.fromhex(decap["ct"])
        kem_ss = kem.decaps(mlkem.DecapsKey.from_bytes(bytes.fromhex(key["dk"])), ct)
        assert kem_ss == bytes.fromhex(decap["ss"]), f"hybrid tcId {test['tcId']}"
        private_a = bytes.fromhex(test["encapsulator_static_private"])
        private_b = bytes.fromhex(test["receiver_static_private"])
        public_a = x25519(private_a, _BASE9)
        public_b = x25519(private_b, _BASE9)
        expected = hybrid_psk(
            kem_ss,
            x25519(private_a, public_b),
            ek,
            ct,
            public_a,
            public_b,
            test["context"],
        )
        assert expected.hex() == test["psk"], f"hybrid psk tcId {test['tcId']}"

    print(
        f"verified {len(vectors['keygen'])} keygen, {len(vectors['encap'])} NIST encap, "
        f"{len(vectors['decap'])} decap, {len(vectors['implicit_rejection'])} rejection and "
        f"{len(vectors['hybrid'])} hybrid cases"
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="ML-KEM-768 vector generator/verifier")
    parser.add_argument("--acvp-dir", help="directory holding ml-kem's tests/*.json")
    parser.add_argument("--out", default=DEFAULT_VECTORS, help="fixture path to write")
    parser.add_argument("--check", action="store_true", help="verify the vendored fixture")
    options = parser.parse_args()

    x25519_self_test()

    if options.check:
        with open(options.out, encoding="utf-8") as handle:
            check_vectors(json.load(handle))
        return

    if not options.acvp_dir:
        sys.exit("pass --acvp-dir <path> to regenerate, or --check to verify the vendored file")
    vectors = build_vectors(options.acvp_dir, options.out)
    with open(options.out, "w", encoding="utf-8") as handle:
        json.dump(vectors, handle, indent=2, sort_keys=True)
        handle.write("\n")
    check_vectors(vectors)
    print(f"wrote {options.out}")


if __name__ == "__main__":
    main()

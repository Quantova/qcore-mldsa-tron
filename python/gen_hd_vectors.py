"""Generate and self check the QCore ML-DSA HD derivation vectors.

Uses the canonical BIP-39 test mnemonic so anyone can reproduce the exact
addresses. Checks that derivation is deterministic across two runs and that each
derived key signs and verifies.

Author Paul O'Neil, founder of Quantova.
"""
import hashlib
import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import mldsa

import qcore_hd as hd
import qcore_mldsa as q

TEST_MNEMONIC = ("abandon abandon abandon abandon abandon abandon "
                 "abandon abandon abandon abandon abandon about")
OUT = Path(__file__).resolve().parent.parent / "vectors"


def main():
    paths = [(0, 0, 0), (0, 0, 1), (0, 0, 2), (1, 0, 0), (5, 0, 9)]
    cases, ok = [], 0
    for account, change, index in paths:
        seed, pk, addr = hd.derive_account(TEST_MNEMONIC, account, change, index)
        seed2, pk2, addr2 = hd.derive_account(TEST_MNEMONIC, account, change, index)
        deterministic = (seed == seed2 and pk == pk2 and addr == addr2)

        sk = mldsa.MLDSA44PrivateKey.from_seed_bytes(seed)
        msg = hashlib.sha256(f"qcore-hd-{account}-{change}-{index}".encode()).digest()
        sig = sk.sign(msg)
        signs = q.verify(pk, msg, sig, "ML-DSA-44")

        if deterministic and signs and len(pk) == 1312:
            ok += 1
        cases.append({
            "path": f"m/44'/195'/{account}'/{change}'/{index}'",
            "ml_dsa_seed": seed.hex(),
            "public_key": pk.hex(),
            "pq_address": addr,
            "deterministic": deterministic,
            "signs_and_verifies": signs,
        })

    corpus = {
        "name": "QCore ML-DSA HD derivation vectors for TRON",
        "author": "Paul O'Neil, founder of Quantova",
        "standard": "NIST FIPS 204 ML-DSA, BIP-39, SLIP-0010 ed25519 node",
        "derivation": "m/44'/195'/account'/change'/index', hardened at every level",
        "mnemonic": TEST_MNEMONIC,
        "count": len(cases), "cases": cases,
    }
    (OUT / "qcore_hd_vectors.json").write_text(json.dumps(corpus, indent=2))

    print(f"HD self check, {ok} of {len(cases)} paths deterministic and signing")
    for c in cases:
        print(" ", c["path"], c["pq_address"])
    if ok != len(cases):
        raise SystemExit("an HD path was not deterministic or did not sign")
    print("all HD paths deterministic and verifying")


if __name__ == "__main__":
    main()

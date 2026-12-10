"""Generate and self check the QCore composite hybrid vectors.

A composite passes only when both the secp256k1 and the ML-DSA half verify over
the same target. The negative cases prove that breaking either half, changing the
target, or swapping either public key is rejected.

Author Paul O'Neil, founder of Quantova.
"""
import hashlib
import json
from pathlib import Path

import qcore_hybrid as h

OUT = Path(__file__).resolve().parent.parent / "vectors"


def main():
    ecdsa, ml = h.generate_keypair()
    ec_pk, ml_pk = h.composite_public_key(ecdsa, ml)
    other_ecdsa, other_ml = h.generate_keypair()
    other_ec_pk, other_ml_pk = h.composite_public_key(other_ecdsa, other_ml)

    target = hashlib.sha256(b"qcore-hybrid-target").digest()
    ec_sig, ml_sig = h.sign(ecdsa, ml, target)
    bad_ml = bytearray(ml_sig); bad_ml[0] ^= 0x01
    bad_ec = bytearray(ec_sig); bad_ec[-1] ^= 0x01
    other_target = hashlib.sha256(b"different").digest()

    trials = [
        ("both_valid", ec_pk, ml_pk, target, ec_sig, bytes(ml_sig), True),
        ("ml_half_broken", ec_pk, ml_pk, target, ec_sig, bytes(bad_ml), False),
        ("ecdsa_half_broken", ec_pk, ml_pk, target, bytes(bad_ec), ml_sig, False),
        ("wrong_target", ec_pk, ml_pk, other_target, ec_sig, ml_sig, False),
        ("swapped_ml_key", ec_pk, other_ml_pk, target, ec_sig, ml_sig, False),
        ("swapped_ecdsa_key", other_ec_pk, ml_pk, target, ec_sig, ml_sig, False),
    ]

    cases, fails = [], 0
    for name, ecp, mlp, tgt, es, ms, want in trials:
        got = h.verify(ecp, mlp, tgt, es, ms)
        if got != want:
            fails += 1
        cases.append({"case": name, "expected": "valid" if want else "reject",
                      "result": "valid" if got else "reject"})

    addr = h.composite_address(ec_pk, ml_pk)[1]
    corpus = {
        "name": "QCore composite hybrid vectors for TRON, secp256k1 bound to ML-DSA",
        "author": "Paul O'Neil, founder of Quantova",
        "note": "a composite passes only when both halves verify over the same target",
        "composite_address": addr, "count": len(cases), "cases": cases,
    }
    (OUT / "qcore_hybrid_vectors.json").write_text(json.dumps(corpus, indent=2))

    print(f"hybrid self check, {len(cases) - fails} of {len(cases)} behave as labelled")
    for c in cases:
        print(" ", c["case"], c["expected"], "->", c["result"])
    if fails:
        raise SystemExit("a hybrid case did not behave as labelled")
    print("all hybrid cases behave as labelled")


if __name__ == "__main__":
    main()

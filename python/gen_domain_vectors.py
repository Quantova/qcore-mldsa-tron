"""Prove the QCore domain separation.

For every channel a signature made with that channel's context verifies under the
same context, and is rejected under every other channel's context and under the
empty context that plain TIP-899 uses. That is cross purpose replay closed at the
verifier.

Author Paul O'Neil, founder of Quantova.
"""
import hashlib
import json
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import mldsa

import qcore_domain as dsep

OUT = Path(__file__).resolve().parent.parent / "vectors"


def main():
    sk = mldsa.MLDSA44PrivateKey.generate()
    pk = sk.public_key()
    target = hashlib.sha256(b"qcore-domain-target").digest()

    cases, fails = [], 0
    channels = list(dsep.CONTEXT)
    for signed_as in channels:
        sig = dsep.sign(sk, target, signed_as)
        # correct channel verifies
        if not dsep.verify(pk, target, sig, signed_as):
            fails += 1
        cases.append({"signed_as": signed_as, "checked_as": signed_as, "expected": "valid",
                      "result": "valid" if dsep.verify(pk, target, sig, signed_as) else "reject"})
        # every other channel rejects
        for other in channels:
            if other == signed_as:
                continue
            ok = dsep.verify(pk, target, sig, other)
            if ok:
                fails += 1
            cases.append({"signed_as": signed_as, "checked_as": other, "expected": "reject",
                          "result": "valid" if ok else "reject"})
        # the empty context that plain TIP-899 uses rejects it too
        try:
            pk.verify(sig, target)
            empty_ok = True
        except InvalidSignature:
            empty_ok = False
        if empty_ok:
            fails += 1
        cases.append({"signed_as": signed_as, "checked_as": "empty_context", "expected": "reject",
                      "result": "valid" if empty_ok else "reject"})

    corpus = {
        "name": "QCore ML-DSA domain separation proof for TRON",
        "author": "Paul O'Neil, founder of Quantova",
        "mechanism": "FIPS 204 ML-DSA context string, one label per channel",
        "contexts": {k: v.decode() for k, v in dsep.CONTEXT.items()},
        "count": len(cases), "cases": cases,
    }
    (OUT / "qcore_domain_vectors.json").write_text(json.dumps(corpus, indent=2))

    print(f"domain separation, {len(cases) - fails} of {len(cases)} behave as labelled")
    if fails:
        raise SystemExit("a domain separation case did not behave as labelled")
    print("every cross purpose check is rejected, every matching check passes")


if __name__ == "__main__":
    main()

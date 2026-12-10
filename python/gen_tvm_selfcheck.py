"""Self check the QCore TVM precompile input.

Takes a committed positive vector, lays it out as the VerifyMlDsa44 precompile
input, confirms the length and that it reads back to the same bytes, and that the
bytes carried in the input verify. A flipped byte in the input no longer verifies,
so a contract calling the precompile with this layout gets the right answer.

Author Paul O'Neil, founder of Quantova.
"""
import json
from pathlib import Path

import qcore_mldsa as q
import qcore_tvm as tvm

ROOT = Path(__file__).resolve().parent.parent


def main():
    corpus = json.loads((ROOT / "vectors" / "tip899_mldsa44_vectors.json").read_text())
    case = next(c for c in corpus["cases"] if c["expected"] == "valid")
    pk = bytes.fromhex(case["public_key"])
    msg = bytes.fromhex(case["message"])
    sig = bytes.fromhex(case["signature"])

    data = tvm.encode_verify_input(msg, sig, pk)
    m2, s2, p2 = tvm.decode_verify_input(data)

    checks = {
        "input_length_3764": len(data) == tvm.INPUT_LEN,
        "round_trips": (m2 == msg and s2 == sig and p2 == pk),
        "carried_bytes_verify": q.verify(p2, m2, s2, "ML-DSA-44"),
        "precompile_address": tvm.VERIFY_MLDSA44_PRECOMPILE == 0x02000018,
    }

    # a flipped byte anywhere in the signature slot no longer verifies
    bad = bytearray(data)
    bad[tvm.MSG_LEN] ^= 0x01
    mb, sb, pb = tvm.decode_verify_input(bytes(bad))
    checks["tampered_input_rejected"] = not q.verify(pb, mb, sb, "ML-DSA-44")

    for k, v in checks.items():
        print(" ", k, v)
    if not all(checks.values()):
        raise SystemExit("TVM precompile input self check failed")
    print("TVM precompile input self check clean")


if __name__ == "__main__":
    main()

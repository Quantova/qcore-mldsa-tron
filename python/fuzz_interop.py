"""Cross-implementation fuzz for ML-DSA-44 at scale.

Generates many random keys and messages, signs each with OpenSSL, and confirms
OpenSSL accepts the signature and rejects a one-bit tamper, then hands the whole
batch to noble through js/verify_file.mjs and confirms noble accepts every one and
derives the same address. This exercises far more key and message material than
the fixed corpus, so a rare encoding edge between the two implementations would
show up here. Nothing is committed, the batch is generated fresh each run.

Author Paul O'Neil, founder of Quantova.
"""
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import qcore_mldsa as q

N = int(os.environ.get("FUZZ_N", "100"))
JS = Path(__file__).resolve().parent.parent / "js" / "verify_file.mjs"


def main():
    cases = []
    openssl_fail = 0
    for _ in range(N):
        sk, pk = q.generate_keypair("ML-DSA-44")
        msg = os.urandom(32)
        sig = q.sign(sk, msg, "ML-DSA-44")
        # OpenSSL accepts its own signature and rejects a one-bit tamper
        if not q.verify(pk, msg, sig, "ML-DSA-44"):
            openssl_fail += 1
        bad = bytearray(sig); bad[0] ^= 0x01
        if q.verify(pk, msg, bytes(bad), "ML-DSA-44"):
            openssl_fail += 1
        ahex, _ = q.tron_address(pk)
        cases.append({"public_key": pk.hex(), "message": msg.hex(),
                      "signature": sig.hex(), "pq_address_hex": ahex, "expected": "valid"})

    print(f"OpenSSL side: {N} random cases, {openssl_fail} failures")
    if openssl_fail:
        raise SystemExit("OpenSSL did not behave as expected")

    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
        json.dump({"cases": cases}, f)
        corpus_path = f.name

    try:
        r = subprocess.run(["node", str(JS), corpus_path], capture_output=True, text=True)
        print("noble side:", r.stdout.strip() or r.stderr.strip())
        if r.returncode != 0:
            raise SystemExit("noble did not accept every case")
    finally:
        os.unlink(corpus_path)

    print(f"CROSS-IMPLEMENTATION FUZZ CLEAN over {N} random cases")


if __name__ == "__main__":
    sys.exit(main())

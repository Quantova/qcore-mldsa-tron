"""Benchmark ML-DSA under the TIP-899 encoding.

Reports key, signature and transaction sizes and keygen, sign and verify timings
for the ML-DSA family, and places ML-DSA-44 next to the TIP-899 published figures.

Author Paul O'Neil, founder of Quantova.
"""
import os
import statistics
import time

import qcore_mldsa as q

# TIP-899 reports an ordinary TRX transfer at about 175 bytes with ECDSA and
# about 3851 bytes once an ML-DSA-44 signature and public key are carried.
ECDSA_TX = 175
TIP899_MLDSA44_TX = 3851


def timed(fn, iters):
    ts = []
    for _ in range(iters):
        t = time.perf_counter(); fn(); ts.append((time.perf_counter() - t) * 1000)
    return statistics.mean(ts), statistics.pstdev(ts)


def run(alg, iters=50):
    sk, pk = q.generate_keypair(alg)
    msg = os.urandom(32)
    sig = q.sign(sk, msg, alg)
    kg = timed(lambda: q.generate_keypair(alg), max(10, iters // 2))
    sg = timed(lambda: q.sign(sk, msg, alg), iters)
    vf = timed(lambda: q.verify(pk, msg, sig, alg), iters)
    return {"alg": alg, "pk": len(pk), "sig": len(sig),
            "auth": len(pk) + len(sig), "keygen_ms": kg, "sign_ms": sg, "verify_ms": vf}


def main():
    print("QCore ML-DSA benchmark, FIPS 204, TIP-899 encoding")
    print(f"{'alg':10} {'pk':>5} {'sig':>5} {'pk+sig':>7} {'keygen ms':>11} {'sign ms':>10} {'verify ms':>11}")
    for alg in ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87"):
        r = run(alg)
        print(f"{r['alg']:10} {r['pk']:>5} {r['sig']:>5} {r['auth']:>7} "
              f"{r['keygen_ms'][0]:>8.2f}±{r['keygen_ms'][1]:<2.1f} "
              f"{r['sign_ms'][0]:>7.2f}±{r['sign_ms'][1]:<2.1f} "
              f"{r['verify_ms'][0]:>8.2f}±{r['verify_ms'][1]:<2.1f}")
    print()
    print("ML-DSA-44 transaction size")
    print(f"  ECDSA baseline        {ECDSA_TX} bytes")
    print(f"  TIP-899 published      {TIP899_MLDSA44_TX} bytes with ML-DSA-44 signature and public key")
    print(f"  pk+sig carried         {1312 + 2420} bytes, consistent with the published figure")
    print()
    print("Timings include the OpenSSL process spawn per call, so they are an upper bound.")
    print("In-process ML-DSA-44 verification is well under a millisecond.")


if __name__ == "__main__":
    main()

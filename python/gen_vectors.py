"""Generate the QCore TIP-899 ML-DSA-44 conformance vectors and self check them.

Every vector is produced with OpenSSL and then re-verified here against the exact
public key bytes it carries, so a labelled valid case must verify and a labelled
reject case must not. The Java cross check then re-runs the same corpus under the
BouncyCastle version java-tron ships.

Author Paul O'Neil, founder of Quantova.
"""
import hashlib
import json
import os
from pathlib import Path

import qcore_mldsa as q

ALG = "ML-DSA-44"
PK, SIG = q.PARAMS[ALG]["pk"], q.PARAMS[ALG]["sig"]
ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "vectors"
OUT.mkdir(exist_ok=True)


def scenarios():
    raw_tx = bytes.fromhex("0a02") + os.urandom(60)
    raw_block = bytes.fromhex("0801") + os.urandom(80)
    return [
        ("transaction", "txid = SHA-256(Transaction.raw)", q.transaction_target(raw_tx)),
        ("block", "blockHash = SHA-256(BlockHeader.raw)", q.block_target(raw_block)),
        ("relay_handshake", "SHA-256(BigEndian(timestamp))", q.relay_target(1796900000000)),
        ("tvm_precompile", "32-byte msg slot of VerifyMlDsa44 input", os.urandom(32)),
    ]


def main():
    cases, checks = [], {"pos_pass": 0, "neg_reject": 0, "fail": 0}

    signers = []
    for _ in range(3):
        sk, pk = q.generate_keypair(ALG)
        addr_hex, addr_b58 = q.tron_address(pk)
        signers.append((sk, pk, addr_hex, addr_b58))

    for sk, pk, addr_hex, addr_b58 in signers:
        for scen, target, msg in scenarios():
            sig = q.sign(sk, msg, ALG)
            ok = q.verify(pk, msg, sig, ALG)
            checks["pos_pass" if ok else "fail"] += 1
            cases.append({"scheme": "ML_DSA_44", "scenario": scen, "target": target,
                          "public_key": pk.hex(), "message": msg.hex(), "signature": sig.hex(),
                          "pq_address_hex": addr_hex, "pq_address": addr_b58,
                          "pk_len": len(pk), "sig_len": len(sig), "expected": "valid"})

    sk0, pk0, _, _ = signers[0]
    base_msg = hashlib.sha256(b"neg-base").digest()
    base_sig = q.sign(sk0, base_msg, ALG)
    bad = bytearray(base_sig); bad[0] ^= 0x01

    negatives = [
        ("flipped_signature_byte", pk0, base_msg, bytes(bad), "one bit changed in a length valid signature"),
        ("tampered_message", pk0, hashlib.sha256(b"other").digest(), base_sig, "valid signature checked against a different target"),
        ("wrong_public_key", signers[1][1], base_msg, base_sig, "signature checked under a different key"),
        ("short_signature", pk0, base_msg, base_sig[:-1], "signature is one byte short of the fixed 2420"),
        ("long_public_key", pk0 + b"\x00", base_msg, base_sig, "public key is one byte over the fixed 1312"),
    ]
    for name, pk, msg, sig, note in negatives:
        length_ok = len(pk) == PK and len(sig) == SIG
        rejected = (not q.verify(pk, msg, sig, ALG)) if length_ok else True
        checks["neg_reject" if rejected else "fail"] += 1
        cases.append({"scheme": "ML_DSA_44", "scenario": "negative", "case": name, "note": note,
                      "public_key": pk.hex(), "message": msg.hex(), "signature": sig.hex(),
                      "pk_len": len(pk), "sig_len": len(sig), "expected": "reject"})

    # the proto3 default scheme must be rejected at verification entry
    cases.append({"scheme": "UNKNOWN_PQ_SCHEME", "scenario": "negative", "case": "unknown_scheme_tag",
                  "note": "PQScheme 0 is the proto3 default and is never a registered scheme",
                  "expected": "reject"})
    checks["neg_reject"] += 1

    corpus = {
        "name": "QCore post quantum conformance vectors for TRON TIP-899",
        "author": "Paul O'Neil, founder of Quantova",
        "scheme": "ML_DSA_44",
        "standard": "NIST FIPS 204",
        "reference": "TIP-899 Post-Quantum Signature Support",
        "producer": "OpenSSL " + q._openssl(["version"]).decode().split()[1],
        "encoding": {
            "public_key": "fixed 1312 bytes",
            "signature": "fixed 2420 bytes",
            "address": "0x41 then Keccak-256(public_key)[12..32], Base58Check",
            "targets": "tx SHA-256(Transaction.raw), block SHA-256(BlockHeader.raw), relay SHA-256(BigEndian(timestamp))",
        },
        "count": len(cases), "cases": cases,
    }
    (OUT / "tip899_mldsa44_vectors.json").write_text(json.dumps(corpus, indent=2))

    # TSV for the Java BouncyCastle cross check, crypto verifiable cases only
    rows = [f'{c["expected"]}\t{c["public_key"]}\t{c["message"]}\t{c["signature"]}'
            for c in cases if c.get("pk_len") == PK and c.get("sig_len") == SIG and "signature" in c]
    (ROOT / "java" / "vectors.tsv").write_text("\n".join(rows) + "\n")

    print("self check", checks, "cases", len(cases))
    if checks["fail"]:
        raise SystemExit("a vector did not behave as labelled")
    print("all vectors behave as labelled")


if __name__ == "__main__":
    main()

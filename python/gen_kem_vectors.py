"""Self check the QCore hybrid handshake.

Proves the two sides derive the same secret, and that tampering with the
ciphertext or the X25519 ephemeral public key changes the responder secret, so a
man in the middle cannot swap either value. The ciphertext case also shows the
secret genuinely depends on the ML-KEM exchange, not the classical one alone.

Author Paul O'Neil, founder of Quantova.
"""
import json
from pathlib import Path

import qcore_kem as kem

OUT = Path(__file__).resolve().parent.parent / "vectors"


def main():
    setup = kem.responder_setup()
    try:
        msg, secret_i = kem.initiator(setup["x25519_pub"], setup["mlkem_pub"])
        secret_r = kem.responder_complete(setup, msg)
        match = secret_i == secret_r

        bad_ct = dict(msg); b = bytearray(msg["ciphertext"]); b[-1] ^= 0x01
        bad_ct["ciphertext"] = bytes(b)
        ct_mismatch = kem.responder_complete(setup, bad_ct) != secret_i

        bad_x = dict(msg); b = bytearray(msg["x25519_eph_pub"]); b[0] ^= 0x01
        bad_x["x25519_eph_pub"] = bytes(b)
        x_mismatch = kem.responder_complete(setup, bad_x) != secret_i
    finally:
        setup["kem"].free()

    checks = {"roundtrip_match": match,
              "tampered_ciphertext_rejected": ct_mismatch,
              "tampered_x25519_rejected": x_mismatch}

    corpus = {
        "name": "QCore hybrid handshake self check for TRON",
        "author": "Paul O'Neil, founder of Quantova",
        "scheme": "X25519 with ML-KEM-768, FIPS 203, HKDF-SHA256 combiner",
        "secret_bytes": len(secret_i),
        "checks": checks,
    }
    (OUT / "qcore_kem_selfcheck.json").write_text(json.dumps(corpus, indent=2))

    for k, v in checks.items():
        print(" ", k, v)
    if not all(checks.values()):
        raise SystemExit("hybrid handshake self check failed")
    print("hybrid handshake self check clean")


if __name__ == "__main__":
    main()

"""Self check the QCore off-chain message signing.

Proves a message signature verifies, a tampered message and a wrong key are
rejected, and, the point of the design, that an off-chain signature is rejected
under the on-chain transaction context, so it can never be replayed as a
transaction.

Author Paul O'Neil, founder of Quantova.
"""
from cryptography.hazmat.primitives.asymmetric import mldsa

import qcore_domain as dsep
import qcore_message as msg


def main():
    sk = mldsa.MLDSA44PrivateKey.generate()
    pk = sk.public_key()
    other = mldsa.MLDSA44PrivateKey.generate().public_key()
    message = "Sign in to the dapp at 2026-12-10"

    signature = msg.sign_message(sk, message)

    checks = {
        "verifies": msg.verify_message(pk, message, signature),
        "tampered_message_rejected": not msg.verify_message(pk, message + "!", signature),
        "wrong_key_rejected": not msg.verify_message(other, message, signature),
        # cross boundary: the off-chain signature must not verify as a transaction
        "not_replayable_as_transaction":
            not dsep.verify(pk, msg.message_target(message), signature, "transaction"),
    }

    for k, v in checks.items():
        print(" ", k, v)
    if not all(checks.values()):
        raise SystemExit("message signing self check failed")
    print("off-chain message signing self check clean")


if __name__ == "__main__":
    main()

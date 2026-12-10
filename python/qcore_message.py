"""QCore off-chain message signing for TRON with ML-DSA.

TIP-899 covers on-chain signatures only. Dapps also need an off-chain signature,
sign in with TRON and the like. QCore signs the TRON personal message digest with
ML-DSA under its own off-chain context, so the signature proves control of the
account without touching the chain, and because the context differs from every
on-chain channel an off-chain signature can never be replayed as a transaction, a
block, a handshake or a TVM check.

Author Paul O'Neil, founder of Quantova.
"""
from cryptography.exceptions import InvalidSignature
from Crypto.Hash import keccak

import qcore_domain as dsep

TRON_MESSAGE_PREFIX = b"\x19TRON Signed Message:\n"
OFFCHAIN_CONTEXT = dsep.CONTEXT["offchain"]


def message_target(message):
    if isinstance(message, str):
        message = message.encode("utf-8")
    h = keccak.new(digest_bits=256)
    h.update(TRON_MESSAGE_PREFIX + str(len(message)).encode("ascii") + message)
    return h.digest()


def sign_message(private_key, message):
    return private_key.sign(message_target(message), context=OFFCHAIN_CONTEXT)


def verify_message(public_key, message, signature):
    try:
        public_key.verify(signature, message_target(message), context=OFFCHAIN_CONTEXT)
        return True
    except InvalidSignature:
        return False

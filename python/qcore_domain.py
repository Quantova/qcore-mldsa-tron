"""QCore domain separation for ML-DSA signatures on TRON.

A bare TIP-899 signature carries no statement of what it is for, so the only
thing separating a transaction signature from a block or handshake signature is
the accident of the digest input. FIPS 204 ML-DSA takes a context string, so
QCore binds a purpose label as the context per channel. The verifier, which is
the real trust boundary for a witness identity or an account permission, then
requires the matching context, and a signature made for one channel cannot be
replayed on another.

Author Paul O'Neil, founder of Quantova.
"""
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import mldsa

CONTEXT = {
    "transaction": b"TRON/pq/tx/v1",
    "block": b"TRON/pq/block/v1",
    "relay_handshake": b"TRON/pq/relay/v1",
    "tvm": b"TRON/pq/tvm/v1",
    "offchain": b"TRON/pq/offchain/v1",
}


def sign(private_key, target32, channel):
    return private_key.sign(target32, context=CONTEXT[channel])


def verify(public_key, target32, signature, channel):
    try:
        public_key.verify(signature, target32, context=CONTEXT[channel])
        return True
    except InvalidSignature:
        return False

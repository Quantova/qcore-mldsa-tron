"""QCore hybrid handshake secret for the TRON node layer.

TIP-899 authenticates the handshake with a signature but leaves the key exchange
classical, so recorded node traffic can be decrypted once X25519 falls. This
derives the handshake secret from two key exchanges at once, X25519 and
ML-KEM-768 under FIPS 203, combined so the secret stays hidden unless both are
broken. The combiner binds the full transcript so neither public value nor the
ciphertext can be swapped without changing the secret.

Author Paul O'Neil, founder of Quantova.
"""
import oqs
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

KEM = "ML-KEM-768"
_LABEL = b"QCore TRON p2p hybrid handshake v1"


def _combine(ss_classical, ss_pq, transcript):
    # one secret out of both exchanges, the transcript binds the public values
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                info=_LABEL + transcript).derive(ss_classical + ss_pq)


def responder_setup():
    """A node's long term handshake material, X25519 key and an ML-KEM key."""
    x = X25519PrivateKey.generate()
    kem = oqs.KeyEncapsulation(KEM)
    mlkem_pub = kem.generate_keypair()
    return {"x25519_priv": x,
            "x25519_pub": x.public_key().public_bytes_raw(),
            "kem": kem, "mlkem_pub": mlkem_pub}


def initiator(responder_x25519_pub, responder_mlkem_pub):
    """Return (message to send, derived secret) for the dialling node."""
    eph = X25519PrivateKey.generate()
    ss_x = eph.exchange(X25519PublicKey.from_public_bytes(responder_x25519_pub))
    with oqs.KeyEncapsulation(KEM) as k:
        ct, ss_pq = k.encap_secret(responder_mlkem_pub)
    eph_pub = eph.public_key().public_bytes_raw()
    transcript = responder_x25519_pub + eph_pub + responder_mlkem_pub + ct
    secret = _combine(ss_x, ss_pq, transcript)
    return {"x25519_eph_pub": eph_pub, "ciphertext": ct}, secret


def responder_complete(setup, message):
    """The accepting node derives the same secret from the dial message."""
    ss_x = setup["x25519_priv"].exchange(
        X25519PublicKey.from_public_bytes(message["x25519_eph_pub"]))
    ss_pq = setup["kem"].decap_secret(message["ciphertext"])
    transcript = setup["x25519_pub"] + message["x25519_eph_pub"] + setup["mlkem_pub"] + message["ciphertext"]
    return _combine(ss_x, ss_pq, transcript)

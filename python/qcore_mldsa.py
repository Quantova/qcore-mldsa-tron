"""QCore ML-DSA for TRON.

A small reference for how Quantova uses ML-DSA to the NIST FIPS 204 standard on
TRON under TIP-899. ML-DSA is the finalised NIST lattice signature, so the
three parameter sets here are the production path, no draft schemes.

Author Paul O'Neil, founder of Quantova.
"""
import hashlib
import subprocess
import tempfile
from pathlib import Path

from Crypto.Hash import keccak
import base58

# FIPS 204 sizes. TIP-899 activates ML-DSA-44; the family is here because QCore
# uses the same code path at 65 and 87 for higher assurance deployments.
PARAMS = {
    "ML-DSA-44": {"scheme": 2, "pk": 1312, "sig": 2420, "seed": 32},
    "ML-DSA-65": {"scheme": None, "pk": 1952, "sig": 3309, "seed": 32},
    "ML-DSA-87": {"scheme": None, "pk": 2592, "sig": 4627, "seed": 32},
}

_SPKI_HEADER: dict[str, bytes] = {}


def _openssl(args, data=None):
    r = subprocess.run(["openssl", *args], input=data, capture_output=True)
    if r.returncode != 0 and not args[0] == "pkeyutl":
        raise RuntimeError(r.stderr.decode())
    return r.stdout


def _spki_header(alg):
    # the SubjectPublicKeyInfo prefix is constant per algorithm, so it is captured
    # once and reused to wrap any raw public key for verification
    if alg not in _SPKI_HEADER:
        with tempfile.TemporaryDirectory() as d:
            sk = Path(d) / "k.pem"
            _openssl(["genpkey", "-algorithm", alg, "-out", str(sk)])
            der = _openssl(["pkey", "-in", str(sk), "-pubout", "-outform", "DER"])
        _SPKI_HEADER[alg] = der[: -PARAMS[alg]["pk"]]
    return _SPKI_HEADER[alg]


def generate_keypair(alg="ML-DSA-44"):
    """Return (private_key_pem, raw_public_key) for a FIPS 204 ML-DSA key."""
    with tempfile.TemporaryDirectory() as d:
        sk = Path(d) / "sk.pem"
        _openssl(["genpkey", "-algorithm", alg, "-out", str(sk)])
        der = _openssl(["pkey", "-in", str(sk), "-pubout", "-outform", "DER"])
        pk = der[-PARAMS[alg]["pk"]:]
        if len(pk) != PARAMS[alg]["pk"]:
            raise ValueError("unexpected public key length")
        return sk.read_bytes(), pk


def sign(private_key_pem, message, alg="ML-DSA-44"):
    """Pure ML-DSA signature over message with an empty context, per FIPS 204."""
    with tempfile.TemporaryDirectory() as d:
        sk = Path(d) / "sk.pem"; sk.write_bytes(private_key_pem)
        m = Path(d) / "m.bin"; m.write_bytes(message)
        sig = _openssl(["pkeyutl", "-sign", "-inkey", str(sk), "-rawin", "-in", str(m)])
        if len(sig) != PARAMS[alg]["sig"]:
            raise ValueError("unexpected signature length")
        return sig


def verify(raw_public_key, message, signature, alg="ML-DSA-44"):
    """Verify against the given raw public key alone. Length is checked first."""
    if len(raw_public_key) != PARAMS[alg]["pk"] or len(signature) != PARAMS[alg]["sig"]:
        return False
    with tempfile.TemporaryDirectory() as d:
        pub = Path(d) / "pub.der"; pub.write_bytes(_spki_header(alg) + raw_public_key)
        m = Path(d) / "m.bin"; m.write_bytes(message)
        s = Path(d) / "s.bin"; s.write_bytes(signature)
        r = subprocess.run(
            ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(pub),
             "-keyform", "DER", "-rawin", "-in", str(m), "-sigfile", str(s)],
            capture_output=True)
        return r.returncode == 0 and b"Successfully" in r.stdout


def tron_address(raw_public_key):
    """TIP-899 address binding, 0x41 then Keccak-256(pk)[12..32], as a T-address."""
    h = keccak.new(digest_bits=256); h.update(raw_public_key)
    body = b"\x41" + h.digest()[12:32]
    checksum = hashlib.sha256(hashlib.sha256(body).digest()).digest()[:4]
    return body.hex(), base58.b58encode(body + checksum).decode()


def transaction_target(raw_transaction):
    return hashlib.sha256(raw_transaction).digest()


def block_target(raw_block_header):
    return hashlib.sha256(raw_block_header).digest()


def relay_target(timestamp_millis):
    return hashlib.sha256(int(timestamp_millis).to_bytes(8, "big")).digest()

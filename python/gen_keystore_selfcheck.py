"""Self check the QCore ML-DSA keystore.

Proves a round trip recovers the seed and the same address, a wrong passphrase is
rejected, and a single flipped ciphertext byte is rejected by the GCM tag. A small
scrypt work factor is used so the check runs fast, the default in qcore_keystore is
the keystore norm.

Author Paul O'Neil, founder of Quantova.
"""
from cryptography.exceptions import InvalidTag

import qcore_keystore as ks

TEST_N = 2 ** 14  # fast for the check, production uses the module default


def main():
    seed = bytes(range(32))
    passphrase = "correct horse battery staple"
    store = ks.create(seed, passphrase, n=TEST_N)

    checks = {}

    # round trip recovers the exact seed and the same address
    recovered = ks.load(store, passphrase)
    checks["round_trip_seed"] = recovered == seed
    checks["address_recovers"] = ks.address_of(store, passphrase) == store["address"]
    checks["seed_not_in_cleartext"] = seed.hex() not in store["crypto"]["ciphertext"]

    # a wrong passphrase is rejected
    try:
        ks.load(store, "wrong passphrase")
        checks["wrong_passphrase_rejected"] = False
    except InvalidTag:
        checks["wrong_passphrase_rejected"] = True

    # a tampered ciphertext is rejected by the GCM tag
    tampered = {**store, "crypto": {**store["crypto"]}}
    ct = bytearray(bytes.fromhex(store["crypto"]["ciphertext"]))
    ct[0] ^= 0x01
    tampered["crypto"]["ciphertext"] = bytes(ct).hex()
    try:
        ks.load(tampered, passphrase)
        checks["tampered_ciphertext_rejected"] = False
    except InvalidTag:
        checks["tampered_ciphertext_rejected"] = True

    for k, v in checks.items():
        print(" ", k, v)
    if not all(checks.values()):
        raise SystemExit("keystore self check failed")
    print("keystore self check clean")


if __name__ == "__main__":
    main()

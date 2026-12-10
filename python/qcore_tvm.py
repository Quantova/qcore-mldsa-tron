"""QCore TVM helpers for ML-DSA verification under TIP-899.

A contract verifies an ML-DSA-44 signature by calling the VerifyMlDsa44 precompile
at 0x02000018 with the bytes message, signature and public key laid end to end.
This builds that input in the exact TIP-899 layout and reads it back, so a dapp can
prepare the call off chain and be sure the bytes are right before they hit the
precompile. ML-DSA-44 is fixed length, so there is no padding to get wrong.

Author Paul O'Neil, founder of Quantova.
"""
VERIFY_MLDSA44_PRECOMPILE = 0x02000018
BATCH_VALIDATE_MLDSA44_PRECOMPILE = 0x02000019

MSG_LEN = 32
SIG_LEN = 2420
PK_LEN = 1312
INPUT_LEN = MSG_LEN + SIG_LEN + PK_LEN  # 3764


def encode_verify_input(message32, signature, public_key):
    if len(message32) != MSG_LEN:
        raise ValueError("message must be 32 bytes")
    if len(signature) != SIG_LEN:
        raise ValueError("ML-DSA-44 signature must be 2420 bytes")
    if len(public_key) != PK_LEN:
        raise ValueError("ML-DSA-44 public key must be 1312 bytes")
    return message32 + signature + public_key


def decode_verify_input(data):
    if len(data) != INPUT_LEN:
        raise ValueError("precompile input must be 3764 bytes")
    return data[:MSG_LEN], data[MSG_LEN:MSG_LEN + SIG_LEN], data[MSG_LEN + SIG_LEN:]

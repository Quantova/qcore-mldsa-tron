# QCore domain separation for TIP-899 ML-DSA signatures

Author Paul O'Neil, founder of Quantova.

## Motivation

A plain TIP-899 ML-DSA signature is made over a 32 byte target with an empty
context. Nothing in the signed input states what the signature is for, so the
separation between a transaction, a block, a relay handshake and a TVM check
rests only on the targets differing. The verifier, not the wallet, is the trust
boundary for a witness identity and for an account permission, so the purpose
belongs in what the verifier checks.

## Mechanism

FIPS 204 ML-DSA takes a context string. QCore binds a fixed purpose label as the
context, one per channel.

| channel | context |
| --- | --- |
| transaction | `TRON/pq/tx/v1` |
| block | `TRON/pq/block/v1` |
| relay handshake | `TRON/pq/relay/v1` |
| TVM | `TRON/pq/tvm/v1` |
| off-chain message | `TRON/pq/offchain/v1` |

The signer sets the context for its channel. The verifier requires the matching
context. A signature made for one channel does not verify on another.

## Activation

The context requirement turns on one way, through a chain parameter proposal at a
set height, in the same shape as the TIP-899 activation proposals. Before
activation the empty context rules hold, so historical signatures and pending
transactions verify unchanged. After activation the context is required on the
gated channels. The activation boundary is part of the vector set.

## Compatibility

This is additive to TIP-899. It does not change the key format, the address
derivation or the signature size. OpenSSL 3.5 or later, BouncyCastle 1.84 and
pyca cryptography all implement the FIPS 204 context, so every client adopts it
without a new primitive.

## Proof

`python/qcore_domain.py` and `python/gen_domain_vectors.py`. A signature made for
one channel verifies under its own context and is rejected under every other
channel context and under the empty context that plain TIP-899 uses, 20 of 20.

```
tip: <to be assigned>
title: Post-Quantum Node Transport with a Hybrid Key Exchange
author: Paul O'Neil, founder of Quantova
status: Draft
type: Standards Track
category: Networking
created: 2026-12-10
requires: 899
```

## Simple Summary

Protect node to node traffic against a future quantum computer by deriving the
handshake secret from two key exchanges at once, the classical X25519 and the
post quantum ML-KEM-768 under FIPS 203. The secret stays hidden unless both are
broken.

## Abstract

TIP-899 authenticates the relay handshake with a post quantum signature, which
stops a quantum adversary forging a node identity. It does not change the key
exchange that protects the traffic itself, so that exchange is still classical.
An adversary can record encrypted node traffic today and decrypt it later once
X25519 falls to Shor, a harvest now decrypt later attack against block and
message propagation.

This TIP adds a hybrid handshake. Each side runs X25519 and ML-KEM-768, and the
two shared secrets are combined with HKDF into one transport secret. The combiner
binds the full transcript, so neither public value nor the ciphertext can be
swapped without changing the secret. The change is additive and negotiated, so a
node that does not support it keeps the classical handshake.

## Motivation

The deposit a post quantum signature protects is the right to act as a node. The
confidentiality of what a node sends is protected by the key exchange, and that
is still X25519. Shor breaks X25519, so a passive recorder keeps today's traffic
and reads it the day a cryptographically relevant quantum computer exists. Block
propagation, transaction gossip and peer messages are all exposed by that single
unaddressed layer. Signatures alone do not close it.

## Specification

### 1. Keys

Each node holds, in addition to its TIP-899 handshake signing key, a static
X25519 key and a static ML-KEM-768 key. Both public keys are offered in the
handshake.

### 2. Handshake

The dialling node (the initiator) does the following against the accepting node's
advertised X25519 public key `Xr` and ML-KEM-768 public key `Mr`.

1. Generate an ephemeral X25519 key `Xe`.
2. Compute the X25519 shared secret `ss_x = X25519(Xe_priv, Xr)`.
3. Encapsulate to `Mr`, producing a ciphertext `ct` and a shared secret `ss_pq`.
4. Send `Xe_pub` and `ct`.

The accepting node computes `ss_x = X25519(Xr_priv, Xe_pub)` and decapsulates
`ct` with its ML-KEM-768 private key to recover `ss_pq`.

### 3. Combiner

Both sides derive the same 32 byte transport secret.

```
transcript = Xr_pub || Xe_pub || Mr || ct
secret     = HKDF-SHA256(ikm = ss_x || ss_pq, info = "QCore TRON p2p hybrid handshake v1" || transcript)
```

The transcript binds both public values and the ciphertext, so a man in the
middle that swaps either value changes the secret and the handshake fails. The
transport secret then keys the existing record protection unchanged.

### 4. Negotiation

The hybrid handshake is offered in the node's capabilities. When both peers
advertise it, they use it. When either does not, they fall back to the classical
handshake, so the change never partitions the network.

## Rationale

A hybrid, rather than ML-KEM alone, keeps the classical guarantee during the
long period while the post quantum primitives mature, so a flaw found later in
ML-KEM does not weaken the handshake below what it is today. ML-KEM-768 is the
FIPS 203 parameter set in common deployment use, and it sits at or above the level
of the signatures TIP-899 activates, so the confidentiality side carries margin
rather than being the weak link. The HKDF combiner over the concatenation of both
secrets with the transcript as the binding context is the construction used by the
hybrid key exchanges in wide use elsewhere.

## Backwards Compatibility

Additive and negotiated. A node without the capability keeps the classical
handshake and interoperates. No address, key or signature format changes.

## Reference Implementation

A working reference and a self check are at
https://github.com/Quantova/qcore-mldsa-tron. The Python reference is in
`python/qcore_kem.py` and `python/gen_kem_vectors.py`. A Java reference on
BouncyCastle 1.84, written to the java-tron package layout, is in
`java/src/main/java/org/tron/common/crypto/pqc/transport`, with a demo, a
benchmark, and a known answer check whose combiner matches an independent RFC 5869
vector byte for byte. Both derive the same secret on both sides and show that
tampering with the ciphertext or the ephemeral public key is caught.

## Security Considerations

The transport secret is safe while either exchange is safe, which is the point of
the hybrid. Against the stated threat, a passive recorder who harvests traffic now
to decrypt later, the secret holds because that recorder would have to break both
X25519 and ML-KEM-768 and does not hold the node's keys. ML-KEM-768 is IND-CCA, so
a decapsulation of a tampered ciphertext yields a secret that does not match the
initiator's, and the handshake fails rather than completing on an attacker chosen
value. The transcript binding prevents a swap of either public value or the
ciphertext.

This draft uses static node keys, so it is not forward secret. A node's static
keys, if compromised later, recover the transport secrets of its past sessions.
That is out of scope for the harvest now decrypt later threat this addresses, and
forward secrecy can be added by making the X25519 and the ML-KEM keys ephemeral per
connection, left as a follow up to keep this change small.

This TIP covers confidentiality of the transport. It does not change the identity
authentication that TIP-899 provides, and the two are intended to run together.

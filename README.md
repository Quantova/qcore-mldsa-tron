# QCore ML-DSA for TRON

Quantova's reference for post quantum transaction signing on TRON using ML-DSA,
the finalised NIST FIPS 204 standard, as specified by [TIP-899](https://github.com/tronprotocol/tips/issues/899).

Author Paul O'Neil, founder of Quantova.

## What this is

TIP-899 introduces post quantum signatures to TRON. This package is the ML-DSA
side done to the finalised NIST standard, with a conformance vector corpus and
an independent cross check so any client can prove byte for byte that it matches.

ML-DSA is the choice here because it is finalised in FIPS 204 and its key
generation is reproducible across platforms and runtimes. That reproducibility
matters for witnesses, wallets and custody, and it is why QCore standardises on
ML-DSA rather than a draft scheme.

## Contents

- `vectors/tip899_mldsa44_vectors.json` the conformance corpus
- `python/qcore_mldsa.py` the reference, key generation, signing, verification, TIP-899 encoding and address binding
- `python/gen_vectors.py` regenerates the corpus and self checks every vector
- `python/bench.py` sizes and timings for the ML-DSA family
- `python/qcore_hd.py` hierarchical deterministic derivation of ML-DSA accounts from a mnemonic
- `python/gen_hd_vectors.py` regenerates and self checks the HD derivation vectors
- `python/verify_vectors.py` audits the committed corpora forwards and backwards and rebuilds the Java input
- `python/qcore_keystore.py` an encrypted keystore for ML-DSA keys, scrypt and AES-256-GCM, with `gen_keystore_selfcheck.py`
- `python/qcore_hybrid.py` composite hybrid, secp256k1 bound to ML-DSA, with `gen_hybrid_vectors.py`
- `python/qcore_kem.py` hybrid handshake secret, X25519 with ML-KEM-768, with `gen_kem_vectors.py`
- `python/qcore_domain.py` domain separation by FIPS 204 context, with `gen_domain_vectors.py`
- `python/qcore_message.py` off-chain message signing, sign in with TRON, with `gen_message_selfcheck.py`
- `python/qcore_tvm.py` the TIP-899 precompile input for on-chain verification, with `gen_tvm_selfcheck.py` and `examples/VerifyMLDSA.sol`
- `SPEC-domain-separation.md` the domain separation specification
- `TIP-DRAFT-pq-transport.md` a TIP draft for the hybrid post quantum node transport
- `java/` the same corpus verified under BouncyCastle 1.84, the exact library java-tron ships
- `js/verify.mjs` the same corpus verified under `@noble/post-quantum`, the library the TRON wallet work uses
- `js/qcore_sign.mjs` the wallet side signer, ML-DSA over a TRON target plus the PQAuthSig fields and T-address, with `sign_selfcheck.mjs`
- `python/fuzz_interop.py` a cross implementation fuzz, hundreds of random cases signed by OpenSSL and verified under noble, with `js/verify_file.mjs`
- `vectors/tip899_keyref_ordering_vectors.json` the key reference ordering vectors for the registry options under discussion
- `python/verify_keyref_ordering.py` audits the ordering vectors against the reference rule
- `js/verify_keyref_ordering.mjs` the same ordering vectors under Node
- `java/src/main/java/KeyRefOrdering.java` the same ordering vectors under the JDK

## The corpus

ML-DSA-44, public key fixed at 1312 bytes, signature fixed at 2420 bytes. It
covers the four TIP-899 signature scenarios, transaction, block, relay handshake
and the TVM precompile message slot, with three independent keys. It adds six
negative cases, a flipped signature byte, a tampered message, a wrong public key,
a short signature, an over length public key and the unknown scheme tag. Each
address follows the TIP-899 binding, `0x41` then `Keccak-256(public_key)[12..32]`,
Base58Check, giving the standard 21 byte T address.

## Why it holds up to review

The vectors are produced with OpenSSL, which is independent of the BouncyCastle
implementation java-tron uses. The Java step verifies the same corpus under
BouncyCastle 1.84, and the JS step verifies it under `@noble/post-quantum`. Three
independent implementations agreeing, across the node, a wallet and an external
producer, is interop evidence, not one library agreeing with itself.

Latest run

- self check, 12 positives verify, 6 negatives reject, 0 unexpected
- BouncyCastle 1.84, 12 positives verify, 3 crypto negatives reject, 0 unexpected
- noble JS, 12 positives verify and bind the same address, 5 negatives reject, 0 unexpected

Interop runs both ways. A signature produced by the `js/qcore_sign.mjs` wallet
signer with noble is accepted by the OpenSSL verifier and binds the same address,
so the bytes wallets emit are the bytes the node and the external tools accept.

Beyond the fixed corpus, `python/fuzz_interop.py` signs hundreds of random keys
and messages with OpenSSL and has noble verify every one and derive the same
address, so a rare edge between the two implementations would surface. Latest run
clean over 100 cases.

## Run it

Python, needs OpenSSL 3.5 or later for ML-DSA, `pycryptodome` and `base58`.

```
cd python
python3 gen_vectors.py
python3 bench.py
```

Java, needs JDK 17 and Maven. Uses `bcprov-jdk18on` 1.84, the version java-tron pins.

```
cd java
mvn -q compile exec:java
```

Key reference ordering, no dependencies.

```
cd python
python3 verify_keyref_ordering.py

cd ../js
node verify_keyref_ordering.mjs

cd ../java/src/main/java
javac KeyRefOrdering.java
java KeyRefOrdering
```

## Sizes

| scheme | public key | signature | public key plus signature |
| --- | --- | --- | --- |
| ML-DSA-44 | 1312 | 2420 | 3732 |
| ML-DSA-65 | 1952 | 3309 | 5261 |
| ML-DSA-87 | 2592 | 4627 | 7219 |

The ML-DSA-44 authenticator of 3732 bytes matches the TIP-899 published figure of
about 3851 bytes for a transfer that carries the signature and the public key.

## How TRON uses it

Take the corpus as the canonical ML-DSA-44 interop fixture for the java-tron test
suite. The vectors are fixed and checked in. CI runs `verify_vectors.py`, which
re-verifies every committed vector, recomputes every address and rebuilds the
Java cross-check input, and the Java step then verifies the same corpus under
BouncyCastle 1.84. `gen_vectors.py` is only for minting a fresh corpus when the
fixture is intentionally updated. Wallets and SDKs verify against the same file,
so every implementation signs and verifies identically and new clients have a
fixed target to test against.

## HD derivation

ML-DSA key generation takes a 32 byte seed and is reproducible, so a wallet holds
one mnemonic and derives every ML-DSA account from it. This is the reason QCore
stands on ML-DSA. The path is walked with SLIP-0010 over the ed25519 node
function, hardened at every level because a lattice key has no public child
derivation, and the 32 byte node private key is the ML-DSA seed.

```
m / 44' / 195' / account' / change' / index'
```

195 is the TRON coin type. `python/gen_hd_vectors.py` derives a set of accounts
from the canonical BIP-39 test mnemonic and checks that every path is
deterministic across runs and that each derived key signs and verifies. The
fixed vectors are in `vectors/qcore_hd_vectors.json` so any wallet can confirm it
derives the same addresses.

## Composite hybrid

For the migration window `python/qcore_hybrid.py` binds a secp256k1 signature and
an ML-DSA signature into one authenticator over the same target. It verifies only
when both halves verify, so the account stays safe if either primitive is later
broken. The address binds to the whole composite public key, the secp256k1 point
then the ML-DSA public key, so neither half can be swapped. `gen_hybrid_vectors.py`
proves the positive case and that breaking either half, changing the target or
swapping either key is rejected.

## Node transport

TIP-899 authenticates the relay handshake with a signature but leaves the key
exchange classical, so recorded node traffic can be read once X25519 is broken.
`python/qcore_kem.py` derives the handshake secret from two exchanges at once,
X25519 and ML-KEM-768 under FIPS 203, combined with HKDF so the secret stays
hidden unless both are broken. The combiner binds the full transcript, so a man
in the middle cannot swap the ciphertext or the ephemeral public key.
`gen_kem_vectors.py` proves the two sides agree and that either tamper is caught.
This part needs liboqs for ML-KEM, `brew install liboqs` then `pip install liboqs-python`.

## Domain separation

A plain TIP-899 signature carries no statement of its purpose, so a transaction,
a block, a relay handshake and a TVM check are separated only by their targets.
QCore binds a purpose label as the FIPS 204 context, one per channel, and the
verifier requires the matching context, so a signature made for one channel
cannot be replayed on another. See [SPEC-domain-separation.md](SPEC-domain-separation.md).
`gen_domain_vectors.py` proves every matching check passes and every cross
purpose check and the empty context are rejected.

## Smart contracts

A contract verifies an ML-DSA-44 signature through the TIP-899 precompile at
`0x02000018`. `python/qcore_tvm.py` builds the precompile input in the exact
TIP-899 layout, the message then the 2420 byte signature then the 1312 byte public
key, and reads it back, so a dapp can prepare the call off chain and be sure the
bytes are right. `examples/VerifyMLDSA.sol` is a small contract that makes the
call. `gen_tvm_selfcheck.py` confirms the length, the round trip, that the carried
bytes verify, and that a flipped byte no longer verifies.

## Off-chain message signing

Dapps need a signature that proves control of an account without a transaction,
sign in with TRON and the like. `python/qcore_message.py` signs the TRON personal
message digest with ML-DSA under a dedicated off-chain context. Because that
context differs from every on-chain channel, an off-chain signature can never be
replayed as a transaction, a block, a handshake or a TVM check.
`gen_message_selfcheck.py` proves it verifies, that a tampered message or wrong
key is rejected, and that it does not verify under the transaction context.

## Key storage

TIP-899 stores a witness PQ key as a plaintext hex JSON file, which leaves the
private key in the clear on disk. `python/qcore_keystore.py` encrypts the 32 byte
ML-DSA seed under a passphrase with scrypt and AES-256-GCM, so the file at rest is
useless without the passphrase and any tampering is caught by the GCM tag. Load
regenerates the full key and the same address because ML-DSA keygen from a seed is
reproducible. `gen_keystore_selfcheck.py` proves the round trip, that a wrong
passphrase and a tampered file are rejected, and that the seed never appears in
the clear.

## Key reference ordering

TIP-899 as drafted carries the full public key in every post quantum
transaction, so verification is stateless and no transaction depends on a prior
one. The registry options under discussion let a later transaction carry a short
`key_ref` in place of the public key, which raises an ordering question, since a
reference is only meaningful once the key it names is registered and nodes have
to agree on when that is. `vectors/tip899_keyref_ordering_vectors.json` fixes the
rule. A key_ref resolves against committed parent state with pending writes
excluded. Admission resolves against the committed tip, so a registration that is
only pending on one node does not admit a reference there and reject it
elsewhere. A block resolves every reference against the parent end state, so a
registration carried in the same block does not satisfy a reference in that
block, in either internal order. After a reorg a requeued reference is kept only
when its registration is present on the new branch, and a cached result is bound
to the registry entry it resolved. The same vectors run under Python, Node and
the JDK and the three agree, which is the determinism the rule exists to give.
The ordering belongs to the registry options B and C and does not touch the
Option A full public key path that TIP-899 adds today.

## Standard and references

NIST FIPS 204 ML-DSA. TRON TIP-899 Post-Quantum Signature Support.

## License

MIT, see [LICENSE](LICENSE).

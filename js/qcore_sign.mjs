// QCore ML-DSA signer for TRON, the wallet side of TIP-899.
//
// Produces an ML-DSA-44 signature over a TRON signing target and the PQAuthSig
// fields a transaction carries, plus the T-address the key binds to. Uses
// @noble/post-quantum, the library the TRON wallet work already uses. The corpus
// in ../vectors proves this node and an external producer accept the same bytes;
// this module is the matching producer for wallets and dapps.
//
// Author Paul O'Neil, founder of Quantova.
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa';
import { keccak_256 } from '@noble/hashes/sha3';
import { sha256 } from '@noble/hashes/sha2';

export const ML_DSA_44 = 2; // PQScheme.ML_DSA_44 on the TRON wire
export const PUBLIC_KEY_LENGTH = 1312;
export const SIGNATURE_LENGTH = 2420;

const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

export function base58encode(bytes) {
  let num = 0n;
  for (const b of bytes) num = num * 256n + BigInt(b);
  let out = '';
  while (num > 0n) {
    out = B58[Number(num % 58n)] + out;
    num /= 58n;
  }
  for (const b of bytes) {
    if (b === 0) out = '1' + out;
    else break;
  }
  return out;
}

export function keygen(seed) {
  // a 32-byte seed gives a reproducible key, otherwise one is drawn at random
  return seed ? ml_dsa44.keygen(seed) : ml_dsa44.keygen();
}

export function tronAddress(publicKey) {
  if (publicKey.length !== PUBLIC_KEY_LENGTH) {
    throw new Error('ML-DSA public key must be 1312 bytes');
  }
  const body = new Uint8Array(21);
  body[0] = 0x41;
  body.set(keccak_256(publicKey).slice(12, 32), 1);
  const checksum = sha256(sha256(body)).slice(0, 4);
  const full = new Uint8Array(25);
  full.set(body);
  full.set(checksum, 21);
  return { hex: Buffer.from(body).toString('hex'), base58: base58encode(full) };
}

export function signTarget(secretKey, target32) {
  if (target32.length !== 32) {
    throw new Error('signing target must be 32 bytes');
  }
  const signature = ml_dsa44.sign(secretKey, target32);
  if (signature.length !== SIGNATURE_LENGTH) {
    throw new Error('unexpected ML-DSA signature length');
  }
  return signature;
}

// the three TIP-899 transaction class targets
export const transactionTarget = (rawTransaction) => sha256(rawTransaction);
export const blockTarget = (rawBlockHeader) => sha256(rawBlockHeader);

export function pqAuthSig(publicKey, signature) {
  return { scheme: ML_DSA_44, public_key: publicKey, signature };
}

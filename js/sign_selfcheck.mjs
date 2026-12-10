// Self check the QCore signer. Produce a signature with noble over a TRON
// transaction target, confirm it verifies, the lengths and address are right,
// and write it out so the OpenSSL side can confirm it accepts a wallet-produced
// signature, interop in the producing direction.
//
// Author Paul O'Neil, founder of Quantova.
import { writeFileSync } from 'node:fs';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa';
import {
  keygen, tronAddress, signTarget, transactionTarget, pqAuthSig,
  PUBLIC_KEY_LENGTH, SIGNATURE_LENGTH, ML_DSA_44,
} from './qcore_sign.mjs';

const seed = new Uint8Array(32).fill(9);
const k = keygen(seed);
const deterministic = Buffer.from(keygen(seed).publicKey).equals(Buffer.from(k.publicKey));

const raw = Uint8Array.from(Buffer.from('0a02' + 'ab'.repeat(40), 'hex'));
const target = transactionTarget(raw);
const sig = signTarget(k.secretKey, target);
const addr = tronAddress(k.publicKey);
const auth = pqAuthSig(k.publicKey, sig);

const checks = {
  deterministic_keygen: deterministic,
  pk_len_ok: k.publicKey.length === PUBLIC_KEY_LENGTH,
  sig_len_ok: sig.length === SIGNATURE_LENGTH,
  noble_self_verify: ml_dsa44.verify(k.publicKey, target, sig),
  address_is_T: addr.base58.startsWith('T'),
  scheme_tag_ok: auth.scheme === ML_DSA_44,
};
console.log('signer self check', checks);

writeFileSync('/tmp/noble_sig_vector.json', JSON.stringify({
  public_key: Buffer.from(k.publicKey).toString('hex'),
  message: Buffer.from(target).toString('hex'),
  signature: Buffer.from(sig).toString('hex'),
  pq_address_hex: addr.hex,
  pq_address: addr.base58,
}));

if (!Object.values(checks).every(Boolean)) {
  process.exit(1);
}
console.log('signer self check clean, wrote /tmp/noble_sig_vector.json for the OpenSSL cross check');

// Verify the QCore TIP-899 ML-DSA-44 corpus with @noble/post-quantum, the same
// library the TRON wallet-cli work uses. The vectors were produced by OpenSSL and
// also verify under java-tron's BouncyCastle, so a pass here makes it three
// independent implementations in agreement, which is what a wallet or SDK needs.
//
// Author Paul O'Neil, founder of Quantova.
import { readFileSync } from 'node:fs';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa';
import { keccak_256 } from '@noble/hashes/sha3';

const hex = (h) => Uint8Array.from(Buffer.from(h, 'hex'));
const toHex = (b) => Buffer.from(b).toString('hex');

const corpus = JSON.parse(
  readFileSync(new URL('../vectors/tip899_mldsa44_vectors.json', import.meta.url)));

let positives = 0;
let negatives = 0;
let failures = 0;

for (const c of corpus.cases) {
  if (!c.signature || !c.public_key) continue;
  const pk = hex(c.public_key);
  const msg = hex(c.message);
  const sig = hex(c.signature);
  const wantValid = c.expected === 'valid';

  // a wrong length public key or signature is refused, treated as a reject
  let verified;
  try {
    verified = ml_dsa44.verify(pk, msg, sig);
  } catch (e) {
    verified = false;
  }

  if (verified !== wantValid) {
    failures++;
    console.log('MISMATCH', c.case || c.scenario, 'want', wantValid, 'got', verified);
    continue;
  }
  if (wantValid) {
    // the stored TIP-899 address must recompute from the public key
    const addr = '41' + toHex(keccak_256(pk).slice(12, 32));
    if (addr !== c.pq_address_hex) {
      failures++;
      console.log('ADDRESS MISMATCH', c.scenario);
      continue;
    }
    positives++;
  } else {
    negatives++;
  }
}

console.log(`noble cross check: positives ${positives}, negatives ${negatives}, failures ${failures}`);
if (failures) process.exit(1);
console.log('OPENSSL VECTORS VERIFY UNDER NOBLE JS AND BIND THE SAME ADDRESS');

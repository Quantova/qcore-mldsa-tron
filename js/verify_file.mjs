// Verify any ML-DSA-44 corpus file with @noble/post-quantum. Same checks as
// verify.mjs but the corpus path is an argument, so the fuzz harness can point it
// at a large generated batch.
//
// Author Paul O'Neil, founder of Quantova.
import { readFileSync } from 'node:fs';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa';
import { keccak_256 } from '@noble/hashes/sha3';

const path = process.argv[2];
if (!path) {
  console.error('usage: node verify_file.mjs <corpus.json>');
  process.exit(2);
}

const hex = (h) => Uint8Array.from(Buffer.from(h, 'hex'));
const toHex = (b) => Buffer.from(b).toString('hex');
const corpus = JSON.parse(readFileSync(path));

let positives = 0;
let failures = 0;
for (const c of corpus.cases) {
  if (!c.signature || !c.public_key) continue;
  const pk = hex(c.public_key);
  const msg = hex(c.message);
  const sig = hex(c.signature);
  const wantValid = c.expected === 'valid';

  let verified;
  try {
    verified = ml_dsa44.verify(pk, msg, sig);
  } catch (e) {
    verified = false;
  }
  if (verified !== wantValid) {
    failures++;
    continue;
  }
  if (wantValid) {
    const addr = '41' + toHex(keccak_256(pk).slice(12, 32));
    if (addr !== c.pq_address_hex) {
      failures++;
      continue;
    }
    positives++;
  }
}

console.log(`noble verified ${positives} positives, ${failures} failures`);
if (failures) process.exit(1);

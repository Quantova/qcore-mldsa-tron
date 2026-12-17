// Verify the TIP-899 key_ref ordering vectors against the reference rule.
// A key_ref resolves against committed parent state with pending writes excluded.
// Admission resolves against the committed tip, a block resolves every reference
// against the parent end state, and a requeued reference after a reorg is kept
// only when its registration is present on the new branch.
//
// Author Paul O'Neil, founder of Quantova.
import { readFileSync } from 'node:fs';

const path = process.argv[2]
  || new URL('../vectors/tip899_keyref_ordering_vectors.json', import.meta.url).pathname;

function committedRegistry(committed) {
  const reg = new Set();
  for (const block of committed || []) {
    for (const k of block.registers || []) reg.add(k);
  }
  return reg;
}

function evaluate(c) {
  const reg = committedRegistry(c.committed);
  const op = c.op;
  if (op.kind === 'admit') return reg.has(op.key_ref) ? 'accept' : 'reject';
  if (op.kind === 'validate_block') {
    for (const entry of op.block) {
      if (entry.key_ref !== undefined && !reg.has(entry.key_ref)) return 'invalid';
    }
    return 'valid';
  }
  if (op.kind === 'reorg_requeue') return reg.has(op.key_ref) ? 'keep' : 'drop';
  throw new Error('unknown op kind ' + op.kind);
}

const suite = JSON.parse(readFileSync(path));
let failed = 0;
for (const c of suite.cases) {
  const got = evaluate(c);
  const ok = got === c.expected;
  if (!ok) failed += 1;
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${c.case}  expected ${c.expected} got ${got}`);
}
console.log(`\n${suite.cases.length - failed}/${suite.cases.length} passed`);
process.exit(failed === 0 ? 0 : 1);

"""Audit the TIP-899 key_ref ordering vectors against the reference rule.

A key_ref resolves against committed parent state with pending writes excluded.
Admission resolves against the committed tip, a block resolves every reference
against the parent end state so a registration carried in the same block does not
satisfy a reference in that block, and a requeued reference after a reorg is kept
only when its registration is present on the new branch. This rechecks the
committed vectors, it does not regenerate them.

Author Paul O'Neil, founder of Quantova.
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT = ROOT / "vectors" / "tip899_keyref_ordering_vectors.json"


def committed_registry(committed):
    reg = set()
    for block in committed or []:
        for k in block.get("registers", []):
            reg.add(k)
    return reg


def evaluate(case):
    reg = committed_registry(case.get("committed"))
    op = case["op"]
    kind = op["kind"]
    if kind == "admit":
        return "accept" if op["key_ref"] in reg else "reject"
    if kind == "validate_block":
        for entry in op["block"]:
            ref = entry.get("key_ref")
            if ref is not None and ref not in reg:
                return "invalid"
        return "valid"
    if kind == "reorg_requeue":
        return "keep" if op["key_ref"] in reg else "drop"
    raise ValueError(f"unknown op kind {kind}")


def main():
    path = Path(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT
    suite = json.loads(path.read_text())
    failed = 0
    for case in suite["cases"]:
        got = evaluate(case)
        ok = got == case["expected"]
        if not ok:
            failed += 1
        print(f"{'PASS' if ok else 'FAIL'}  {case['case']}  expected {case['expected']} got {got}")
    print(f"\n{len(suite['cases']) - failed}/{len(suite['cases'])} passed")
    sys.exit(0 if failed == 0 else 1)


if __name__ == "__main__":
    main()

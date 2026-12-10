"""Audit the committed QCore corpora, forwards and backwards.

This re-verifies the fixed vectors that are checked into the repo, it does not
regenerate them. Every ML-DSA case must behave as labelled, every stored address
must recompute from its public key, every length must match the FIPS 204 fixed
sizes, and every HD path must re-derive to the committed address. It also rebuilds
the Java cross-check input from the committed corpus so the two can never drift.

Author Paul O'Neil, founder of Quantova.
"""
import json
from pathlib import Path

import qcore_hd as hd
import qcore_mldsa as q

ROOT = Path(__file__).resolve().parent.parent
V = ROOT / "vectors"
PK, SIG = q.PARAMS["ML-DSA-44"]["pk"], q.PARAMS["ML-DSA-44"]["sig"]


def audit_mldsa():
    corpus = json.loads((V / "tip899_mldsa44_vectors.json").read_text())
    errors, checked = [], 0
    for i, c in enumerate(corpus["cases"]):
        tag = c.get("case") or c.get("scenario")
        if "signature" not in c or "public_key" not in c:
            continue  # the unknown-scheme marker carries no bytes
        pk = bytes.fromhex(c["public_key"]); sig = bytes.fromhex(c["signature"])
        msg = bytes.fromhex(c["message"])
        # declared lengths match the actual bytes
        if c["pk_len"] != len(pk) or c["sig_len"] != len(sig):
            errors.append(f"{tag}: declared length does not match bytes")
        length_ok = len(pk) == PK and len(sig) == SIG
        verified = q.verify(pk, msg, sig, "ML-DSA-44") if length_ok else False
        want = c["expected"] == "valid"
        if verified != want:
            errors.append(f"{tag}: expected {c['expected']} but verify returned {verified}")
        # stored address must recompute from the public key, positives only
        if c["expected"] == "valid":
            ahex, ab58 = q.tron_address(pk)
            if ab58 != c["pq_address"] or ahex != c["pq_address_hex"]:
                errors.append(f"{tag}: stored address does not recompute")
        checked += 1
    return checked, errors


def audit_hd():
    corpus = json.loads((V / "qcore_hd_vectors.json").read_text())
    mnemonic = corpus["mnemonic"]
    errors, checked = [], 0
    for c in corpus["cases"]:
        # path is m/44'/195'/account'/change'/index'; take the last three levels
        a, ch, idx = [int(x.strip("'")) for x in c["path"].split("/")[3:]]
        seed, pk, addr = hd.derive_account(mnemonic, a, ch, idx)
        if seed.hex() != c["ml_dsa_seed"] or pk.hex() != c["public_key"] or addr != c["pq_address"]:
            errors.append(f"{c['path']}: re-derivation does not match committed vector")
        checked += 1
    return checked, errors


def rebuild_tsv():
    corpus = json.loads((V / "tip899_mldsa44_vectors.json").read_text())
    rows = [f'{c["expected"]}\t{c["public_key"]}\t{c["message"]}\t{c["signature"]}'
            for c in corpus["cases"]
            if c.get("pk_len") == PK and c.get("sig_len") == SIG and "signature" in c]
    (ROOT / "java" / "vectors.tsv").write_text("\n".join(rows) + "\n")
    return len(rows)


def main():
    mc, me = audit_mldsa()
    hc, he = audit_hd()
    n = rebuild_tsv()
    print(f"ML-DSA corpus audited: {mc} cases, {len(me)} errors")
    print(f"HD corpus audited:     {hc} paths, {len(he)} errors")
    print(f"Java cross-check input rebuilt from the committed corpus: {n} rows")
    for e in me + he:
        print("  ERROR", e)
    if me or he:
        raise SystemExit("audit failed")
    print("AUDIT CLEAN, committed corpora behave exactly as labelled")


if __name__ == "__main__":
    main()

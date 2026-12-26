#!/usr/bin/env python3
"""Fail-closed verification: required files exist (no if-exists skips),
summary recomputed from rows, offline reclassification of every raw
original, gates, audits agree==total, prose numbers, paper PDF text
layer + pages, zip manifest exact + member bytes, SHA256SUMS,
VERIFY_LOG parse. Exit 1 on any failure."""
import hashlib
import json
import os
import re
import subprocess
import sys
import zipfile

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, os.path.join(ROOT, "src"))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
import core
import pipeline
import analyze as analyze_mod
import build_release

CHECKS = []
FAILURES = []


def check(name, ok, detail=""):
    CHECKS.append(name)
    print(f"{'PASS' if ok else 'FAIL'} {name}" + (f" {detail}" if detail else ""))
    if not ok:
        FAILURES.append(name)


def deep_close(a, b, path="", tol=1e-9):
    if isinstance(a, dict) and isinstance(b, dict):
        if set(a) != set(b):
            return f"{path} keys {set(a) ^ set(b)}"
        for k in a:
            r = deep_close(a[k], b[k], f"{path}.{k}", tol)
            if r:
                return r
        return None
    if isinstance(a, list) and isinstance(b, list):
        if len(a) != len(b):
            return f"{path} len {len(a)}!={len(b)}"
        for i, (x, y) in enumerate(zip(a, b)):
            r = deep_close(x, y, f"{path}[{i}]", tol)
            if r:
                return r
        return None
    if isinstance(a, float) or isinstance(b, float):
        if a is None or b is None or abs(a - b) > tol:
            return f"{path} {a}!={b}"
        return None
    if a != b:
        return f"{path} {a!r}!={b!r}"
    return None


REQUIRED = [
    "SPEC_FREEZE.md", "NOVELTY_REVIEW.md", "FRAME_PROBE.md", "README.md",
    "RESULTS_SUMMARY.md", "RECORDS_DIGEST.md", "AUDIT_EVIDENCE.md",
    "summary.json", "pyproject.toml", "LICENSE",
    "src/core.py", "src/fetch.py", "src/pipeline.py", "src/cli.py",
    "tests/test_core.py",
    "scripts/collect.py", "scripts/analyze.py", "scripts/audit_dump.py",
    "scripts/build_paper.py", "scripts/build_docs.py",
    "scripts/build_release.py", "scripts/build_handoff.py",
    "scripts/probe_referrers_tag.py", "data/referrers_tag_probe.jsonl",
    "scripts/verify.py",
    "data/frame.jsonl", "data/frame_meta.json",
    "data/pilot_sample.jsonl", "data/pilot_rows.jsonl",
    "data/main_sample.jsonl", "data/main_rows.jsonl",
    "data/results.json", "data/gates.json",
    "manual_audit/AUDIT20.md", "manual_audit/audit20_result.json",
    "manual_audit/AUDIT80.md", "manual_audit/audit80_result.json",
    "manual_audit/AUDIT_EXCLUDED.md",
    "manual_audit/audit_excluded_result.json",
    "paper/main.tex", "paper/main.pdf", "paper/figure1.png",
    "release/oci-attest-verify-gap-p113r.zip", "release/SHA256SUMS",
    "release/VERIFY_LOG.txt",
]
for rel in REQUIRED:
    check(f"exists {rel}", os.path.isfile(os.path.join(ROOT, rel)))

S = json.load(open(os.path.join(ROOT, "summary.json")))
meta = json.load(open(os.path.join(ROOT, "data", "frame_meta.json")))
Nh = {int(k): v for k, v in meta["Nh"].items()}
frame_bytes = open(os.path.join(ROOT, "data", "frame.jsonl"), "rb").read()
check("frame sha256", hashlib.sha256(frame_bytes).hexdigest()
      == meta["frame_sha256"] == S["frame_sha256"])

pilot = analyze_mod.load_rows("pilot")
main_rows = analyze_mod.load_rows("main")
check("pilot n=960 alloc", len(pilot) == 960 and
      S["pilot"]["nh"] == {"1": 160, "2": 267, "3": 267, "4": 266})
check("main n=840 alloc", len(main_rows) == 840 and
      S["main"]["nh"] == {"1": 40, "2": 267, "3": 267, "4": 266})
keys_p = {(r["repository_name"], r["name"]) for r in pilot}
keys_m = {(r["repository_name"], r["name"]) for r in main_rows}
check("pilot/main disjoint", not (keys_p & keys_m))
for label, rows, kind, seed in (
        ("pilot", pilot, "pilot", 113202701),
        ("main", main_rows, "main", 113202799),
        ("pooled", pilot + main_rows, "pooled", None)):
    rec = analyze_mod.analyze(rows, Nh, kind, seed)
    diff = deep_close(rec, S[label])
    check(f"summary[{label}] recomputed", diff is None, diff or "")
gates = core.evaluate_gates(S["pilot"])
a20 = json.load(open(os.path.join(ROOT, "manual_audit/audit20_result.json")))
gates["gates"][7]["observed"] = f"{a20['agree']}/{a20['total']}"
gates["gates"][7]["pass"] = a20["agree"] == a20["total"] == 20
gates["audit"] = "done"
gates["overall"] = "PASS" if all(g["pass"] for g in gates["gates"]) else "FAIL"
check("gates recomputed PASS", deep_close(gates, S["gates"]) is None
      and gates["overall"] == "PASS")

# offline reclassification of every raw original
mismatch = 0
for r in pilot + main_rows:
    raw = json.load(open(os.path.join(ROOT, r["raw_file"])))
    v = pipeline.classify_raw(raw)
    if (v["bucket"], v["class"], v["track_a"]) != (r["bucket"], r["class"],
                                                   r["track_a"]):
        mismatch += 1
check("offline reclassify all raw", mismatch == 0, f"mismatch={mismatch}")

# audits
for name, total in (("audit20", 20), ("audit80", 80),
                    ("audit_excluded", None)):
    a = json.load(open(os.path.join(ROOT, "manual_audit", f"{name}_result.json")))
    check(f"{name} agree==total", a["agree"] == a["total"]
          and (total is None or a["total"] == total),
          f"{a['agree']}/{a['total']}")
    check(f"{name} by_class sums", sum(v["agree"] for v in a["by_class"].values())
          == a["agree"] and sum(v["total"] for v in a["by_class"].values())
          == a["total"])
    md = open(os.path.join(ROOT, "manual_audit",
                           {"audit20": "AUDIT20.md", "audit80": "AUDIT80.md",
                            "audit_excluded": "AUDIT_EXCLUDED.md"}[name])).read()
    check(f"{name} disclosure present", "script-assisted" in md.lower()
          and "non-blind" in md.lower())
    check(f"{name} no template artifact", "1 steps" not in md)

P = S["pooled"]
headline_pct = f"{100*P['track_a_ht']['estimate']:.1f}%"
for rel in ("README.md", "RESULTS_SUMMARY.md", "RECORDS_DIGEST.md"):
    text = open(os.path.join(ROOT, rel)).read()
    check(f"{rel} headline", headline_pct in text
          and P["raw_counts"]["track_a"] in text)
    check(f"{rel} scope disclosed", "Docker Hub" in text
          and "chart-equal" in text.lower())
tex = open(os.path.join(ROOT, "paper", "main.tex")).read()
check("tex headline escaped", headline_pct.replace("%", r"\%") in tex)
check("tex no dict repr", "{'" not in tex and "': " not in tex)
check("tex references", "thebibliography" in tex and "MobiWac" in tex)
pdf_text = subprocess.run(["pdftotext", os.path.join(ROOT, "paper/main.pdf"), "-"],
                          capture_output=True, text=True).stdout
check("pdf text headline", headline_pct in pdf_text
      and "References" in pdf_text and "chart-equal" in pdf_text.lower())
info = subprocess.run(["pdfinfo", os.path.join(ROOT, "paper/main.pdf")],
                      capture_output=True, text=True).stdout
pages = int(re.search(r"Pages:\s+(\d+)", info).group(1))
check("pdf pages >=3", pages >= 3, f"pages={pages}")

# R1 fixes: manski denominator, signed split, channels, audit notes
check("manski all-chart lower == unconditional",
      abs(P["manski_all_chart"][0]
          - P["unconditional_track_a_ht"]["estimate"]) < 1e-12
      and P["manski_all_chart"][1] > P["manski_all_chart"][0])
check("signed split 35+3", P["signed_k"] == 35
      and P["signed_attestation_only_k"] == 3
      and P["classes"].get("signed_attestation_only", 0) == 3)
dc = P["discovery_channels"]
check("referrers distribution present",
      dc["status_counts"].get("referrers:200", 0) > 0
      and dc["status_counts"].get("referrers_tag:200", 0)
      + dc["status_counts"].get("referrers_tag:404", 0)
      == dc["status_counts"].get("referrers:200", 0)
      + dc["status_counts"].get("referrers:404", 0))
check("signed channel combos sum to signed",
      sum(dc["signed_channel_combinations"].values())
      == P["signed_k"] + P["signed_attestation_only_k"])
aev = open(os.path.join(ROOT, "AUDIT_EVIDENCE.md")).read()
check("audit evidence full notes + non-blind",
      "NON-BLIND" in aev and "percona/psmdb-db" in aev
      and aev.count("AGREE") >= 100)
probe = [json.loads(l) for l in
         open(os.path.join(ROOT, "data/referrers_tag_probe.jsonl"))]
check("referrers tag probe covers eligible",
      len(probe) == P["eligible"]
      and all(rec["artifacts"] for rec in probe))
check("tex citations corrected", "Yihao Chen" in tex
      and "Francesco Minna" in tex and "David Company" in tex
      and "X. Chen" not in tex)

# zip manifest exact + member bytes
zpath = os.path.join(ROOT, "release", build_release.ZIP_NAME)
manifest = build_release.manifest()
with zipfile.ZipFile(zpath) as zf:
    names = zf.namelist()
    check("zip members == manifest",
          names == [f"{build_release.PREFIX}/{m}" for m in manifest],
          f"{len(names)} vs {len(manifest)}")
    bad = [m for m in manifest
           if zf.read(f"{build_release.PREFIX}/{m}")
           != open(os.path.join(ROOT, m), "rb").read()]
    check("zip member bytes", not bad, str(bad[:3]))
    check("zip no pycache/egg-info",
          not any("__pycache__" in n or "egg-info" in n for n in names))
digest = hashlib.sha256(open(zpath, "rb").read()).hexdigest()
sums = open(os.path.join(ROOT, "release", "SHA256SUMS")).read()
check("SHA256SUMS matches zip", sums.strip()
      == f"{digest}  {build_release.ZIP_NAME}")
vlog = open(os.path.join(ROOT, "release", "VERIFY_LOG.txt")).read()
m = re.search(r"CHECKS: (\d+)  FAILURES: none", vlog)
check("VERIFY_LOG exit codes + CHECKS + members",
      vlog.count("exit_code=0") >= 2 and m is not None
      and f"zip_members={len(manifest)}" in vlog
      and "tests passed" in vlog)

print(f"CHECKS: {len(CHECKS)}  FAILURES: {FAILURES if FAILURES else 'none'}")
sys.exit(1 if FAILURES else 0)

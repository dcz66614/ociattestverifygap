#!/usr/bin/env python3
"""P113R collection. Usage: collect.py pilot|main
Pilot n=960 alloc 160/267/267/266 seed 113202701.
Main n=840 alloc 40/267/267/266 seed 113202799, disjoint from pilot.
Raw per chart under data/raw/<phase>/; rows data/<phase>_rows.jsonl.
Resume: existing raw files are reclassified offline, not re-fetched.
"""
import json
import os
import random
import re
import sys
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
import core
import fetch
import pipeline

ROOT = os.path.join(os.path.dirname(__file__), "..")
PHASES = {
    "pilot": {"seed": 113202701, "alloc": {1: 160, 2: 267, 3: 267, 4: 266}},
    "main": {"seed": 113202799, "alloc": {1: 40, 2: 267, 3: 267, 4: 266}},
}
WORKERS = 6


def draw_sample(frame, phase):
    cfg = PHASES[phase]
    exclude = set()
    if phase == "main":
        pilot = [json.loads(l) for l in
                 open(os.path.join(ROOT, "data", "pilot_sample.jsonl"))]
        exclude = {(x["repository_name"], x["name"]) for x in pilot}
    rng = random.Random(cfg["seed"])
    sample = []
    for h in (1, 2, 3, 4):
        pool = sorted([x for x in frame if x["stratum"] == h
                       and (x["repository_name"], x["name"]) not in exclude],
                      key=lambda x: x["rank"])
        chosen = rng.sample(pool, cfg["alloc"][h])
        for x in chosen:
            sample.append({**x, "nh": cfg["alloc"][h], "phase": phase})
    return sample


def raw_filename(x):
    slug = re.sub(r"[^A-Za-z0-9_.-]+", "_",
                  f"{x['repository_name']}__{x['name']}")
    return f"s{x['stratum']}_r{x['rank']:05d}_{slug}.json"


def collect_one(args):
    x, phase = args
    fname = raw_filename(x)
    raw_dir = os.path.join(ROOT, "data", "raw", phase)
    path = os.path.join(raw_dir, fname)
    if os.path.exists(path):
        raw = json.load(open(path))
        v = pipeline.classify_raw(raw)
    else:
        raw, v = pipeline.audit_chart_live(x["repository_name"], x["name"])
        with open(path, "w") as f:
            json.dump(raw, f)
    ext = ((raw.get("detail") or {}).get("extracted") or {})
    ts = ext.get("ts", x.get("ts"))
    publisher = x.get("repository_organization") or x.get("repository_name")
    return {
        "phase": phase,
        "rank": x["rank"], "stratum": x["stratum"], "nh": x["nh"],
        "name": x["name"], "repository_name": x["repository_name"],
        "repository_organization": x.get("repository_organization"),
        "publisher": publisher, "stars": x.get("stars"),
        "version": x.get("version"), "ts": ts,
        "recent": core.is_recent(ts),
        "chart_signed": ext.get("signed", x.get("signed")),
        "chart_signatures": ext.get("signatures", x.get("signatures")),
        "chart_sign_key": bool(ext.get("sign_key")),
        "bucket": v["bucket"], "reason": v["reason"],
        "primary_image": v["primary_image"],
        "registry": v["registry"], "owner": v["owner"],
        "repository": (v["parsed"] or {}).get("repository"),
        "tag": (v["parsed"] or {}).get("tag"),
        "digest_pinned": (v["parsed"] or {}).get("pinned"),
        "mutable": v["mutable"],
        "D_root": v["D_root"], "D_arch": v["D_arch"],
        "manifest_kind": v["manifest_kind"],
        "has_attestation_manifest": v["has_attestation_manifest"],
        "attestation_count": v["attestation_count"],
        "linux_platforms": v["linux_platforms"],
        "has_crypto_signature": v["has_crypto_signature"],
        "has_signature": v["has_signature"],
        "has_signed_attestation": v["has_signed_attestation"],
        "signed_attestation_only": v["signed_attestation_only"],
        "has_unsigned_attestation": v["has_unsigned_attestation"],
        "track_a": v["track_a"], "class": v["class"],
        "detail_status": (raw.get("detail") or {}).get("status"),
        "manifest_status": (raw.get("manifest") or {}).get("status")
                           if raw.get("manifest") else None,
        "discovery_statuses": [
            {"kind": a["kind"], "target": a["target_digest"],
             "status": a["status"]} for a in raw.get("discovery") or []],
        "raw_file": f"data/raw/{phase}/{fname}",
        "collected_at": datetime.now(timezone.utc).isoformat(),
    }


def main():
    phase = sys.argv[1]
    assert phase in PHASES
    frame = [json.loads(l) for l in open(os.path.join(ROOT, "data", "frame.jsonl"))]
    meta = json.load(open(os.path.join(ROOT, "data", "frame_meta.json")))
    sample = draw_sample(frame, phase)
    os.makedirs(os.path.join(ROOT, "data", "raw", phase), exist_ok=True)
    with open(os.path.join(ROOT, "data", f"{phase}_sample.jsonl"), "w") as f:
        for x in sample:
            f.write(json.dumps({**x, "Nh": meta["Nh"][str(x["stratum"])]}) + "\n")
    print(f"{phase} sample seed={PHASES[phase]['seed']} n={len(sample)}", flush=True)
    rows = [None] * len(sample)
    done = 0
    with ThreadPoolExecutor(max_workers=WORKERS) as ex:
        futs = {ex.submit(collect_one, (x, phase)): i
                for i, x in enumerate(sample)}
        for fut in as_completed(futs):
            rows[futs[fut]] = fut.result()
            done += 1
            if done % 80 == 0 or done == len(sample):
                print(f"done {done}/{len(sample)} "
                      f"{dict(Counter(r['bucket'] for r in rows if r))}",
                      flush=True)
    with open(os.path.join(ROOT, "data", f"{phase}_rows.jsonl"), "w") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")
    print("buckets", dict(Counter(r["bucket"] for r in rows)))
    print("classes", dict(Counter(r["class"] for r in rows
                                  if r["bucket"] == "eligible")))
    if fetch.STOP.is_set():
        print("429 HARD STOP HIT")


if __name__ == "__main__":
    main()

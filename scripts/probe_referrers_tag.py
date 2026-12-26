#!/usr/bin/env python3
"""R1 supplementary probe: OCI referrers tag-schema fallback.

For every pooled eligible chart, GET the fallback tag sha256-<hex>
(an index of referrer descriptors) for D_root and D_arch on Docker
Hub, classify descriptors with core.classify_discovery_artifact, and
append artifacts to data/referrers_tag_probe.jsonl (one line per
chart). Docker Hub answered the referrers API with 200 for every
pooled query, so the spec fallback is not triggered there; this
probe exists so discovery-completeness does not rest on that.
Resume-safe: charts already in the probe file are skipped.
--merge appends probe artifacts into each raw file's discovery list
(kind=referrers_tag) so offline reclassification includes the channel.
"""
import json
import os
import sys
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
import core
import fetch
import pipeline

ROOT = os.path.join(os.path.dirname(__file__), "..")
PROBE = os.path.join(ROOT, "data", "referrers_tag_probe.jsonl")


def load_rows():
    rows = []
    for phase in ("pilot", "main"):
        rows += [json.loads(l) for l in
                 open(os.path.join(ROOT, "data", f"{phase}_rows.jsonl"))]
    return [r for r in rows if r["bucket"] == "eligible"]


def probe_one(r):
    digests = list(dict.fromkeys([r["D_root"], r["D_arch"]]))
    token, tstatus, terr = fetch.docker_token(r["repository"])
    arts = []
    if token is None:
        return {"raw_file": r["raw_file"], "chart":
                f"{r['repository_name']}/{r['name']}",
                "transport_error": {"status": tstatus, "error": terr},
                "artifacts": arts}
    for d in digests:
        tag = core.sig_tag_for(d, "")[:-1]
        status, hdrs, body, err, hit = fetch.docker_manifest(
            r["repository"], tag, token)
        art = {"kind": "referrers_tag", "target_digest": d, "tag": tag,
               "status": status, "cache_hit": hit}
        if status == 200:
            obj = pipeline._json_or_none(body)
            if obj is None or not isinstance(obj.get("manifests") or [], list):
                art["error"] = "referrers tag body not an OCI index object"
                art["body_text_capped"] = body[:65536].decode(
                    "utf-8", "replace")
            else:
                art["manifest"] = obj
                art["descriptors"] = obj.get("manifests") or []
                art["sha256"] = core.sha256_digest(body)
        elif err and status not in (404, -1):
            art["error"] = err
        arts.append(art)
        if status in (429, -1):
            break
    return {"raw_file": r["raw_file"],
            "chart": f"{r['repository_name']}/{r['name']}",
            "repository": r["repository"], "class_before": r["class"],
            "track_a_before": r["track_a"], "artifacts": arts,
            "probed_at": datetime.now(timezone.utc).isoformat()}


def main():
    if "--merge" in sys.argv:
        probe = [json.loads(l) for l in open(PROBE)]
        merged = 0
        for rec in probe:
            path = os.path.join(ROOT, rec["raw_file"])
            raw = json.load(open(path))
            have = {(a.get("kind"), a.get("target_digest"))
                    for a in raw.get("discovery") or []}
            for a in rec["artifacts"]:
                if (a["kind"], a["target_digest"]) not in have:
                    raw["discovery"].append(a)
                    merged += 1
            with open(path, "w") as f:
                json.dump(raw, f)
        print(f"merged {merged} referrers_tag artifacts into raw files")
        return
    rows = load_rows()
    done = set()
    if os.path.exists(PROBE):
        done = {json.loads(l)["raw_file"] for l in open(PROBE)}
    todo = [r for r in rows if r["raw_file"] not in done]
    print(f"eligible {len(rows)} done {len(done)} todo {len(todo)}",
          flush=True)
    with open(PROBE, "a") as out, \
            ThreadPoolExecutor(max_workers=6) as ex:
        futs = [ex.submit(probe_one, r) for r in todo]
        for i, fut in enumerate(as_completed(futs), 1):
            rec = fut.result()
            out.write(json.dumps(rec) + "\n")
            out.flush()
            if i % 80 == 0:
                print(f"probed {i}/{len(todo)}", flush=True)
    probe = [json.loads(l) for l in open(PROBE)]
    statuses = Counter(a["status"] for rec in probe
                       for a in rec["artifacts"])
    evidence = Counter()
    flips = []
    for rec in probe:
        for a in rec["artifacts"]:
            if a["status"] == 200 and not a.get("error"):
                ev = core.classify_discovery_artifact(a)
                if ev["signature"] or ev["signed_attestation"]:
                    evidence[(ev["signature"],
                              ev["signed_attestation"])] += 1
                    if rec.get("track_a_before"):
                        flips.append((rec["chart"], a["target_digest"],
                                      ev["detail"]))
    print("probe charts", len(probe), "statuses", dict(statuses))
    print("crypto evidence artifacts", dict(evidence))
    print("track_a flips", flips)
    if fetch.STOP.is_set():
        print("429 HARD STOP HIT")


if __name__ == "__main__":
    main()

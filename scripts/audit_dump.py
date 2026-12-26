#!/usr/bin/env python3
"""Deterministic audit selection + evidence extraction (script-assisted
disclosure: selection/extraction only; auditor re-derives each verdict
from the raw original in data/raw/<phase>/ and writes specific notes).

Usage:
  audit_dump.py pilot20   -> manual_audit/audit20_selection.json + dump
  audit_dump.py pooled80  -> audit80 (eligible, both classes)
  audit_dump.py excluded  -> excluded audit (incl. all errors)
"""
import json
import os
import random
import sys
from collections import Counter

ROOT = os.path.join(os.path.dirname(__file__), "..")


def load(phase):
    return [json.loads(l) for l in
            open(os.path.join(ROOT, "data", f"{phase}_rows.jsonl"))]


def key(r):
    return (r["rank"], r["repository_name"], r["name"])


def draw(pool, k, rng):
    pool = sorted(pool, key=key)
    return rng.sample(pool, min(k, len(pool)))


def _as_obj(v):
    """Raw artifacts store manifest bodies as dicts (live pipeline)
    or occasionally as JSON strings. R1 bug: evidence() only handled
    str, so every dump manifest was None and layer_mediaTypes /
    annotations were never extracted. Accept both, fail visibly."""
    if isinstance(v, dict):
        return v
    if isinstance(v, str):
        return json.loads(v)
    return None


def evidence(r):
    raw = json.load(open(os.path.join(ROOT, r["raw_file"])))
    det = raw.get("detail") or {}
    ext = det.get("extracted") or {}
    man = raw.get("manifest") or {}
    body = man.get("body")
    man_info = None
    if body is not None:
        try:
            m = _as_obj(body)
            if m is None:
                raise ValueError(f"manifest body type {type(body).__name__}")
            descs = []
            for d in m.get("manifests") or []:
                descs.append({
                    "digest": (d.get("digest") or "")[:19],
                    "mediaType": d.get("mediaType"),
                    "platform": d.get("platform"),
                    "annotations": d.get("annotations"),
                })
            man_info = {"mediaType": m.get("mediaType"),
                        "config_mediaType": (m.get("config") or {}).get("mediaType"),
                        "layers": [x.get("mediaType") for x in m.get("layers") or []],
                        "descriptors": descs}
        except Exception as e:
            man_info = {"unparseable": str(e)}
    disc = []
    for a in raw.get("discovery") or []:
        item = {"kind": a.get("kind"), "target": (a.get("target_digest") or "")[:19],
                "status": a.get("status")}
        mb = a.get("manifest")
        if mb is not None:
            try:
                mm = _as_obj(mb)
                if mm is None:
                    raise ValueError(f"discovery manifest type {type(mb).__name__}")
                item["layer_mediaTypes"] = [x.get("mediaType")
                                            for x in mm.get("layers") or []]
                item["annotations"] = mm.get("annotations")
                item["descriptors"] = [
                    {"artifactType": d.get("artifactType"),
                     "annotations": d.get("annotations")}
                    for d in mm.get("manifests") or []]
            except Exception:
                item["manifest_unparseable"] = True
        if a.get("descriptors") is not None:
            item["descriptors"] = [
                {"artifactType": d.get("artifactType"),
                 "annotations": d.get("annotations")}
                for d in a["descriptors"]]
        disc.append(item)
    return {
        "chart": f"{r['repository_name']}/{r['name']}",
        "rank": r["rank"], "stratum": r["stratum"], "phase": r.get("phase"),
        "raw_file": r["raw_file"],
        "pipeline": {"bucket": r["bucket"], "class": r["class"],
                     "track_a": r["track_a"], "reason": r["reason"]},
        "detail_status": det.get("status"),
        "containers_images": ext.get("containers_images"),
        "chart_signed": ext.get("signed"), "signatures": ext.get("signatures"),
        "primary_image": r["primary_image"], "registry": r["registry"],
        "owner": r["owner"], "repository": r["repository"], "tag": r["tag"],
        "manifest_status": man.get("status"), "manifest": man_info,
        "D_root": (r["D_root"] or "")[:19], "D_arch": (r["D_arch"] or "")[:19],
        "discovery": disc,
        "transport_error": raw.get("transport_error"),
    }


def main():
    mode = sys.argv[1]
    if mode == "refresh":
        # Rewrite dumps for the EXISTING selections only (selection is
        # frozen; re-drawing after a classification amendment would
        # silently change the audited set).
        rows = {r["raw_file"]: r for r in load("pilot") + load("main")}
        for out in ("audit20", "audit80", "audit_excluded"):
            sel = json.load(open(os.path.join(
                ROOT, "manual_audit", f"{out}_selection.json")))
            with open(os.path.join(ROOT, "manual_audit",
                                   f"{out}_dump.json"), "w") as f:
                json.dump([evidence(rows[x["raw_file"]]) for x in sel],
                          f, indent=1)
            print(out, "dump refreshed", len(sel))
        return
    if mode == "pilot20":
        rows = load("pilot")
        rng = random.Random(113202702)
        pools = [
            ("signed", [r for r in rows if r["class"] in
                        ("signed", "signed_attestation_only")], 3),
            ("A1", [r for r in rows if r["class"] == "A1"], 3),
            ("A2", [r for r in rows if r["class"] == "A2"], 3),
            ("non_docker_registry",
             [r for r in rows if r["bucket"] == "non_docker_registry"], 3),
            ("chart_no_indexed_images",
             [r for r in rows if r["bucket"] == "chart_no_indexed_images"], 3),
            ("image_or_tag_not_found_404",
             [r for r in rows if r["bucket"] == "image_or_tag_not_found_404"], 3),
            ("other_excluded_or_error",
             [r for r in rows if r["bucket"] not in
              ("eligible", "non_docker_registry", "chart_no_indexed_images",
               "image_or_tag_not_found_404")], 2),
        ]
        sel = []
        for label, pool, k in pools:
            got = draw(pool, k, rng)
            print(label, len(got), "/", len(pool))
            sel += got
        assert len(sel) == 20, len(sel)
        out = "audit20"
    elif mode == "pooled80":
        rows = load("pilot") + load("main")
        rng = random.Random(113202703)
        elig = [r for r in rows if r["bucket"] == "eligible"]
        signed = [r for r in elig if not r["track_a"]]
        a1 = [r for r in elig if r["class"] == "A1"]
        a2 = [r for r in elig if r["class"] == "A2"]
        # all signed if <=40 else 40; remainder split A1/A2 proportional-ish
        n_signed = min(40, len(signed))
        rest = 80 - n_signed
        n_a1 = rest // 2
        sel = (draw(signed, n_signed, rng) + draw(a1, n_a1, rng)
               + draw(a2, rest - n_a1, rng))
        print("signed", n_signed, "/", len(signed), "A1", n_a1, "/", len(a1),
              "A2", rest - n_a1, "/", len(a2))
        assert len(sel) == 80, len(sel)
        out = "audit80"
    elif mode == "excluded":
        rows = load("pilot") + load("main")
        rng = random.Random(113202704)
        excl = [r for r in rows if r["bucket"] != "eligible"]
        by = Counter(r["bucket"] for r in excl)
        print("excluded buckets", dict(by))
        errors = [r for r in excl if r["bucket"] in
                  ("rate_limited_or_network_error", "rate_limited_stop",
                   "parse_error", "discovery_error", "detail_error")]
        sel = list(errors)
        for bucket in sorted(by):
            if bucket in ("rate_limited_or_network_error", "rate_limited_stop",
                          "parse_error", "discovery_error", "detail_error"):
                continue
            sel += draw([r for r in excl if r["bucket"] == bucket], 6, rng)
        out = "audit_excluded"
    else:
        raise SystemExit(mode)
    os.makedirs(os.path.join(ROOT, "manual_audit"), exist_ok=True)
    with open(os.path.join(ROOT, "manual_audit", f"{out}_selection.json"), "w") as f:
        json.dump([{"chart": f"{r['repository_name']}/{r['name']}",
                    "rank": r["rank"], "stratum": r["stratum"],
                    "phase": r.get("phase"), "bucket": r["bucket"],
                    "class": r["class"], "raw_file": r["raw_file"]}
                   for r in sel], f, indent=1)
    with open(os.path.join(ROOT, "manual_audit", f"{out}_dump.json"), "w") as f:
        json.dump([evidence(r) for r in sel], f, indent=1)
    print(out, "selected", len(sel))


if __name__ == "__main__":
    main()

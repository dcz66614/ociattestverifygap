#!/usr/bin/env python3
"""P113R analysis: pilot gates + (if main exists) pooled headline,
main-only and P113-overlap-excluded sensitivities. Writes
data/results.json, data/gates.json, summary.json (single source)."""
import json
import os
import sys
from collections import Counter

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
import core
from collections import Counter as _Counter

ROOT = os.path.join(os.path.dirname(__file__), "..")


def load_rows(phase):
    p = os.path.join(ROOT, "data", f"{phase}_rows.jsonl")
    if not os.path.exists(p):
        return None
    return [json.loads(l) for l in open(p)]


def discovery_channels(rows):
    """Channel/status/evidence split from raw discovery artifacts
    (R1: referrers 200/404 distribution + signed-39 channel split +
    referrers-tag fallback probe, all recomputed from raw originals)."""
    elig = [r for r in rows if r["bucket"] == "eligible"]
    status = _Counter(); evidence = _Counter(); combos = _Counter()
    ref_desc = _Counter(); artifact_types = _Counter()
    for r in elig:
        raw = json.load(open(os.path.join(ROOT, r["raw_file"])))
        disc = core.classify_discovery(raw.get("discovery") or [])
        for a, ev in zip(raw.get("discovery") or [], disc["evidence"]):
            status[f"{a['kind']}:{a['status']}"] += 1
            if ev["signature"] or ev["signed_attestation"]:
                evidence[f"{a['kind']}:sig={ev['signature']},"
                         f"signed_att={ev['signed_attestation']}"] += 1
            if a["kind"] in ("referrers", "referrers_tag"):
                ref_desc[f"{a['kind']}:{a['status']}:"
                         f"desc={len(a.get('descriptors') or [])}"] += 1
                for d in a.get("descriptors") or []:
                    artifact_types[str(d.get("artifactType"))] += 1
        if r.get("has_crypto_signature"):
            combos["+".join(sorted(
                {e["kind"] for e in disc["evidence"]
                 if e["signature"] or e["signed_attestation"]}))] += 1
    return {
        "eligible_charts": len(elig),
        "status_counts": dict(sorted(status.items())),
        "referrers_descriptor_counts": dict(sorted(ref_desc.items())),
        "referrer_artifact_types": dict(sorted(artifact_types.items())),
        "crypto_evidence_artifacts": dict(sorted(evidence.items())),
        "signed_channel_combinations": dict(sorted(combos.items())),
        "has_signature_k": sum(1 for r in elig if r.get("has_signature")),
        "has_signed_attestation_k": sum(
            1 for r in elig if r.get("has_signed_attestation")),
        "signed_attestation_only_k": sum(
            1 for r in elig if r.get("signed_attestation_only")),
        "has_unsigned_attestation_k": sum(
            1 for r in elig if r.get("has_unsigned_attestation")),
    }


def analyze(rows, Nh, kind, seed):
    elig = [r for r in rows if r["bucket"] == "eligible"]
    errors = [r for r in rows if r["bucket"] in core.ERROR_BUCKETS]
    track_a = [r for r in elig if r["track_a"]]
    a1 = [r for r in elig if r["class"] == "A1"]
    a2 = [r for r in elig if r["class"] == "A2"]
    e = lambda r: 1 if r["bucket"] == "eligible" else 0
    a = lambda r: 1 if r.get("track_a") else 0
    cls = lambda c: (lambda r: 1 if r.get("class") == c else 0)
    recent_elig = [r for r in elig if r["recent"]]
    return {
        "kind": kind, "seed": seed, "n_sampled": len(rows),
        "nh": {str(h): sum(1 for r in rows if r["stratum"] == h)
               for h in (1, 2, 3, 4)},
        "buckets": dict(Counter(r["bucket"] for r in rows)),
        "per_stratum": {
            str(h): {
                "n": sum(1 for r in rows if r["stratum"] == h),
                "eligible": sum(1 for r in elig if r["stratum"] == h),
                "eligible_rate": (sum(1 for r in elig if r["stratum"] == h)
                                  / max(1, sum(1 for r in rows
                                               if r["stratum"] == h))),
                "track_a": sum(1 for r in track_a if r["stratum"] == h),
                "a1": sum(1 for r in a1 if r["stratum"] == h),
                "track_a_raw": (
                    sum(1 for r in track_a if r["stratum"] == h)
                    / max(1, sum(1 for r in elig if r["stratum"] == h))),
                "buckets": dict(Counter(r["bucket"] for r in rows
                                        if r["stratum"] == h)),
            } for h in (1, 2, 3, 4)},
        "eligible": len(elig),
        "classes": dict(Counter(r["class"] for r in elig)),
        "raw_counts": {
            "track_a": f"{len(track_a)}/{len(elig)}",
            "a1": f"{len(a1)}/{len(elig)}",
            "a2": f"{len(a2)}/{len(elig)}",
            "signed": f"{sum(1 for r in elig if r['class'] in ('signed','signed_attestation_only'))}/{len(elig)}",
            "eligible_of_sampled": f"{len(elig)}/{len(rows)}",
        },
        "track_a_k": len(track_a), "a1_k": len(a1), "a2_k": len(a2),
        "signed_k": sum(1 for r in elig if r["class"] == "signed"),
        "signed_attestation_only_k": sum(
            1 for r in elig if r["class"] == "signed_attestation_only"),
        "track_a_raw": len(track_a) / len(elig) if elig else None,
        "track_a_wilson": core.wilson(len(track_a), len(elig)),
        "a1_raw_share": len(a1) / len(elig) if elig else None,
        "a2_raw_share": len(a2) / len(elig) if elig else None,
        "eligible_rate_ht": core.ht_ratio(rows, e, lambda r: 1, Nh),
        "track_a_ht": core.ht_ratio(rows, a, e, Nh),
        "a1_ht": core.ht_ratio(rows, cls("A1"), e, Nh),
        "a2_ht": core.ht_ratio(rows, cls("A2"), e, Nh),
        "signed_ht": core.ht_ratio(
            rows, lambda r: 1 if r.get("has_crypto_signature") else 0, e, Nh),
        "unconditional_track_a_ht": core.ht_ratio(rows, a, lambda r: 1, Nh),
        "error_k": len(errors),
        "error_share": len(errors) / len(rows),
        "errors": [{"rank": r["rank"], "stratum": r["stratum"],
                    "chart": f"{r['repository_name']}/{r['name']}",
                    "bucket": r["bucket"], "reason": r["reason"]}
                   for r in errors],
        "non_docker_registries": dict(Counter(
            r["registry"] for r in rows if r["bucket"] == "non_docker_registry")),
        "track_a_owners": len({r["owner"] for r in track_a}),
        "eligible_owners": len({r["owner"] for r in elig}),
        "a1_publishers": len({r["publisher"] for r in a1}),
        "a1_owners": len({r["owner"] for r in a1}),
        "loo": core.loo(rows, a, e, Nh, cluster_key="owner"),
        "recent": {
            "eligible": len(recent_elig),
            "track_a_k": sum(1 for r in recent_elig if r["track_a"]),
            "track_a_ht": core.ht_ratio(
                rows, lambda r: a(r) if r["recent"] else 0,
                lambda r: e(r) if r["recent"] else 0, Nh),
        },
        "manski_errors_only": core.manski(rows, Nh, core.ERROR_BUCKETS),
        "manski_errors_plus_404": core.manski(
            rows, Nh, core.ERROR_BUCKETS | {"image_or_tag_not_found_404"}),
        "manski_all_chart": core.manski_all_frame(rows, Nh),
        "manski_all_chart_denominator": (
            "full frame; every non-eligible bucket unknown, so lower "
            "bound = unconditional Track A share"),
        "discovery_channels": discovery_channels(rows),
        "track_b": {
            "mutable_tag_eligible_k": sum(1 for r in elig if r["mutable"]),
            "digest_pinned_eligible_k": sum(1 for r in elig
                                            if r["digest_pinned"]),
            "chart_signed_eligible_k": sum(1 for r in elig
                                           if r["chart_signed"]),
            "manifest_kinds": dict(Counter(r["manifest_kind"] for r in elig)),
        },
    }


def main():
    meta = json.load(open(os.path.join(ROOT, "data", "frame_meta.json")))
    Nh = {int(k): v for k, v in meta["Nh"].items()}
    pilot = load_rows("pilot")
    assert pilot, "pilot rows missing"
    summary = {
        "project": "P113R OciAttestVerifyGap",
        "frame_N": meta["rows"], "Nh": meta["Nh"],
        "frame_sha256": meta["frame_sha256"],
        "frame_fetched_at": meta["fetched_at"],
        "pilot": analyze(pilot, Nh, "pilot", 113202701),
    }
    gates = core.evaluate_gates(summary["pilot"])
    # audit gate filled by audit script if present
    for name in ("audit20_result.json",):
        p = os.path.join(ROOT, "manual_audit", name)
        if os.path.exists(p):
            ar = json.load(open(p))
            summary["audit20"] = ar
            gates["gates"][7]["observed"] = f"{ar['agree']}/{ar['total']}"
            gates["gates"][7]["pass"] = ar["agree"] == ar["total"] == 20
            gates["audit"] = "done"
            gates["overall"] = ("PASS" if all(g["pass"] for g in gates["gates"])
                                else "FAIL")
    summary["gates"] = gates
    main_rows = load_rows("main")
    if main_rows:
        pooled = pilot + main_rows
        summary["main"] = analyze(main_rows, Nh, "main", 113202799)
        summary["pooled"] = analyze(pooled, Nh, "pooled", None)
        # P113 overlap sensitivity
        p113_sample = os.path.join(ROOT, "..", "p113-establishment",
                                   "data", "pilot_sample.jsonl")
        if os.path.exists(p113_sample):
            p113 = {(json.loads(l)["repository_name"], json.loads(l)["name"])
                    for l in open(p113_sample)}
            overlap = [r for r in pooled
                       if (r["repository_name"], r["name"]) in p113]
            excl = [r for r in pooled
                    if (r["repository_name"], r["name"]) not in p113]
            summary["p113_overlap"] = {
                "overlap_n": len(overlap),
                "overlap_eligible": sum(1 for r in overlap
                                        if r["bucket"] == "eligible"),
                "excluded_analysis": analyze(excl, Nh, "pooled_excl_p113_overlap", None),
            }
    with open(os.path.join(ROOT, "data", "results.json"), "w") as f:
        json.dump(summary["pooled"] if main_rows else summary["pilot"], f, indent=1)
    with open(os.path.join(ROOT, "data", "gates.json"), "w") as f:
        json.dump(gates, f, indent=1)
    with open(os.path.join(ROOT, "summary.json"), "w") as f:
        json.dump(summary, f, indent=1)
    for k in ("pilot", "main", "pooled"):
        if k in summary:
            r = summary[k]
            print(k, "n", r["n_sampled"], "eligible", r["eligible"],
                  "buckets", r["buckets"], "classes", r["classes"],
                  "TrackA HT", round(r["track_a_ht"]["estimate"], 4),
                  [round(x, 4) for x in r["track_a_ht"]["ci"]],
                  "A1 HT", round(r["a1_ht"]["estimate"], 4))
    print("gates", [(g["id"], g["pass"]) for g in gates["gates"]],
          gates["overall"])


if __name__ == "__main__":
    main()

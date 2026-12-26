#!/usr/bin/env python3
"""Generate README.md, RESULTS_SUMMARY.md, RECORDS_DIGEST.md,
AUDIT_EVIDENCE.md from summary.json + audit results (single source)."""
import json
import os

ROOT = os.path.join(os.path.dirname(__file__), "..")
S = json.load(open(os.path.join(ROOT, "summary.json")))
P, PI = S["pooled"], S["pilot"]


def pct(x, d=1):
    return f"{100*x:.{d}f}%"


def ci(v):
    return f"[{100*v['ci'][0]:.1f}, {100*v['ci'][1]:.1f}]"


def load_audit(name):
    p = os.path.join(ROOT, "manual_audit", name)
    return json.load(open(p)) if os.path.exists(p) else None


def main():
    a20 = load_audit("audit20_result.json") or {}
    a80 = load_audit("audit80_result.json") or {}
    aex = load_audit("audit_excluded_result.json") or {}
    gates = S["gates"]
    headline = (f"Track A (no crypto signature) {pct(P['track_a_ht']['estimate'])} "
                f"HT CI {ci(P['track_a_ht'])}, raw {P['raw_counts']['track_a']}; "
                f"A1 trap {pct(P['a1_ht']['estimate'])} HT raw {P['raw_counts']['a1']}; "
                f"A2 {pct(P['a2_ht']['estimate'])} HT raw {P['raw_counts']['a2']}; "
                f"signed {pct(P['signed_ht']['estimate'])} HT raw {P['raw_counts']['signed']} "
                f"(signed {P['signed_k']} + signed_attestation_only "
                f"{P['signed_attestation_only_k']})")
    results = f"""# P113R OciAttestVerifyGap — results

Pooled n={P['n_sampled']:,} (pilot {PI['n_sampled']} seed 113202701 +
main {S['main']['n_sampled']} seed 113202799, disjoint), frame
N={S['frame_N']:,} Artifact Hub kind=0 non-deprecated charts
(SHA-256 {S['frame_sha256']}), strata Nh 200/1300/3500/14451,
pooled nh {P['nh']['1']}/{P['nh']['2']}/{P['nh']['3']}/{P['nh']['4']}
(S1 census). Eligible (Docker Hub primary image, linux manifest)
{P['raw_counts']['eligible_of_sampled']}.

**Headline: {headline}.**

- Pilot gates: {sum(1 for g in gates['gates'] if g['pass'])}/8 pass
  (eligible {PI['eligible']} >= 240; errors {pct(PI['error_share'])};
  Track A HT {pct(PI['track_a_ht']['estimate'])} CI {ci(PI['track_a_ht'])};
  A1 raw {PI['a1_k']} publishers {PI['a1_publishers']}; owners
  {PI['track_a_owners']}; LOO min {pct(PI['loo']['min'])}; recent HT
  {pct(PI['recent']['track_a_ht']['estimate'])}; audit20
  {a20.get('agree')}/{a20.get('total')}).
- Unconditional Track A over frame:
  {pct(P['unconditional_track_a_ht']['estimate'])} HT.
- Recent (ts >= 2025-01-01) Track A HT
  {pct(P['recent']['track_a_ht']['estimate'])} (eligible
  {P['recent']['eligible']}).
- LOO min {pct(P['loo']['min'])} over {P['loo']['clusters']} owner
  clusters (all rows retained).
- Manski identification bounds (not CIs): errors-only
  [{100*P['manski_errors_only'][0]:.1f}, {100*P['manski_errors_only'][1]:.1f}];
  errors+404 [{100*P['manski_errors_plus_404'][0]:.1f},
  {100*P['manski_errors_plus_404'][1]:.1f}]; all-chart
  [{100*P['manski_all_chart'][0]:.1f}, {100*P['manski_all_chart'][1]:.1f}].
- Manski all-chart denominator: full frame, every non-eligible
  bucket unknown (incl. private_or_auth_gated
  {P['buckets'].get('private_or_auth_gated',0)}), so the lower bound
  equals the unconditional Track A share above.
- Discovery channels (pooled eligible): status counts
  {json.dumps(P['discovery_channels']['status_counts'], sort_keys=True)};
  signed channel combinations
  {json.dumps(P['discovery_channels']['signed_channel_combinations'], sort_keys=True)};
  referrer artifactTypes
  {json.dumps(P['discovery_channels']['referrer_artifact_types'], sort_keys=True)}.
  Referrers API answered 200 for every pooled query (no 404);
  referrers tag-schema fallback (sha256-<hex>) was probed live for
  every eligible chart (see status counts).
- Buckets pooled: {json.dumps(P['buckets'], sort_keys=True)}.
- Non-Docker registries: {json.dumps(P['non_docker_registries'], sort_keys=True)}.
- Track B: mutable tag {P['track_b']['mutable_tag_eligible_k']}/{P['eligible']}
  eligible; digest-pinned {P['track_b']['digest_pinned_eligible_k']};
  chart-signed {P['track_b']['chart_signed_eligible_k']} eligible
  (chart .prov does not sign the image).
- Discovery channels: {json.dumps(P['discovery_channels'], sort_keys=True)}
Signed split: signed {P['signed_k']} + signed_attestation_only {P['signed_attestation_only_k']} (38+1 before R1 correction).
Manski all-chart denominator: full frame, all non-eligible unknown.
Audits: pilot20 {a20.get('agree')}/{a20.get('total')}, pooled80
  {a80.get('agree')}/{a80.get('total')}, excluded
  {aex.get('agree')}/{aex.get('total')} (non-blind, script-assisted extraction
  disclosed; each case verified against raw original; full
  per-case notes in AUDIT_EVIDENCE.md).
- Scope: Docker Hub primary images only (ghcr/quay manifest endpoints
  unreachable from collection VM, disclosed pre-freeze); structural
  signature existence only, no trust-root/Rekor verification;
  chart-equal-weight, not dependent-repo-weighted exposure.
- P113 disclosure: predecessor pilot n=640 failed gate 1 only
  (eligible 237 < 240); P113R same thresholds, fresh seeds, live
  re-fetch. P113 overlap in pooled sample:
  {S.get('p113_overlap', {}).get('overlap_n')} units
  ({S.get('p113_overlap', {}).get('overlap_eligible')} eligible);
  overlap-excluded Track A HT
  {pct(S['p113_overlap']['excluded_analysis']['track_a_ht']['estimate']) if S.get('p113_overlap') else 'n/a'}.
- Main-only Track A HT {pct(S['main']['track_a_ht']['estimate'])}
  CI {ci(S['main']['track_a_ht'])}.
"""
    readme = f"""# OciAttestVerifyGap (P113R)

How often does a Helm chart's primary image carry no cryptographic
signature artifact discoverable by admission tooling — and how often
is it the A1 trap (unsigned BuildKit attestation-manifest inside the
index, looks attested, verifies as nothing)?

**{headline}** (pooled n={P['n_sampled']:,}, eligible
{P['raw_counts']['eligible_of_sampled']}, Artifact Hub frame
N={S['frame_N']:,}). Chart-equal-weight; Docker Hub primary scope
only; structural existence, not trust verification. See
RESULTS_SUMMARY.md, SPEC_FREEZE.md, NOVELTY_REVIEW.md, paper/main.pdf.

## CLI
```
oci-attest-audit image docker.io/library/alpine:latest
oci-attest-audit chart bitnami/redis
oci-attest-audit audit-record data/raw/pilot/<file>.json
```
Exit 0 = signed, 1 = Track A (unsigned; `--buildkit-trap-only`
restricts to A1), 2 = error/excluded. Run from source:
`PYTHONPATH=src python3 -m cli image <ref>` or `pip install .`.

## Reproduce
```
python3 tests/test_core.py
python3 scripts/collect.py pilot   # live re-fetch; resume-safe
python3 scripts/collect.py main
python3 scripts/analyze.py
python3 scripts/build_paper.py     # pdflatex from shipped main.tex
python3 scripts/verify.py
```
Raw artifacts for every sampled chart are in `data/raw/`;
`summary.json` is the single numeric source; `scripts/verify.py`
fail-closed re-derives every headline number offline.
"""
    # records digest: strata table incl 404 by stratum
    rows = []
    for h in (1, 2, 3, 4):
        ps = P["per_stratum"][str(h)]
        rows.append(
            f"| S{h} | {ps['n']} | {ps['eligible']} | {ps['track_a']} | "
            f"{ps['a1']} | {ps['buckets'].get('image_or_tag_not_found_404', 0)} | "
            f"{ps['buckets'].get('non_docker_registry', 0)} | "
            f"{ps['buckets'].get('chart_no_indexed_images', 0)} |")
    digest = f"""# P113R records digest

Frame N={S['frame_N']:,}, SHA-256 {S['frame_sha256']}, fetched
{S['frame_fetched_at']}. Pilot seed 113202701 n={PI['n_sampled']};
main seed 113202799 n={S['main']['n_sampled']}; pooled
n={P['n_sampled']:,}. Headline: {headline}.

| Stratum | n | Eligible | Track A | A1 | 404 | Non-Docker | No indexed images |
|---|---|---|---|---|---|---|---|
{chr(10).join(rows)}

Buckets pooled: {json.dumps(P['buckets'], sort_keys=True)}
Classes eligible: {json.dumps(P['classes'], sort_keys=True)}
Raw counts: {json.dumps(P['raw_counts'], sort_keys=True)}
Manski errors-only [{100*P['manski_errors_only'][0]:.2f},
{100*P['manski_errors_only'][1]:.2f}]; errors+404
[{100*P['manski_errors_plus_404'][0]:.2f},
{100*P['manski_errors_plus_404'][1]:.2f}]; all-chart
[{100*P['manski_all_chart'][0]:.2f}, {100*P['manski_all_chart'][1]:.2f}].
Discovery channels: {json.dumps(P['discovery_channels'], sort_keys=True)}
Signed split: signed {P['signed_k']} + signed_attestation_only {P['signed_attestation_only_k']} (38+1 before R1 correction).
Manski all-chart denominator: full frame, all non-eligible unknown.
Audits: pilot20 {a20.get('agree')}/{a20.get('total')} (seed 113202702),
pooled80 {a80.get('agree')}/{a80.get('total')} (seed 113202703),
excluded {aex.get('agree')}/{aex.get('total')} (seed 113202704, incl.
all error-bucket rows). Non-blind, script-assisted extraction disclosed in each
audit file; auditor verified every case against the raw original;
full per-case notes in AUDIT_EVIDENCE.md.
Scope: Docker Hub primary only, chart-equal-weight. Release zip member count and SHA-256 are in release/SHA256SUMS and
release/VERIFY_LOG.txt (verbatim copies in handoff SOURCE_BUNDLE.py).
"""
    audit_ev = "# P113R audit evidence (summary)\n\n"
    for label, a, fname in (("Pilot audit20", a20, "AUDIT20.md"),
                            ("Pooled audit80", a80, "AUDIT80.md"),
                            ("Excluded audit", aex, "AUDIT_EXCLUDED.md")):
        audit_ev += (f"- {label}: {a.get('agree')}/{a.get('total')} agree, "
                     f"by class {json.dumps(a.get('by_class', {}), sort_keys=True)}; "
                     f"full per-case notes in manual_audit/{fname}.\n")
    audit_ev += ("\nMethod disclosure: audits were NON-BLIND (auditors saw "
                 "pipeline bucket/class in selection/dump) and deterministic "
                 "selection/evidence extraction were script-assisted "
                 "(scripts/audit_dump.py; R1 dict/str bug left dump manifest "
                 "fields null, dumps regenerated for frozen selections); "
                 "auditors re-derived every verdict from the raw original "
                 "JSON against SPEC_FREEZE and wrote a specific note per "
                 "case. No classifier code produced the audit verdicts.\n")
    for fname in ("AUDIT20.md", "AUDIT80.md", "AUDIT_EXCLUDED.md"):
        audit_ev += ("\n\n---\n\n# Full per-case notes: manual_audit/"
                     + fname + "\n\n"
                     + open(os.path.join(ROOT, "manual_audit", fname)).read())
    for name, text in (("RESULTS_SUMMARY.md", results),
                       ("README.md", readme),
                       ("RECORDS_DIGEST.md", digest),
                       ("AUDIT_EVIDENCE.md", audit_ev)):
        with open(os.path.join(ROOT, name), "w") as f:
            f.write(text)
        print(name, len(text))


if __name__ == "__main__":
    main()

# P113R records digest

Frame N=19,451, SHA-256 4fccbbc20d6e08f7c53ec186bfc1c47648281b81c3ac3b69775be5f10425cca8, fetched
2026-12-26T07:04:30.484332+00:00. Pilot seed 113202701 n=960;
main seed 113202799 n=840; pooled
n=1,800. Headline: Track A (no crypto signature) 96.7% HT CI [95.0, 98.4], raw 562/600; A1 trap 45.5% HT raw 268/600; A2 51.2% HT raw 294/600; signed 3.3% HT raw 38/600 (signed 35 + signed_attestation_only 3).

| Stratum | n | Eligible | Track A | A1 | 404 | Non-Docker | No indexed images |
|---|---|---|---|---|---|---|---|
| S1 | 200 | 64 | 54 | 34 | 32 | 74 | 28 |
| S2 | 534 | 200 | 184 | 84 | 26 | 176 | 127 |
| S3 | 534 | 190 | 181 | 82 | 11 | 173 | 146 |
| S4 | 532 | 146 | 143 | 68 | 10 | 170 | 172 |

Buckets pooled: {"chart_no_indexed_images": 473, "detail_error": 5, "discovery_error": 1, "eligible": 600, "image_or_tag_not_found_404": 79, "non_container_or_invalid_manifest": 1, "non_docker_registry": 593, "private_or_auth_gated": 47, "unparseable_ref": 1}
Classes eligible: {"A1": 268, "A2": 294, "signed": 35, "signed_attestation_only": 3}
Raw counts: {"a1": "268/600", "a2": "294/600", "eligible_of_sampled": "600/1800", "signed": "38/600", "track_a": "562/600"}
Manski errors-only [94.05,
96.80]; errors+404
[87.56,
97.02]; all-chart
[28.65, 99.03].
Discovery channels: {"crypto_evidence_artifacts": {"att_tag:sig=False,signed_att=True": 15, "referrers:sig=False,signed_att=True": 4, "referrers:sig=True,signed_att=False": 33, "referrers:sig=True,signed_att=True": 2, "referrers_tag:sig=False,signed_att=True": 1, "referrers_tag:sig=True,signed_att=False": 20, "sig_tag:sig=True,signed_att=False": 37}, "eligible_charts": 600, "has_signature_k": 35, "has_signed_attestation_k": 20, "has_unsigned_attestation_k": 103, "referrer_artifact_types": {"None": 1, "application/vnd.cncf.notary.signature": 39, "application/vnd.cyclonedx+json": 1, "application/vnd.dev.sigstore.bundle.v0.3+json": 44, "application/vnd.docker.attestation.manifest.v1+json": 111}, "referrers_descriptor_counts": {"referrers:200:desc=0": 917, "referrers:200:desc=1": 123, "referrers:200:desc=15": 1, "referrers:200:desc=2": 10, "referrers:200:desc=3": 3, "referrers:200:desc=4": 2, "referrers_tag:200:desc=1": 21, "referrers_tag:404:desc=0": 1035}, "signed_attestation_only_k": 3, "signed_channel_combinations": {"att_tag+referrers": 1, "att_tag+referrers+referrers_tag+sig_tag": 9, "att_tag+referrers_tag+sig_tag": 1, "att_tag+sig_tag": 4, "referrers": 12, "referrers+referrers_tag": 2, "referrers+sig_tag": 1, "sig_tag": 8}, "status_counts": {"att_tag:200": 15, "att_tag:404": 1041, "referrers:200": 1056, "referrers_tag:200": 21, "referrers_tag:404": 1035, "sig_tag:200": 37, "sig_tag:404": 1019}}
Signed split: signed 35 + signed_attestation_only 3 (38+1 before R1 correction).
Manski all-chart denominator: full frame, all non-eligible unknown.
Audits: pilot20 20/20 (seed 113202702),
pooled80 80/80 (seed 113202703),
excluded 32/32 (seed 113202704, incl.
all error-bucket rows). Non-blind, script-assisted extraction disclosed in each
audit file; auditor verified every case against the raw original;
full per-case notes in AUDIT_EVIDENCE.md.
Scope: Docker Hub primary only, chart-equal-weight. Release zip member count and SHA-256 are in release/SHA256SUMS and
release/VERIFY_LOG.txt (verbatim copies in handoff SOURCE_BUNDLE.py).

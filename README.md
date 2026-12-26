# OciAttestVerifyGap (P113R)

How often does a Helm chart's primary image carry no cryptographic
signature artifact discoverable by admission tooling — and how often
is it the A1 trap (unsigned BuildKit attestation-manifest inside the
index, looks attested, verifies as nothing)?

**Track A (no crypto signature) 96.7% HT CI [95.0, 98.4], raw 562/600; A1 trap 45.5% HT raw 268/600; A2 51.2% HT raw 294/600; signed 3.3% HT raw 38/600 (signed 35 + signed_attestation_only 3)** (pooled n=1,800, eligible
600/1800, Artifact Hub frame
N=19,451). Chart-equal-weight; Docker Hub primary scope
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

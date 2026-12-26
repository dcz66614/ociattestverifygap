# P113R OciAttestVerifyGap — SPEC FREEZE (replacement)

Frozen: 2026-12-26, before any P113R sample was drawn or outcome
inspected. Gate thresholds identical to P113 and do not move after
outcomes are seen. Changes require dated amendment.

## Why a replacement (P113 disclosure)
P113 (same question, frozen 2026-12-26) ran pilot n=640 equal
allocation and failed gate 1 only: eligible 237 < 240. Other gates
passed by wide margins (Track A HT 97.37% CI [94.85,99.89]; A1 HT
40.56% raw 114 publishers 98; owners 146; LOO min 96.79%; recent HT
93.92%; errors 0; audit20 20/20). Per P112->P112R precedent, P113R
re-runs with a larger pilot, fresh seeds, same thresholds. P113
outcomes are used only for pilot sizing (eligible rate 237/640 =
37.0%; stratum rates S1 49/160, S2 64/160, S3 61/160, S4 63/160),
disclosed here. P113 raw files are never reused as P113R outcomes;
every P113R unit is re-fetched live. Overlap with the P113 pilot is
expected under a fresh draw; realised overlap will be reported with
an overlap-excluded pooled sensitivity (weights recomputed).

## Question
Among public Artifact Hub Helm charts whose primary container image is
on Docker Hub, how often does that image carry NO cryptographic
signature artifact discoverable by standard admission tooling
(cosign-style `.sig`/`.att` tags or OCI referrers), so strict
verifyImages/Ratify/Binary-Authorization admission deterministically
rejects it although author build/push/deploy is green? Split:
A1 unsigned-BuildKit-attestation trap (in-index
`vnd.docker.reference.type=attestation-manifest`, platform
unknown/unknown, and no crypto signature) vs A2 bare (neither).

## Reachability constraint (disclosed, pre-freeze, from P113 probe)
From the collection VM, Docker Hub registry (registry-1.docker.io),
registry.k8s.io and mirror.gcr.io manifest endpoints respond;
ghcr.io/quay.io/gcr.io/cgr.dev manifest endpoints hang to timeout
(token endpoints respond). Therefore the eligible population is
explicitly **charts whose primary image registry is Docker Hub**.
Non-Docker primaries are an excluded bucket, counted by registry,
with Manski-style sensitivity bounds for the all-chart estimand.
No claim is made about ghcr/quay signing rates.

## Frame
Same frozen frame snapshot as P113 (fetched 2026-12-26T07:04Z):
Artifact Hub search API kind=0, deprecated=false, sort=stars desc;
N=19,451 after dedupe; frame SHA-256
4fccbbc20d6e08f7c53ec186bfc1c47648281b81c3ac3b69775be5f10425cca8
(data/frame.jsonl, data/frame_meta.json). Strata by rank:
S1 1-200 (Nh=200), S2 201-1,500 (Nh=1,300), S3 1,501-5,000
(Nh=3,500), S4 5,001-end (Nh=14,451).

## Sampling
Pilot n=960, allocation S1 160 / S2 267 / S3 267 / S4 266 (S1 capped
below its Nh=200 so a disjoint main remains possible), SRSWOR within
stratum, seed 113202701. Expected eligible from P113 stratum rates:
160x.306+267x.400+267x.381+266x.394 = approx 362, margin over 240.
If pilot gates pass, main n=840, allocation S1 40 (the S1 remainder;
pooled S1 is then a census of 200) / S2 267 / S3 267 / S4 266,
seed 113202799, drawn SRSWOR from frame units not in the P113R pilot
(disjoint). Pooled pilot+main per stratum is a sequential SRSWOR of
size nh = pilot+main (200/534/534/532); pooled is the headline set,
main-only and P113-overlap-excluded are sensitivities. Pilot gates
use pilot data only. If any gate fails: NO-GO, no main.

## Per-chart collection (read-only static, no layers, no exec)
Identical to P113 (core.py/fetch.py/pipeline.py reused unchanged
except project naming):
1. Detail GET /api/v1/packages/helm/{repo}/{name}; primary image =
   containers_images[0].image verbatim. Absent/empty -> excluded
   chart_no_indexed_images.
2. Parse image ref: implicit registry docker.io; aliases normalised;
   library/ prefix; tag default latest; digest pin recorded.
   Non-Docker -> excluded non_docker_registry. Unparseable ->
   excluded unparseable_ref.
3. Docker Hub anonymous token, GET manifest by tag (or digest if
   pinned), OCI/Docker Accept list, curl transport, <=2MiB cap.
   404 -> excluded image_or_tag_not_found_404; 401/403 -> excluded
   private_or_auth_gated; 429/timeout/5xx/network -> error bucket
   (Manski), one retry after >=5s for timeout/5xx only, never retry
   429 (stop-flag: remaining units get rate_limited_stop, disclosed).
4. Eligibility: index/manifest-list with >=1 linux platform child
   (os=linux, arch in amd64/arm64/arm/386/ppc64le/s390x/riscv64), or
   single manifest with image config mediaType. Else excluded
   non_container_or_invalid_manifest. Parse errors fail closed to
   error bucket parse_error (Manski), never eligible.
5. D_root = sha256 of exact top-manifest bytes; D_arch = linux/amd64
   child digest if present else first linux child else D_root.
6. Signature discovery for D_root and D_arch (dedupe if equal):
   `.sig`/`.att` tags sha256-<hex>.sig/.att (200 + layer mediaTypes);
   OCI referrers GET /v2/{repo}/referrers/{digest}.
   has_crypto_signature = .sig manifest with signature layer, .att
   manifest with DSSE/in-toto layer, or referrer artifactType
   indicating signature/signed attestation. Structural existence
   only; no trust-root/Rekor verification (disclosed). Discovery
   HTTP errors (non-404) -> error bucket discovery_error (Manski).
7. Track A = eligible and not has_crypto_signature. A1 = Track A
   with in-index attestation-manifest; A2 = Track A without.
   Signed-attestation-only reported separately. Track B diagnostics:
   mutable tag, chart signed/.prov fields.
8. Recent = chart ts >= 2025-01-01. Owner cluster = image repo
   namespace. Publisher = chart repository organization/name.

## Estimators
HT ratio domain estimator, Taylor linearization + stratified FPC,
indicator functions over full sampled set (eligible domain), same
scale for rates/CI/LOO/Manski. LOO over all owner clusters retaining
all rows. Manski: errors-only; errors+404; all-chart sensitivity
adding non-Docker/no-image exclusions as unknown. Raw k/n also
reported. Action-equal-weight scope: headline is per-chart (primary
image), not dependent-repo-weighted exposure (disclosed in paper).

## Pilot gates (identical to P113; all must pass for main)
1. eligible >= 240
2. error bucket share of sampled <= 10%
3. HT Track A among eligible >= 25% and 95% CI lower >= 20%
4. A1 HT >= 5%, A1 raw >= 15, A1 distinct publishers >= 10
5. Track A distinct owner namespaces >= 100
6. LOO min Track A >= 20%
7. recent eligible Track A HT >= 20% (recent eligible raw >= 30
   else FAIL-closed insufficient)
8. manual audit 20/20 agree (cross-class incl. excluded/error;
   seed 113202702, stratified by class, per-case full-original
   notes; script-assisted extraction disclosed, auditor verifies
   each case against raw original)
If any gate fails: NO-GO, no main, honest archive.

## Deliverable if pass
Pooled HT headline, audit80 (eligible, both classes, seed
113202703) + excluded audit (seed 113202704, incl. all errors),
CLI oci-attest-audit (image/chart/audit-record, exit 0 signed /
1 Track A / 2 error), tests, paper from shipped TeX (pdflatex,
visual check), fail-closed verify with VERIFY_LOG + SHA256SUMS,
zip, Drive folder + FACTORY_INDEX pull-diff-merge, handoff 10 flat
files. No GitHub push, no review send by builder.

## Amendment 2026-12-26 (R1 review fixes; thresholds unchanged)
1. Referrers tag-schema fallback (`sha256-<hex>` index) probed live
   for every pooled eligible chart (D_root + D_arch) and included in
   live discovery; artifacts appended to raw records as
   kind=referrers_tag. Docker Hub answered the referrers API 200 for
   every pooled query, so the spec fallback was not triggered there.
2. Signed-attestation boundary tightened: a plain SBOM/provenance
   referrer (CycloneDX/SPDX/in-toto/SLSA/docker-attestation
   artifactType with no DSSE/bundle evidence) is unsigned, not a
   cryptographic signature. Sigstore DSSE bundles split by
   predicateType (cosign/sign = signature; other = signed
   attestation). This reclassifies exactly one pooled chart
   (percona/psmdb-db, bare CycloneDX referrer:
   signed_attestation_only -> A2); signed split is reported as
   signed 35 + signed_attestation_only 3 after the fix (38+1 before; percona leaves, three sigstore-provenance-bundle cases move signed -> signed_attestation_only).
3. All-chart Manski bounds use the full-frame denominator with every
   non-eligible bucket unknown (incl. private_or_auth_gated 47,
   non-container, unparseable); lower bound = unconditional share.
4. Collection defects fixed for the shipped CLI: Docker token cache
   expires 60s before JWT exp with one 401 refresh-retry; repository
   case is normalised to lowercase (normalized_name), tag case kept.
   No pooled row is affected by either (verified by offline
   reclassification diff apart from item 2 and the added channel).
5. Audit disclosure: audits were non-blind (auditors saw pipeline
   class in selection/dump) and script-assisted; the R1 audit_dump
   dict/str bug left dump manifests null, but verdicts were derived
   from raw originals. Dumps regenerated for the frozen selections;
   full per-case notes ship in AUDIT_EVIDENCE.md.

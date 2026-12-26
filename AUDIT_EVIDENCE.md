# P113R audit evidence (summary)

- Pilot audit20: 20/20 agree, by class {"A1": {"agree": 3, "total": 3}, "A2": {"agree": 3, "total": 3}, "chart_no_indexed_images": {"agree": 3, "total": 3}, "image_or_tag_not_found_404": {"agree": 3, "total": 3}, "non_docker_registry": {"agree": 3, "total": 3}, "other_excluded_or_error": {"agree": 2, "total": 2}, "signed": {"agree": 3, "total": 3}}; full per-case notes in manual_audit/AUDIT20.md.
- Pooled audit80: 80/80 agree, by class {"A1": {"agree": 20, "total": 20}, "A2": {"agree": 22, "total": 22}, "signed": {"agree": 35, "total": 35}, "signed_attestation_only": {"agree": 3, "total": 3}}; full per-case notes in manual_audit/AUDIT80.md.
- Excluded audit: 32/32 agree, by class {"chart_no_indexed_images": {"agree": 6, "total": 6}, "detail_error": {"agree": 5, "total": 5}, "discovery_error": {"agree": 1, "total": 1}, "image_or_tag_not_found_404": {"agree": 6, "total": 6}, "non_container_or_invalid_manifest": {"agree": 1, "total": 1}, "non_docker_registry": {"agree": 6, "total": 6}, "private_or_auth_gated": {"agree": 6, "total": 6}, "unparseable_ref": {"agree": 1, "total": 1}}; full per-case notes in manual_audit/AUDIT_EXCLUDED.md.

Method disclosure: audits were NON-BLIND (auditors saw pipeline bucket/class in selection/dump) and deterministic selection/evidence extraction were script-assisted (scripts/audit_dump.py; R1 dict/str bug left dump manifest fields null, dumps regenerated for frozen selections); auditors re-derived every verdict from the raw original JSON against SPEC_FREEZE and wrote a specific note per case. No classifier code produced the audit verdicts.


---

# Full per-case notes: manual_audit/AUDIT20.md

# P113R manual audit20 — independent re-derivation

> **R2 disclosure (2026-12-26):** this audit was **non-blind** — auditors saw the pipeline bucket/class in the selection/dump — and script-assisted (deterministic selection + evidence extraction). The R1 audit_dump dict/str bug left dump manifest fields null; verdicts below were derived from the raw originals, and dumps have been regenerated for the frozen selections. Full notes ship in AUDIT_EVIDENCE.md.


## Method and script-assistance disclosure

I read `SPEC_FREEZE.md`, `manual_audit/audit20_selection.json`, and
`manual_audit/audit20_dump.json`. The dump is a script-assisted extraction and
was treated only as a cross-check, not as evidence. For every one of the
20 selected cases I opened the full raw original JSON named by `raw_file`
under `data/raw/pilot/` and re-derived bucket, class, and Track A myself
against the frozen spec: primary image is `containers_images[0].image`
verbatim; registry parsing (implicit `docker.io`, `library/` prefix, tag
default, digest pin); manifest status and body; linux children and their
platforms; in-index attestation-manifest descriptors
(`vnd.docker.reference.type=attestation-manifest`, platform
unknown/unknown); `.sig`/`.att` discovery statuses with layer mediaTypes and
annotations; and OCI referrer descriptors with their artifactTypes, for both
D_root and D_arch (linux/amd64 child if present, else first linux child,
else D_root; deduped when equal).

Script assistance, disclosed: a small ad-hoc extraction script was used only
to print, per raw file, the fields named above (image list, manifest
status/ref/content-type/digests, child digests/platforms/annotations, config
and layer mediaTypes, discovery kind/target/status/tag, discovery-manifest
config/layer mediaTypes and annotation keys, referrer artifactTypes) so the
raw originals could be read case by case. No classifier code was run to
produce verdicts, and no pipeline code was imported or executed; every
bucket/class/Track-A call below is my own reading of the raw fields against
the spec. Signature annotation values were not reproduced. Rows and gates
were not modified.

Spec rules applied, in brief: absent/empty `containers_images` →
`chart_no_indexed_images`; non-Docker primary registry →
`non_docker_registry`; manifest 404 → `image_or_tag_not_found_404`;
manifest 401/403 → `private_or_auth_gated`; eligible requires an
index/manifest-list with at least one linux child (arch in
amd64/arm64/arm/386/ppc64le/s390x/riscv64) or a single manifest with an
image config mediaType; `has_crypto_signature` requires a `.sig` manifest
with a signature layer, an `.att` manifest with a DSSE/in-toto layer, or a
referrer artifactType indicating a signature or signed attestation
(structural existence only). Track A = eligible and not
has_crypto_signature; A1 = Track A with an in-index attestation-manifest;
A2 = Track A without. Chart-level signed/.prov/cosign fields are Track B
diagnostics and never decide the image class. An unsigned BuildKit
attestation (in-index unknown/unknown child, or a
`application/vnd.docker.attestation.manifest.v1+json` referrer) is not a
cryptographic signature.

Digests below are shortened to the first 12 hex characters after `sha256:`.

## Per-case notes

### 1. ory/kratos (rank 398, S2) — pipeline eligible/signed — AGREE
- Primary image verbatim: `docker.io/oryd/kratos:v26.2.0` (only indexed
  image); registry docker.io, repo `oryd/kratos`, tag `v26.2.0`.
- Manifest 200, Docker manifest-list; D_root `sha256:2a13bb8d362c`
  (= docker-content-digest and stored sha). Linux children: amd64
  `sha256:92eedc292ff8` (= D_arch), arm64, arm/v6, arm/v7. No
  unknown/unknown attestation child.
- Discovery: D_root `.sig` 200 with layer
  `application/vnd.dev.cosign.simplesigning.v1+json` and a
  `dev.cosignproject.cosign/signature` annotation; D_root `.att` 404;
  D_root referrers 200, empty. D_arch `.sig` 404, `.att` 404, referrers
  200, empty.
- Trap: the arch child alone looks unsigned and referrers are empty, but
  the root `.sig` signature layer satisfies has_crypto_signature. Chart
  signed=false is irrelevant.
- My call: eligible, signed, Track A = false. Agree.

### 2. gissilabs/vaultwarden (rank 190, S1) — pipeline eligible/signed — AGREE
- Primary image verbatim: `vaultwarden/server:1.37.2`; implicit docker.io,
  repo `vaultwarden/server`.
- Manifest 200, OCI index; D_root `sha256:094b5689ed81`. Linux children:
  amd64 `sha256:5d326778c22f` (= D_arch), arm/v6, arm64, arm/v7, each
  paired with an unknown/unknown child annotated
  `vnd.docker.reference.type=attestation-manifest` pointing back at that
  linux child.
- Discovery: `.sig`/`.att` 404 for both D_root and D_arch. D_root
  referrers 200 with one descriptor, artifactType
  `application/vnd.dev.sigstore.bundle.v0.3+json`, annotations
  `dev.sigstore.bundle.content=dsse-envelope` and
  `dev.sigstore.bundle.predicateType=https://slsa.dev/provenance/v1`.
  D_arch referrers 200 with one descriptor, artifactType
  `application/vnd.docker.attestation.manifest.v1+json`, no annotations
  (the unsigned BuildKit attestation manifest itself).
- Trap: this has the full A1 surface (in-index attestation manifests, no
  `.sig`/`.att` tags), and the arch-level docker attestation referrer on
  its own would not count. But the root sigstore-bundle DSSE referrer is a
  signed attestation under the spec, so has_crypto_signature holds.
- My call: eligible, signed (signed-attestation route), Track A = false.
  Agree.

### 3. k8s-stuck-pod-cleaner/stuck-pod-cleaner (rank 3118, S3) — pipeline eligible/signed — AGREE
- Primary image verbatim: `bitnami/kubectl:latest`; implicit docker.io,
  repo `bitnami/kubectl`, mutable `latest` tag (Track B diagnostic only).
- Manifest 200, Docker manifest-list; D_root `sha256:0f8dfc72d1fd`.
  Linux children: amd64 `sha256:a839d8cd14bf` (= D_arch), arm64. No
  attestation child.
- Discovery: D_root `.sig` 200 (cosign simplesigning layer + signature
  annotation); D_root `.att` 200 (layer
  `application/vnd.dsse.envelope.v1+json`, annotations include
  `predicateType=https://slsa.dev/provenance/v1` and title
  "SLSA Provenance"); D_root referrers 200 with artifactType
  `application/vnd.cncf.notary.signature` (x509 chain thumbprint
  annotation). D_arch `.sig` 200 (simplesigning layer), `.att` 404,
  referrers 200 with a notary signature descriptor.
- Trap: chart signed=true with `prov` signature is chart-level only, but
  here the image itself is independently signed three ways, so the class
  does not rest on the chart field.
- My call: eligible, signed, Track A = false. Agree.

### 4. cloudpirates-keycloak/keycloak (rank 164, S1) — pipeline eligible/A1 — AGREE
- Primary image verbatim (containers_images[0], not the keycloak image at
  index 1): `docker.io/postgres:18.0@sha256:073e7c8b84e2…`; registry
  docker.io, single-component repo so `library/postgres`, digest-pinned,
  manifest fetched by that digest.
- Manifest 200, OCI index; D_root `sha256:073e7c8b84e2` (matches the pin).
  Linux children: amd64 `sha256:28f01a051c81` (= D_arch), arm/v5, arm/v7,
  arm64/v8, 386, ppc64le, riscv64, s390x — each paired with an
  unknown/unknown `attestation-manifest` child referencing it.
- Discovery: `.sig` 404, `.att` 404, referrers 200 empty, for both D_root
  and D_arch.
- Traps: the chart is signed=true with `cosign`, and a later indexed image
  is keycloak itself; neither matters — the primary image is the unsigned
  postgres index whose only attestations are the unsigned in-index
  BuildKit manifests. That is exactly the A1 trap.
- My call: eligible, Track A = true, A1. Agree.

### 5. polyaxon/agent (rank 10993, S4) — pipeline eligible/A1 — AGREE
- Primary image verbatim: `polyaxon/polyaxon-agent:2.23.0` (operator and
  streams images follow at later indices); implicit docker.io.
- Manifest 200, OCI index; D_root `sha256:3c2ccec94af3`. Linux children:
  amd64 `sha256:bd777232afa5` (= D_arch), arm64; plus two unknown/unknown
  `attestation-manifest` children, one referencing each linux child.
- Discovery: `.sig`/`.att` 404 for both targets. D_root referrers 200
  empty. D_arch referrers 200 with one descriptor, artifactType
  `application/vnd.docker.attestation.manifest.v1+json`, no annotations —
  the unsigned BuildKit attestation manifest, not a signature.
- Trap: a non-empty referrers list at arch level could be misread as
  signed; its artifactType is the docker attestation manifest, which the
  spec does not count as crypto.
- My call: eligible, Track A = true, A1. Agree.

### 6. airflow-helm/airflow (rank 88, S1) — pipeline eligible/A1 — AGREE
- Primary image verbatim: `apache/airflow:2.8.4-python3.9`; implicit
  docker.io. Later indexed images are ghcr.io and bitnami/redis and do
  not affect the primary-image rule.
- Manifest 200, OCI index; D_root `sha256:64e58748b6b9`. Linux children:
  amd64 `sha256:e9c32935c7b5` (= D_arch), arm64; each paired with an
  unknown/unknown `attestation-manifest` child.
- Discovery: `.sig` 404, `.att` 404, referrers 200 empty, for both
  D_root and D_arch.
- Trap: unsigned BuildKit attestation children present, no signature
  artifact anywhere — A1, not signed and not bare A2.
- My call: eligible, Track A = true, A1. Agree.

### 7. saam-helm-test/test-helm-app2 (rank 18646, S4) — pipeline eligible/A2 — AGREE
- Primary image verbatim: `asdkant/fastapi-hello-world:latest`; implicit
  docker.io.
- Manifest 200, single Docker manifest (not an index); D_root
  `sha256:a23d8bf7c885`, config mediaType
  `application/vnd.docker.container.image.v1+json`, gzip rootfs layers.
  Single-manifest eligibility holds via the image config mediaType.
  D_arch = D_root, so discovery is deduped to one target.
- Discovery (single target): `.sig` 404, `.att` 404, referrers 200 empty.
  No index, hence no in-index attestation-manifest.
- Trap: none beyond the mutable `latest` tag, which is diagnostic only.
- My call: eligible, Track A = true, A2 (bare). Agree.

### 8. oada/oada (rank 2788, S3) — pipeline eligible/A2 — AGREE
- Primary image verbatim: `groundnuty/k8s-wait-for:no-root-v2.0` — a
  wait-for helper, not any of the nine `oada/*` images that follow;
  implicit docker.io.
- Manifest 200, Docker manifest-list; D_root `sha256:a26d3d3f6e1c`.
  Linux children: arm64 listed first, then amd64
  `sha256:4ee0b0985a23`. Per spec D_arch is the linux/amd64 child, not
  the first-listed child. No unknown/unknown attestation child.
- Discovery: `.sig` 404, `.att` 404, referrers 200 empty, for both
  D_root and D_arch.
- Trap: primary-image selection and D_arch selection both differ from a
  naive first-entry reading; neither changes the outcome here since all
  discovery is absent and there is no attestation child.
- My call: eligible, Track A = true, A2. Agree.

### 9. geek-cookbook/zwavejs2mqtt (rank 3261, S3) — pipeline eligible/A2 — AGREE
- Primary image verbatim: `zwavejs/zwavejs2mqtt:5.0.2`; implicit
  docker.io.
- Manifest 200, Docker manifest-list; D_root `sha256:15a6040fb468`.
  Linux children: arm64 first, amd64 `sha256:55b1d466c276` (= D_arch by
  the amd64 preference), arm/v6, arm/v7. No attestation child.
- Discovery: `.sig` 404, `.att` 404, referrers 200 empty, for both
  targets.
- My call: eligible, Track A = true, A2. Agree.

### 10. quench-polaris/polaris (rank 8881, S4) — pipeline non_docker_registry — AGREE
- Primary image verbatim:
  `ghcr.io/quenchworks/images/polaris@sha256:99f51f08dcdb…`; registry
  ghcr.io, digest-pinned, no tag. Manifest and discovery are null/empty
  in the raw file, correctly, because exclusion happens at registry parse
  before any fetch.
- Trap: chart signed=true with `cosign` does not pull a non-Docker
  primary into the eligible population; the spec makes no claim about
  ghcr signing.
- My call: excluded `non_docker_registry`, Track A = null. Agree.

### 11. aegis-oci-ghcr/aegis (rank 4316, S3) — pipeline non_docker_registry — AGREE
- Primary image verbatim: `ghcr.io/velikey/aegis-agent:0.1.0` (control
  plane image second, also ghcr.io); registry ghcr.io. Manifest null,
  discovery empty.
- Trap: both indexed images carry `whitelisted: true`; whitelisting is
  not a registry or eligibility signal under the spec.
- My call: excluded `non_docker_registry`, Track A = null. Agree.

### 12. stackable-kafka-operator/kafka-operator (rank 1047, S2) — pipeline non_docker_registry — AGREE
- Primary image verbatim: `oci.stackable.tech/sdp/kafka-operator:26.11.0`;
  registry `oci.stackable.tech`, not a Docker Hub alias. Manifest null,
  discovery empty.
- Trap: chart signed=true with `cosign` is chart-level only and does not
  change the registry exclusion.
- My call: excluded `non_docker_registry`, Track A = null. Agree.

### 13. prometheus-community/prometheus-operator-crds (rank 138, S1) — pipeline chart_no_indexed_images — AGREE
- Detail 200; `containers_images` is null in the raw extracted detail.
  Manifest null, discovery empty.
- Trap: chart signed=true with `prov`; a CRDs chart with no indexed
  container image is excluded before any image question arises.
- My call: excluded `chart_no_indexed_images`, Track A = null. Agree.

### 14. wyrihaximusnet/redirect (rank 2984, S3) — pipeline chart_no_indexed_images — AGREE
- Detail 200; `containers_images` null; chart signed=false, signatures
  null. Manifest null, discovery empty.
- My call: excluded `chart_no_indexed_images`, Track A = null. Agree.

### 15. kubmeta/blackfire (rank 3306, S3) — pipeline chart_no_indexed_images — AGREE
- Detail 200; `containers_images` null; chart signed=false, signatures
  null. Manifest null, discovery empty.
- My call: excluded `chart_no_indexed_images`, Track A = null. Agree.

### 16. bitnami/clickhouse (rank 156, S1) — pipeline image_or_tag_not_found_404 — AGREE
- Primary image verbatim:
  `docker.io/bitnami/clickhouse-keeper:25.7.5-debian-12-r0` — the keeper
  image at index 0, not `bitnami/clickhouse` at index 1. Registry
  docker.io, repo `bitnami/clickhouse-keeper`.
- Manifest fetch status 404 for ref `25.7.5-debian-12-r0`; no body, no
  discovery, transport_error null.
- Trap: judging by the chart name or the second image would audit the
  wrong repository; either way the recorded primary fetch is a clean 404,
  which the spec maps to this excluded bucket, not the error bucket.
- My call: excluded `image_or_tag_not_found_404`, Track A = null. Agree.

### 17. bitnami/kong (rank 492, S2) — pipeline image_or_tag_not_found_404 — AGREE
- Primary image verbatim: `docker.io/bitnami/kong:3.9.1-debian-12-r10`
  (ingress-controller and postgresql images follow). Manifest status 404
  for that tag; no discovery; transport_error null.
- My call: excluded `image_or_tag_not_found_404`, Track A = null. Agree.

### 18. bitnami/grafana (rank 108, S1) — pipeline image_or_tag_not_found_404 — AGREE
- Primary image verbatim: `docker.io/bitnami/grafana:12.1.1-debian-12-r1`
  (only indexed image). Manifest status 404 for that tag; no discovery;
  transport_error null.
- My call: excluded `image_or_tag_not_found_404`, Track A = null. Agree.

### 19. eclipse-aerios/openfaas2 (rank 8539, S4) — pipeline private_or_auth_gated — AGREE
- Primary image verbatim: `prom/alertmanager:v0.27.0`; implicit docker.io,
  repo `prom/alertmanager`. Later ghcr.io images do not change the
  primary. Manifest status 401 for ref `v0.27.0`; no discovery;
  transport_error null.
- Trap: 401 here is recorded against a Docker Hub primary, so the spec's
  401/403 rule applies (`private_or_auth_gated`); it is not a non-Docker
  exclusion and not a discovery/transport error.
- My call: excluded `private_or_auth_gated`, Track A = null. Agree.

### 20. ublhub/ublhub (rank 18860, S4) — pipeline private_or_auth_gated — AGREE
- Primary image verbatim: `postgres:13.7`; implicit docker.io,
  single-component repo so `library/postgres`. The quay.io ublhub image
  is second and irrelevant to the primary rule. Manifest status 401 for
  ref `13.7`; no discovery; transport_error null.
- Trap: reading the chart's namesake quay.io image would give
  non-Docker; the verbatim primary is the Docker Hub postgres image and
  its fetch is auth-gated.
- My call: excluded `private_or_auth_gated`, Track A = null. Agree.

## Summary

Agree 20 / 20. No disagreements. By selection pool: signed 3/3, A1 3/3,
A2 3/3, non_docker_registry 3/3, chart_no_indexed_images 3/3,
image_or_tag_not_found_404 3/3, other_excluded_or_error 2/2 (both
`private_or_auth_gated`). The closest calls were case 2 (signed only via
the root sigstore-bundle DSSE referrer despite a full A1 surface) and
case 5 (arch referrer present but only the unsigned docker attestation
manifest, so still A1); both resolve as the pipeline recorded under the
frozen spec's structural definition.


---

# Full per-case notes: manual_audit/AUDIT80.md

# P113R pooled audit80 — independent re-derivation (80/80 agree)

> **R2 disclosure (2026-12-26):** this audit was **non-blind** — auditors saw the pipeline bucket/class in the selection/dump — and script-assisted (deterministic selection + evidence extraction). The R1 audit_dump dict/str bug left dump manifest fields null; verdicts below were derived from the raw originals, and dumps have been regenerated for the frozen selections. Full notes ship in AUDIT_EVIDENCE.md.


Selection seed 113202703: all 39 then-signed eligible + A1 20 + A2 21 (see scripts/audit_dump.py); after the R1 signed-attestation correction the audited set is signed 35 + signed_attestation_only 3 + A1 20 + A2 22. Two auditors, 40 cases each; parts below verbatim apart from the dated percona correction in case 7.

---

# P113R pooled audit80, first half (cases 1-40) — independent manual audit

## Method and script-assistance disclosure

I read `SPEC_FREEZE.md`, `manual_audit/audit80_selection.json`, and
`manual_audit/audit80_dump.json`. The dump is a script-assisted extraction
and was treated only as a cross-check, never as evidence; I verified its
order, primary images, D_root/D_arch prefixes, and pipeline classes against
the raw originals for these 40 cases and found no mismatch. For every case
below I opened the full raw original JSON named by `raw_file` in the
selection (pilot and main phases as listed) and re-derived bucket, class,
and Track A myself against the frozen spec: primary image is
`containers_images[0].image` verbatim; registry parsing (implicit
`docker.io`, `registry-1.docker.io` alias, tag default, digest pin);
manifest status and body; linux children and platforms; in-index
attestation-manifest descriptors (`vnd.docker.reference.type=
attestation-manifest`, platform unknown/unknown); `.sig`/`.att` discovery
statuses with layer mediaTypes and annotations; OCI referrer descriptors
with artifactTypes and annotations; for both D_root (stored manifest
sha256, checked equal to docker-content-digest in every case here) and
D_arch (linux/amd64 child, present in all 40 cases; no case had
D_root = D_arch, and none was a single manifest).

Script assistance, disclosed: small ad-hoc extraction scripts were used
only to print, per raw file, the fields named above (image list, manifest
status/ref/mediaType/digests, child digests/platforms/annotations, config
and layer mediaTypes, discovery kind/target/status, discovery-manifest
mediaType/artifactType/config/layer mediaTypes and annotation keys plus
predicate/title values, referrer artifactTypes) so the raw originals could
be read case by case, and to cross-check the dump against the raw files.
No classifier code was run to produce verdicts and no pipeline code was
imported or executed; every bucket/class/Track-A call below is my own
reading of the raw fields against the spec. Signature and certificate
annotation values were not reproduced. Rows were not modified.

Spec rules applied, in brief: eligible requires a Docker Hub primary
image whose index/manifest-list has at least one linux child (arch in
amd64/arm64/arm/386/ppc64le/s390x/riscv64) or a single manifest with an
image config mediaType; `has_crypto_signature` requires a `.sig` manifest
with a signature layer/annotation, an `.att` manifest with a DSSE/in-toto
layer, or a referrer artifactType indicating a signature or signed
attestation (structural existence only, no trust-root/Rekor check).
Track A = eligible and not has_crypto_signature; A1 = Track A with an
in-index attestation-manifest; A2 = Track A without;
signed_attestation_only = crypto evidence only via signed-attestation
artifacts, counted inside the signed class for the result tally.
Chart-level signed/.prov/cosign fields and mutable tags are Track B
diagnostics and never decide the image class. An unsigned BuildKit
attestation (in-index unknown/unknown child, or a
`application/vnd.docker.attestation.manifest.v1+json` referrer) is not a
cryptographic signature. Digests below are shortened to the first 12 hex
characters after `sha256:`. Discovery shorthand: sig/att/ref statuses are
given for D_root then D_arch; "empty" means referrers 200 with no
descriptors.

Result for this half: agree 40/40 (signed 35/35,
signed_attestation_only 3/3, A1 1/1, A2 1/1 after R1 corrections). No disagreements.

## Per-case notes

### 1. wallarm/wallarm-ingress (rank 1607, S3, main) — pipeline eligible/signed — AGREE
- Primary verbatim: `docker.io/wallarm/ingress-controller:7.1.15` (only
  indexed image); registry docker.io. Manifest 200 OCI index, D_root
  `78d2d2903609`; linux arm64 and amd64 `7fbb6b730da6` (= D_arch), plus
  two unknown/unknown attestation-manifest children referencing them.
- Discovery: D_root sig 200 (cosign simplesigning layer + signature and
  bundle annotations), att 200 (two DSSE envelope layers, predicateTypes
  SPDX document and SLSA provenance v1), ref empty. D_arch sig 200
  (simplesigning layer), att 404, ref empty.
- Trap: full A1 surface in-index, but crypto signatures exist at both
  levels. My call: eligible, signed, Track A false. Agree.

### 2. k8s-jupyterhub/jupyterhub-chart (rank 14572, S4, main) — eligible/signed — AGREE
- Primary verbatim: `docker.io/truebyteinnovationllp/jupyterhub-k8s:5.5.0`;
  chart signed=true/cosign is diagnostic only. Manifest 200 OCI index,
  D_root `6bf978b96279`; linux amd64 `76d1cf1076b6` (= D_arch) and arm64,
  two attestation-manifest children.
- Discovery: sig/att 404 at both levels; D_root ref one descriptor,
  artifactType `application/vnd.dev.sigstore.bundle.v0.3+json`,
  content dsse-envelope, predicateType cosign/sign v1; D_arch ref empty.
- Trap: referrer-only signature, no `.sig` tag anywhere. My call:
  eligible, signed, Track A false. Agree.

### 3. volker-raschek/homeassistant (rank 458, S2, pilot) — eligible/signed — AGREE
- Primary verbatim: `docker.io/homeassistant/home-assistant:2023.12.4`.
  Manifest 200 Docker manifest-list, D_root `8d000332b09b`; linux
  arm64/v8, amd64 `4f72ee1aaa58` (= D_arch), arm/v6, arm/v7, 386; no
  attestation child.
- Discovery: D_root sig 200 with six cosign simplesigning layers (each
  with signature/bundle/certificate/chain annotations), att 404, ref
  empty; D_arch sig/att 404, ref empty.
- Trap: arch child alone looks unsigned; root `.sig` decides. My call:
  eligible, signed, Track A false. Agree.

### 4. vaultwarden/vaultwarden (rank 313, S2, pilot) — eligible/signed_attestation_only (R1 correction) — AGREE
- Primary verbatim: `docker.io/vaultwarden/server:1.38.0-alpine`.
  Manifest 200 OCI index, D_root `2a74f1a9c84a`; linux arm/v7, amd64
  `86fecf56c126` (= D_arch), arm/v6, arm64, each paired with an
  attestation-manifest child.
- Discovery: sig/att 404 at both levels; D_root ref one sigstore-bundle
  descriptor, content dsse-envelope, predicateType SLSA provenance v1;
  D_arch ref one `application/vnd.docker.attestation.manifest.v1+json`
  descriptor, no annotations.
- Trap / R1 correction: complete A1 surface; the root sigstore-bundle
  DSSE referrer (SLSA provenance predicate) is a signed attestation,
  not a signature artifact. My call: eligible,
  signed_attestation_only, Track A false. Agree.

### 5. ory/kratos (rank 398, S2, pilot) — eligible/signed — AGREE
- Primary verbatim: `docker.io/oryd/kratos:v26.2.0`. Manifest 200 Docker
  manifest-list, D_root `2a13bb8d362c`; linux amd64 `92eedc292ff8`
  (= D_arch), arm64, arm/v6, arm/v7; no attestation child.
- Discovery: D_root sig 200 (simplesigning layer + signature annotation;
  discovery manifest mediaType field absent, layer decides), att 404,
  ref empty; D_arch sig/att 404, ref empty.
- Trap: root-only signature. My call: eligible, signed, Track A false.
  Agree.

### 6. community-charts/mlflow (rank 139, S1, pilot) — eligible/signed — AGREE
- Primary verbatim (index 0 of four): `burakince/mlflow:3.16.0`, implicit
  docker.io; chart signed/prov is diagnostic only. Manifest 200 OCI
  index, D_root `ab4b566644b9`; linux arm64 and amd64 `136684ef6768`
  (= D_arch), two attestation-manifest children.
- Discovery: sig/att 404 at both levels; D_root ref four sigstore-bundle
  descriptors, all predicateType cosign/sign v1; D_arch ref one
  docker-attestation descriptor only.
- Trap: A1 surface plus chart .prov; image signature is referrer-only.
  My call: eligible, signed, Track A false. Agree.

### 7. percona/psmdb-db (rank 1184, S2, pilot) — eligible/A2 (R1 correction) — AGREE
- Primary verbatim (index 0 of four):
  `percona/percona-server-mongodb:8.3.17-5`, implicit docker.io.
  Manifest 200 OCI index, D_root `e36f3cab86b0`; linux amd64
  `132eddf1ba88` (= D_arch) and arm64; no attestation-manifest child.
- Discovery: sig/att 404 at both levels; D_root ref empty; D_arch ref
  one descriptor, artifactType `application/vnd.cyclonedx+json`, only a
  created annotation. No signature artifact anywhere.
- Trap / R1 correction (2026-12-26): an SBOM referrer on the arch
  child only, with no DSSE/bundle evidence. The original audit
  followed the pre-amendment rule and called this
  signed_attestation_only; the R1 reviewer correctly flagged that a
  bare CycloneDX referrer is not a cryptographic signature. Re-derived
  under the amended SPEC_FREEZE rule: eligible, A2, Track A true.
  Agree with the amended pipeline. This is the only pooled
  reclassification (signed 35 + signed_attestation_only 3 after;
  38+1 before).

### 8. k8s-stuck-pod-cleaner/stuck-pod-cleaner (rank 3118, S3, pilot) — eligible/signed — AGREE
- Primary verbatim: `bitnami/kubectl:latest`, implicit docker.io, mutable
  tag; chart signed/prov diagnostic only. Manifest 200 Docker
  manifest-list, D_root `0f8dfc72d1fd`; linux amd64 `a839d8cd14bf`
  (= D_arch) and arm64; no attestation child.
- Discovery: D_root sig 200 (simplesigning), att 200 (DSSE layer, SLSA
  provenance), ref one `application/vnd.cncf.notary.signature`
  descriptor; D_arch sig 200, att 404, ref one notary-signature
  descriptor.
- Trap: none decisive; signed three independent ways. My call: eligible,
  signed, Track A false. Agree.

### 9. rm3l/ghost-export-to-s3 (rank 2405, S3, main) — eligible/signed — AGREE
- Primary verbatim (index 0 of two): `curlimages/curl:8.8.0`, implicit
  docker.io (not a ghost image). Manifest 200 Docker manifest-list,
  D_root `73e4d532ea62`; linux 386, amd64 `cbe461f2f26e` (= D_arch),
  arm64, ppc64le; no attestation child.
- Discovery: D_root sig 200 (two simplesigning layers), att 404, ref
  empty; D_arch sig/att 404, ref empty.
- Trap: primary-image selection and root-only signature. My call:
  eligible, signed, Track A false. Agree.

### 10. qdrant/qdrant (rank 143, S1, pilot) — eligible/signed — AGREE
- Primary verbatim: `docker.io/qdrant/qdrant:v1.21.0`. Manifest 200 OCI
  index, D_root `2cbc4543e574`; linux amd64 `0aac489847fb` (= D_arch)
  and arm64, two attestation-manifest children.
- Discovery: D_root sig 200 (simplesigning), att 404, ref empty; D_arch
  sig/att 404, ref one docker-attestation descriptor only.
- Trap: A1 surface; root `.sig` removes it from Track A. My call:
  eligible, signed, Track A false. Agree.

### 11. istio-official/cni (rank 259, S2, main) — eligible/signed — AGREE
- Primary verbatim: `docker.io/istio/install-cni:1.31.0-rc.0`. Manifest
  200 Docker manifest-list, D_root `825759af26fb`; linux arm64 and amd64
  `1f2c2406e03a` (= D_arch); no attestation child.
- Discovery: sig/att 404 at both levels; D_root ref two sigstore-bundle
  cosign/sign descriptors; D_arch ref two sigstore-bundle cosign/sign
  descriptors.
- Trap: referrer-only at both levels. My call: eligible, signed, Track A
  false. Agree.

### 12. ory/oathkeeper (rank 926, S2, main) — eligible/signed — AGREE
- Primary verbatim: `docker.io/oryd/oathkeeper:v26.2.0`. Manifest 200
  Docker manifest-list, D_root `467329abde34`; linux amd64
  `d154c220c00c` (= D_arch), arm64, arm/v6, arm/v7; no attestation child.
- Discovery: D_root sig 200 (simplesigning), att 404, ref empty; D_arch
  sig/att 404, ref empty.
- Trap: root-only signature, as case 5. My call: eligible, signed,
  Track A false. Agree.

### 13. epmdedp-dev/nexus-operator (rank 2760, S3, pilot) — eligible/signed — AGREE
- Primary verbatim: `epamedp/nexus-operator:3.7.0`, implicit docker.io
  (image namespace differs from chart repository name). Manifest 200
  Docker manifest-list, D_root `2c5d4db6b046`; linux amd64
  `c49f474c064d` (= D_arch) and arm64; no attestation child.
- Discovery: D_root sig 200 (simplesigning), att 200 (DSSE layer), ref
  empty; D_arch sig/att 404, ref empty.
- My call: eligible, signed, Track A false. Agree.

### 14. lagoon-charts/lagoon-docker-host (rank 4157, S3, main) — eligible/signed_attestation_only (R1 correction) — AGREE
- Primary verbatim: `uselagoon/docker-host:v3.6.1`, implicit docker.io.
  Manifest 200 OCI index, D_root `2c89ed939b8b`; linux amd64
  `3b3afed9e8b3` (= D_arch) and arm64, two attestation-manifest children.
- Discovery: sig/att 404 at both levels; D_root ref one sigstore-bundle
  descriptor, predicateType SLSA provenance v1; D_arch ref empty.
- Trap: same provenance-bundle pattern as case 4, full A1 surface
  otherwise. R1 correction: sigstore DSSE provenance bundle with no
  signature artifact = signed_attestation_only. My call: eligible,
  signed_attestation_only, Track A false. Agree.

### 15. ilum/ilum-jupyter (rank 2497, S3, main) — eligible/signed — AGREE
- Primary verbatim (index 0 of two):
  `bitnamisecure/git@sha256:72ae5bd9715f...` (full digest in raw),
  implicit docker.io, digest-pinned, manifest fetched by that digest; a
  git image, not a jupyter image. Manifest 200 Docker manifest-list,
  D_root `72ae5bd9715f` matching the pin; linux amd64 `b5125b9676a7`
  (= D_arch) and arm64; no attestation child.
- Discovery: D_root sig 200 (simplesigning), att 200 (DSSE SLSA
  provenance layer), ref one descriptor with artifactType absent and a
  notary x509-chain thumbprint annotation; D_arch sig/att 404, ref empty.
- Trap: the artifactType-less referrer alone would not count; `.sig` and
  `.att` decide. My call: eligible, signed, Track A false. Agree.

### 16. bitnami/nginx (rank 46, S1, pilot) — eligible/signed — AGREE
- Primary verbatim: `registry-1.docker.io/bitnami/nginx:latest` (Docker
  Hub alias, mutable tag); chart signed/cosign diagnostic only. Manifest
  200 Docker manifest-list, D_root `8247b8d624ed`; linux amd64
  `1fb0684174b2` (= D_arch) and arm64; no attestation child.
- Discovery: D_root sig 200, att 200 (DSSE SLSA provenance), ref one
  notary-signature descriptor; D_arch sig 200, att 404, ref one
  notary-signature descriptor.
- Trap: registry alias must normalise to docker.io, not excluded as
  non-Docker. My call: eligible, signed, Track A false. Agree.

### 17. oneuptime/oneuptime (rank 449, S2, pilot) — eligible/signed — AGREE
- Primary verbatim (index 0 of seven): `docker.io/oneuptime/app:18.7.6`;
  chart signed/prov diagnostic only. Manifest 200 OCI index, D_root
  `78c6418865d7`; linux amd64 `8ff672964174` (= D_arch) and arm64, two
  attestation-manifest children.
- Discovery: sig/att 404 at both levels; D_root ref one sigstore-bundle
  cosign/sign descriptor; D_arch ref three descriptors (one
  docker-attestation, two sigstore-bundle cosign/sign).
- Trap: A1 surface; referrer signatures at both levels. My call:
  eligible, signed, Track A false. Agree.

### 18. victoriametrics/victoria-metrics-operator (rank 226, S2, main) — eligible/signed — AGREE
- Primary verbatim: `victoriametrics/operator:v0.76.0`, implicit
  docker.io. Manifest 200 OCI index, D_root `c0655485e33b`; linux arm64,
  amd64 `6ac82f92bf6a` (= D_arch), s390x, ppc64le, four
  attestation-manifest children.
- Discovery: sig/att 404 at both levels; D_root ref one sigstore-bundle
  cosign/sign descriptor; D_arch ref one docker-attestation descriptor
  only.
- Trap: arch referrer is the unsigned BuildKit manifest; root bundle
  decides. My call: eligible, signed, Track A false. Agree.

### 19. bitnami/mongodb (rank 29, S1, pilot) — eligible/signed — AGREE
- Primary verbatim: `registry-1.docker.io/bitnami/mongodb:latest`, chart
  signed/cosign diagnostic only. Manifest 200 Docker manifest-list,
  D_root `18adc906ebdb`; linux amd64 `a8f81222e96d` (= D_arch) and arm64;
  no attestation child.
- Discovery: D_root sig 200, att 200 (DSSE SLSA provenance), ref one
  notary-signature descriptor; D_arch sig 200, att 404, ref one
  notary-signature descriptor.
- My call: eligible, signed, Track A false. Agree.

### 20. falcosecurity/falco (rank 89, S1, pilot) — eligible/signed — AGREE
- Primary verbatim (index 0 of three):
  `docker.io/falcosecurity/falco:0.45.2`. Manifest 200 OCI index, D_root
  `1562a643953f`; linux arm64 and amd64 `27a94a2841d8` (= D_arch), one
  attestation-manifest child (for the amd64 child only).
- Discovery: D_root sig 200 (simplesigning), att 404, ref one
  sigstore-bundle SLSA-provenance descriptor; D_arch sig/att 404, ref
  empty.
- Trap: partial attestation pairing does not matter once signed. My
  call: eligible, signed, Track A false. Agree.

### 21. bitnami/aspnet-core (rank 689, S2, pilot) — eligible/signed — AGREE
- Primary verbatim (index 0 of three):
  `registry-1.docker.io/bitnami/git:latest` — a git image, not the
  aspnet-core image; chart signed/cosign diagnostic only. Manifest 200
  Docker manifest-list, D_root `2b1362dc07d0`; linux amd64
  `70c105b22b8f` (= D_arch) and arm64; no attestation child.
- Discovery: D_root sig 200, att 200 (DSSE SLSA provenance), ref one
  notary-signature descriptor; D_arch sig 200, att 404, ref one
  notary-signature descriptor.
- Trap: primary-image selection. My call: eligible, signed, Track A
  false. Agree.

### 22. openproject-helm-charts/openproject (rank 348, S2, main) — eligible/signed — AGREE
- Primary verbatim (index 0 of five):
  `docker.io/openproject/openproject:18.0.3-slim`; chart signed/prov
  diagnostic only. Manifest 200 OCI index, D_root `b7c5caeff6ef`; linux
  arm64 and amd64 `67c09b805f4f` (= D_arch), two attestation-manifest
  children.
- Discovery: D_root sig 200 (simplesigning), att 200 with five DSSE
  layers (predicateTypes scout virus scan, in-toto release, CycloneDX
  BOM, CycloneDX VEX, OpenVEX), ref empty; D_arch sig 200, att 404, ref
  one docker-attestation descriptor.
- Trap: A1 surface plus many attestation predicates; signature layer
  present regardless. My call: eligible, signed, Track A false. Agree.

### 23. connaisseur/connaisseur (rank 672, S2, main) — eligible/signed — AGREE
- Primary verbatim (index 0 of two):
  `docker.io/securesystemsengineering/connaisseur:v3.14.1`. Manifest 200
  OCI index, D_root `ede293bb948a`; linux amd64 `c2a46f7e049b`
  (= D_arch) and arm64, two attestation-manifest children.
- Discovery: sig/att 404 at both levels; D_root ref two descriptors
  (sigstore-bundle cosign/sign and notary signature); D_arch ref empty.
- Trap: referrer-only, root level only. My call: eligible, signed,
  Track A false. Agree.

### 24. radar-base/kratos (rank 7156, S4, main) — eligible/signed — AGREE
- Primary verbatim: `oryd/kratos:v1.1.0`, implicit docker.io. Manifest
  200 Docker manifest-list, D_root `8f15006a080d`; linux amd64
  `792600c02c87` (= D_arch), arm64, arm/v6, arm/v7; no attestation child.
- Discovery: D_root sig 200 (simplesigning), att 404, ref empty; D_arch
  sig 200 (simplesigning), att 404, ref empty.
- My call: eligible, signed, Track A false. Agree.

### 25. dragonfly/dragonfly (rank 302, S2, pilot) — eligible/signed — AGREE
- Primary verbatim (index 0 of five): `dragonflyoss/manager:v2.5.5`,
  implicit docker.io. Manifest 200 OCI index, D_root `ec82ca0b52ed`;
  linux amd64 `78f1cd2b8b88` (= D_arch) and arm64, two
  attestation-manifest children.
- Discovery: sig/att 404 at both levels; D_root ref one sigstore-bundle
  cosign/sign descriptor; D_arch ref one docker-attestation descriptor
  only.
- Trap: A1 surface; root referrer signature decides. My call: eligible,
  signed, Track A false. Agree.

### 26. dragonfly/dragonfly-stack (rank 2313, S3, main) — eligible/signed — AGREE
- Primary verbatim (index 0 of six): `dragonflyoss/manager:v2.5.5`,
  implicit docker.io — the same image and digests as case 25, a separate
  chart unit. Manifest 200 OCI index, D_root `ec82ca0b52ed`; linux amd64
  `78f1cd2b8b88` (= D_arch) and arm64, two attestation-manifest children.
- Discovery: identical to case 25 — sig/att 404 at both levels, D_root
  ref one sigstore-bundle cosign/sign descriptor, D_arch ref one
  docker-attestation descriptor only.
- Trap: duplicate primary image across charts; audited independently
  from its own raw file. My call: eligible, signed, Track A false.
  Agree.

### 27. kubearmor/kubearmor (rank 1728, S3, main) — eligible/signed — AGREE
- Primary verbatim (index 0 of four):
  `docker.io/kubearmor/kubearmor:stable` (mutable-style tag, diagnostic
  only). Manifest 200 OCI index, D_root `75927fddd502`; linux amd64
  `174984ae6311` (= D_arch) and arm64, two attestation-manifest children.
- Discovery: sig/att 404 at both levels; D_root ref one sigstore-bundle
  cosign/sign descriptor; D_arch ref two descriptors (sigstore-bundle
  cosign/sign and docker-attestation).
- My call: eligible, signed, Track A false. Agree.

### 28. signoz/k8s-infra (rank 709, S2, main) — eligible/signed — AGREE
- Primary verbatim:
  `docker.io/otel/opentelemetry-collector-contrib:0.139.0` (not a signoz
  image). Manifest 200 Docker manifest-list, D_root `faf125d656fa`;
  linux 386, amd64 `87b591b18a0a` (= D_arch), arm64, arm/v7, ppc64le,
  riscv64, s390x; no attestation child.
- Discovery: D_root sig 200 (four simplesigning layers), att 404, ref
  empty; D_arch sig 200 (two simplesigning layers), att 404, ref empty.
- My call: eligible, signed, Track A false. Agree.

### 29. gissilabs/vaultwarden (rank 190, S1, pilot) — eligible/signed_attestation_only (R1 correction) — AGREE
- Primary verbatim: `vaultwarden/server:1.37.2`, implicit docker.io.
  Manifest 200 OCI index, D_root `094b5689ed81`; linux amd64
  `5d326778c22f` (= D_arch), arm/v6, arm64, arm/v7, four
  attestation-manifest children.
- Discovery: sig/att 404 at both levels; D_root ref one sigstore-bundle
  descriptor, predicateType SLSA provenance v1; D_arch ref one
  docker-attestation descriptor only.
- Trap / R1 correction: provenance-bundle pattern as cases 4 and 14.
  My call: eligible, signed_attestation_only, Track A false. Agree.

### 30. bitnami/postgresql (rank 8, S1, pilot) — eligible/signed — AGREE
- Primary verbatim: `registry-1.docker.io/bitnami/postgresql:latest`,
  chart signed/cosign diagnostic only. Manifest 200 Docker manifest-list,
  D_root `ba3a722cc92a`; linux amd64 `aa52ab47fdb6` (= D_arch) and arm64;
  no attestation child.
- Discovery: D_root sig 200, att 200 (DSSE SLSA provenance), ref one
  notary-signature descriptor; D_arch sig 200, att 404, ref one
  notary-signature descriptor.
- My call: eligible, signed, Track A false. Agree.

### 31. bitnami/redis (rank 6, S1, pilot) — eligible/signed — AGREE
- Primary verbatim: `registry-1.docker.io/bitnami/redis:latest`, chart
  signed/cosign diagnostic only. Manifest 200 Docker manifest-list,
  D_root `94663aefa4f2`; linux amd64 `81476186c90d` (= D_arch) and arm64;
  no attestation child.
- Discovery: D_root sig 200, att 200 (DSSE SLSA provenance), ref one
  notary-signature descriptor; D_arch sig 200, att 404, ref one
  notary-signature descriptor.
- My call: eligible, signed, Track A false. Agree.

### 32. seaweedfs/seaweedfs (rank 257, S2, pilot) — eligible/signed — AGREE
- Primary verbatim: `chrislusf/seaweedfs:4.59`, implicit docker.io.
  Manifest 200 OCI index, D_root `99e4fa17c0e5`; linux amd64
  `0ae9cc12ad39` (= D_arch), s390x, ppc64le, arm/v7, 386, arm64, six
  attestation-manifest children.
- Discovery: D_root sig 200 (simplesigning), att 404, ref empty; D_arch
  sig 200 (simplesigning), att 404, ref one docker-attestation
  descriptor.
- Trap: large A1 surface, signatures at both levels anyway. My call:
  eligible, signed, Track A false. Agree.

### 33. bitnami/wordpress (rank 47, S1, pilot) — eligible/signed — AGREE
- Primary verbatim (index 0 of two):
  `registry-1.docker.io/bitnami/wordpress:latest`, chart signed/cosign
  diagnostic only. Manifest 200 Docker manifest-list, D_root
  `d9c20f162561`; linux amd64 `ebadc1004f2a` (= D_arch) and arm64; no
  attestation child.
- Discovery: D_root sig 200, att 200 (DSSE SLSA provenance), ref one
  notary-signature descriptor; D_arch sig 200, att 404, ref one
  notary-signature descriptor.
- My call: eligible, signed, Track A false. Agree.

### 34. kong/kong-operator (rank 1240, S2, pilot) — eligible/signed — AGREE
- Primary verbatim: `docker.io/kong/kong-operator:2.5.0-rapid.1.0`.
  Manifest 200 OCI index, D_root `f121c0f33a0c`; linux amd64
  `2abcb062fb44` (= D_arch) and arm64, two attestation-manifest children.
- Discovery: D_root sig 404, att 200 (DSSE layer, SLSA provenance v0.2),
  ref fifteen sigstore-bundle descriptors with predicates including
  cosign/sign v1, CycloneDX BOM variants, SPDX document variants, SARIF
  vulnerability variants, build-metadata, and CIS docker variants;
  D_arch sig/att 404, ref two descriptors (sigstore-bundle cosign/sign
  and docker-attestation).
- Trap: no `.sig` tag and a crowd of attestation predicates, but the
  cosign/sign predicate descriptors are signature evidence, so signed
  rather than signed_attestation_only. My call: eligible, signed, Track
  A false. Agree.

### 35. bitnami/mariadb (rank 61, S1, main) — eligible/signed — AGREE
- Primary verbatim: `registry-1.docker.io/bitnami/mariadb:latest`, chart
  signed/cosign diagnostic only. Manifest 200 Docker manifest-list,
  D_root `b2520e465e76`; linux amd64 `a33d4c2d6c6b` (= D_arch) and arm64;
  no attestation child.
- Discovery: D_root sig 200, att 200 (DSSE SLSA provenance), ref one
  notary-signature descriptor; D_arch sig 200, att 404, ref one
  notary-signature descriptor.
- My call: eligible, signed, Track A false. Agree.

### 36. mycel/mycel (rank 1250, S2, pilot) — eligible/signed — AGREE
- Primary verbatim: `mdenda/mycel:3.20.0`, implicit docker.io; chart
  signed/cosign diagnostic only. Manifest 200 OCI index, D_root
  `e002aac63374`; linux amd64 `6a84e9477d08` (= D_arch) and arm64, two
  attestation-manifest children.
- Discovery: sig/att 404 at both levels; D_root ref one sigstore-bundle
  cosign/sign descriptor; D_arch ref one docker-attestation descriptor
  only.
- Trap: A1 surface; root referrer signature decides. My call: eligible,
  signed, Track A false. Agree.

### 37. arcadedb/arcadedb (rank 3283, S3, pilot) — eligible/signed — AGREE
- Primary verbatim: `arcadedata/arcadedb:26.12.1`, implicit docker.io.
  Manifest 200 OCI index, D_root `6d1f66511614`; linux amd64
  `2356c943487b` (= D_arch) and arm64, two attestation-manifest children.
- Discovery: sig/att 404 at both levels; D_root ref three sigstore-bundle
  descriptors (predicates SLSA provenance, cosign/sign, CycloneDX BOM);
  D_arch ref two descriptors (sigstore-bundle cosign/sign and
  docker-attestation).
- My call: eligible, signed, Track A false. Agree.

### 38. epmdedp-dev/tekton-custom-task (rank 10142, S4, pilot) — eligible/signed — AGREE
- Primary verbatim: `epamedp/tekton-custom-task:0.3.0`, implicit
  docker.io. Manifest 200 OCI index, D_root `a8143db8f884`; linux amd64
  `cddc99c0cb05` (= D_arch) and arm64; no attestation child.
- Discovery: D_root sig 200 (simplesigning), att 200 (DSSE layer), ref
  empty; D_arch sig/att 404, ref empty.
- Trap: root-only crypto evidence. My call: eligible, signed, Track A
  false. Agree.

### 39. bitnami/haproxy (rank 700, S2, main) — eligible/signed — AGREE
- Primary verbatim: `registry-1.docker.io/bitnami/haproxy:latest`, chart
  signed/cosign diagnostic only. Manifest 200 Docker manifest-list,
  D_root `24b7b46c60f6`; linux amd64 `5105593918c8` (= D_arch) and arm64;
  no attestation child.
- Discovery: D_root sig 200, att 200 (DSSE SLSA provenance), ref one
  notary-signature descriptor; D_arch sig 200, att 404, ref one
  notary-signature descriptor.
- My call: eligible, signed, Track A false. Agree.

### 40. loeken-at-home/jellyfin (rank 854, S2, main) — eligible/A1 — AGREE
- Primary verbatim: `loeken/jellyfin:10.11.11`, implicit docker.io;
  chart signed/prov diagnostic only. Manifest 200 OCI index, D_root
  `fa2d3b6500a7`; one linux child, amd64 `531a244d07ee` (= D_arch), plus
  one unknown/unknown attestation-manifest child referencing it.
- Discovery: sig/att 404 at both levels; D_root ref empty; D_arch ref
  one docker-attestation descriptor only, no annotations. No `.sig`
  signature layer, no `.att` DSSE layer, no signature or
  signed-attestation referrer artifactType at either level.
- Trap: the textbook A1 pattern — unsigned BuildKit attestation present
  (in-index and as arch referrer), chart .prov present, but no
  cryptographic signature artifact, so strict admission rejects it. My
  call: eligible, A1, Track A true. Agree.

## Summary

Agree 40/40; disagreements: none. By class (signed includes
signed_attestation_only): signed 35/35, signed_attestation_only
3/3, A1 1/1, A2 1/1 (R1 corrections). Recurring traps
in this half, all handled as the spec requires: in-index
attestation-manifests with referrer-only or root-only signatures (cases
1, 2, 6, 10, 17, 18, 22, 23, 25-27, 32, 36, 37); provenance-predicate
sigstore bundles as the sole crypto evidence (cases 4, 14, 29);
docker-attestation arch referrers that do not count on their own (cases
4, 6, 10, 17, 18, 22, 25-27, 32, 34, 36, 37, 40); primary image at index
0 differing from the chart name (cases 9, 15, 21, 28); registry alias and
implicit-registry parsing (cases 6, 7, 9, 13-16, 18, 19, 21, 24-26,
29-31, 33, 35, 36, 38-40); chart-level signed/.prov/cosign fields that
never decided a class (cases 2, 6, 8, 16, 17, 19, 21, 22, 30, 31, 33,
35, 36, 39, 40).


---

# P113R pooled audit80 — SECOND HALF (cases 41-80) independent manual audit

## Method and script-assistance disclosure

I read `SPEC_FREEZE.md`, `manual_audit/audit80_selection.json`, and
`manual_audit/audit80_dump.json`. The dump is a script-assisted extraction
and was treated only as a cross-check, not as evidence (its `manifest`
field is null in this half, so nothing below rests on it). For every one
of cases 41-80 in selection order I opened the full raw original JSON
named by `raw_file` and re-derived bucket, class, and Track A myself
against the frozen spec: primary image is `containers_images[0].image`
verbatim; registry parsing (implicit `docker.io`, `library/` prefix, tag
default `latest`, digest pin); manifest status/content-type/body; linux
children and platforms; in-index attestation-manifest descriptors
(`vnd.docker.reference.type=attestation-manifest`, platform
unknown/unknown, with `vnd.docker.reference.digest` pointing at a linux
child); `.sig`/`.att` discovery statuses with layer mediaTypes and
annotations where present; and OCI referrer descriptors with their
artifactTypes, for both D_root (sha256 of top-manifest bytes, checked
against stored sha and docker-content-digest, equal in all 40) and
D_arch (linux/amd64 child if present, else first linux child, else
D_root; deduped when equal).

Script assistance, disclosed: a small ad-hoc extraction script was used
only to print, per raw file, the fields named above (image list, chart
signed/signatures, manifest status/ref/content-type/digests, child
digests/platforms/reference annotations, config and layer mediaTypes,
discovery kind/target/status/tag, referrer descriptors) so the raw
originals could be read case by case. No classifier code was run to
produce verdicts, and no pipeline code was imported or executed; every
bucket/class/Track-A call below is my own reading of the raw fields
against the spec. Rows were not modified.

Spec rules applied, in brief: eligible requires a Docker Hub primary
whose manifest is an index/manifest-list with at least one linux child
(arch in amd64/arm64/arm/386/ppc64le/s390x/riscv64) or a single manifest
with an image config mediaType. `has_crypto_signature` requires a `.sig`
manifest with a signature layer, an `.att` manifest with a DSSE/in-toto
layer, or a referrer artifactType indicating a signature or signed
attestation (structural existence only). Track A = eligible and not
has_crypto_signature; A1 = Track A with an in-index
attestation-manifest; A2 = Track A without. Chart-level
signed/.prov/cosign fields are Track B diagnostics and never decide the
image class. An unsigned BuildKit attestation (in-index unknown/unknown
child, or a `application/vnd.docker.attestation.manifest.v1+json`
referrer pointing at that same child) is not a cryptographic signature.
Discovery HTTP errors other than 404 would be an error bucket; none
occur in this half (every `.sig`/`.att` probe is 404 with the correctly
constructed `sha256-<hex>.sig`/`.att` tag, every referrers probe is
200). Digests are shortened to the first 12 hex characters after
`sha256:`.

Result for this half: agree 40/40 (A1 19/19, A2 21/21, signed 0/0 in
cases 41-80; `signed` in the result JSON includes
signed_attestation_only, of which this half has none).

## Per-case notes

### 41. glebrodionov94-redmine/redmine (rank 2993, S3, main) — pipeline eligible/A1 — AGREE
- Primary verbatim `docker.io/library/redmine:7.0.4-trixie` (sole image);
  docker.io, `library/redmine`, tag `7.0.4-trixie`. OCI index 200,
  D_root `sha256:9e37f6727158`, D_arch linux/amd64 `sha256:2685256daeb2`.
- Linux children amd64, arm/v5, arm/v7, arm64/v8, 386, ppc64le, s390x,
  each paired with an unknown/unknown attestation-manifest child whose
  reference digest names that linux child (7 attestation descriptors;
  amd64 one is `sha256:420b074cfd84`). Official-image base/revision
  annotations on linux children are not signatures.
- Discovery D_root and D_arch: `.sig` 404, `.att` 404, referrers 200
  with no descriptors. Eligible, no crypto signature, attestation
  present: Track A / A1.

### 42. cloudpirates-keycloak/keycloak (rank 164, S1, pilot) — pipeline eligible/A1 — AGREE
- Trap: primary verbatim is
  `docker.io/postgres:18.0@sha256:073e7c8b84e2197f94c8083634640ab37105effe1bc853ca4d5fbece3219b0e8`,
  not the keycloak image (second) or `postgres:19.0` (third). Docker.io,
  `library/postgres`, digest-pinned, manifest fetched by that digest.
  Chart-level signed=true / signatures=['cosign'] is Track B only.
- OCI index 200, D_root `sha256:073e7c8b84e2` (= pin),
  D_arch linux/amd64 `sha256:28f01a051c81`. Linux amd64, arm/v5, arm/v7,
  arm64/v8, 386, ppc64le, riscv64, s390x; 8 unknown/unknown
  attestation-manifest children referencing them.
- Discovery both targets `.sig`/`.att` 404, referrers 200 empty.
  Eligible Track A with attestation: A1, despite the chart cosign flag.

### 43. grafana/alloy (rank 60, S1, pilot) — pipeline eligible/A1 — AGREE
- Primary verbatim `docker.io/grafana/alloy:v1.23.0`; the quay.io
  config-reloader is second and irrelevant. OCI index 200,
  D_root `sha256:b209f37fad44`, D_arch linux/amd64 `sha256:482fa9d30ae8`.
- Linux amd64, arm64, ppc64le, s390x; 4 unknown/unknown
  attestation-manifest children (amd64 one `sha256:fdd95dee87d1`).
- Discovery `.sig`/`.att` 404 on both targets; referrers D_root 200
  empty, D_arch 200 with one descriptor: digest
  `sha256:fdd95dee87d1`, artifactType
  `application/vnd.docker.attestation.manifest.v1+json` — the same
  unsigned BuildKit attestation child, not a signature/DSSE referrer.
  A1.

### 44. glenndehaan/contentbridge (rank 5403, S4, pilot) — pipeline eligible/A1 — AGREE
- Primary verbatim `glenndehaan/contentbridge:latest` (implicit
  docker.io, mutable latest). OCI index 200,
  D_root `sha256:99b9e4f73848`, D_arch linux/amd64 `sha256:cd0f2809e3f9`.
- Linux amd64, arm64; 2 unknown/unknown attestation-manifest children
  referencing them. Discovery both targets `.sig`/`.att` 404,
  referrers 200 empty. Eligible Track A / A1.

### 45. ankra-charts/digitalocean-csi (rank 2295, S3, pilot) — pipeline eligible/A1 — AGREE
- Primary verbatim
  `docker.io/digitalocean/do-csi-plugin@sha256:30178a778dc72794c4a8f3d6d25e37f0ad231481cf488db27c3f9e0b599c7743`
  (digest pin, no tag); later registry.k8s.io sidecars do not change the
  primary-registry call. OCI index 200, D_root `sha256:30178a778dc7`
  (= pin), D_arch linux/amd64 `sha256:0cc6263b1c92`.
- Only linux child is amd64, plus one unknown/unknown
  attestation-manifest `sha256:78de6ce5500f` referencing it. Discovery
  both targets `.sig`/`.att` 404, referrers 200 empty. A1.

### 46. statcan/dremio (rank 1143, S2, pilot) — pipeline eligible/A1 — AGREE
- Primary verbatim `dremio/dremio-oss:latest` (implicit docker.io);
  `busybox` and a k8s.gcr.io zookeeper follow. OCI index 200,
  D_root `sha256:b030b5dbffe2`, D_arch linux/amd64 `sha256:866d0d98de51`.
- Linux amd64, arm64; 2 attestation-manifest children. Discovery both
  targets `.sig`/`.att` 404, referrers 200 empty. A1.

### 47. nginx-ingress-chart/nginx-ingress (rank 872, S2, main) — pipeline eligible/A1 — AGREE
- Primary verbatim `nginx/nginx-ingress:5.8.2` (implicit docker.io).
  OCI index 200, D_root `sha256:aec2dfd9dbc0`. Trap: linux/arm64
  `sha256:e3a2dbe9da09` is listed before linux/amd64, but D_arch is the
  amd64 child `sha256:c848527f9a8c` per spec, and discovery used it.
- 2 unknown/unknown attestation-manifest children (arm64 and amd64;
  amd64 one `sha256:0d8dbb76e54c`). Discovery `.sig`/`.att` 404 both
  targets; referrers D_root empty, D_arch one
  `application/vnd.docker.attestation.manifest.v1+json` descriptor for
  that same attestation child — unsigned, not crypto. A1.

### 48. runix/pgadmin4 (rank 45, S1, pilot) — pipeline eligible/A1 — AGREE
- Primary verbatim `docker.io/dpage/pgadmin4:9.19`. OCI index 200,
  D_root `sha256:3591b3d02910`, D_arch linux/amd64 `sha256:9e31f8ca6d3d`.
- Linux amd64, arm64; 2 attestation-manifest children (amd64 one
  `sha256:df75c1e2a22f`). Discovery `.sig`/`.att` 404 both targets;
  D_arch referrers 200 with that attestation child as a
  `application/vnd.docker.attestation.manifest.v1+json` descriptor,
  D_root referrers empty. No signature layer anywhere: A1.

### 49. open5gs-webui/open5gs-webui (rank 2819, S3, main) — pipeline eligible/A1 — AGREE
- Trap: primary verbatim `docker.io/library/mongo:8.0.34`; the actual
  open5gs-webui image is third. OCI index 200,
  D_root `sha256:b9924c330a8b`, D_arch linux/amd64 `sha256:1d7a2d487c64`.
- Linux amd64, arm64/v8, plus two windows/amd64 children (os.version
  10.0.26100.33674 and 10.0.20348.5773) which neither qualify nor
  disqualify; 2 unknown/unknown attestation-manifest children for the
  linux pair. Discovery both targets `.sig`/`.att` 404, referrers 200
  empty. A1.

### 50. codedesignplus-charts/ms-locations-rest (rank 7965, S4, pilot) — pipeline eligible/A1 — AGREE
- Primary verbatim `codedesignplus/ms-locations-rest:latest` (implicit
  docker.io). OCI index 200, D_root `sha256:d2cd9b0cd2f3`,
  D_arch linux/amd64 `sha256:6a435365753a`, the sole linux child, plus
  one attestation-manifest `sha256:7a7abca0aa5d` referencing it.
- Discovery both targets `.sig`/`.att` 404, referrers 200 empty. A1.

### 51. christianhuth/dns-exporter (rank 1350, S2, main) — pipeline eligible/A1 — AGREE
- Primary verbatim `docker.io/tykling/dns_exporter:1.2.3`; chart
  signed=true / ['prov'] is Track B only. OCI index 200,
  D_root `sha256:cd6d650c01c1`.
- Linux 386, arm/v7, amd64, arm64 (in that order); D_arch is the amd64
  child `sha256:948860e8c81e`, not the first linux child. 4
  attestation-manifest children, one per linux child. Discovery both
  targets `.sig`/`.att` 404, referrers 200 empty. A1.

### 52. dashdns/dashdns (rank 12464, S4, pilot) — pipeline eligible/A1 — AGREE
- Primary verbatim `emirozbir/dnsd:v2.0.5` (implicit docker.io; image
  repo differs from chart name). OCI index 200,
  D_root `sha256:5ae109f30484`, D_arch linux/amd64 `sha256:a28b019fd235`.
- Linux amd64, arm64; 2 attestation-manifest children. Discovery both
  targets `.sig`/`.att` 404, referrers 200 empty. A1.

### 53. rotational/honu (rank 6658, S4, main) — pipeline eligible/A1 — AGREE
- Primary verbatim `rotationalio/honu:0.5.0` (implicit docker.io);
  chart ['prov'] signed flag does not sign the image. OCI index 200,
  D_root `sha256:69fd30c2e31c`, D_arch linux/amd64 `sha256:71489eb03d9e`.
- Linux amd64, arm64; 2 attestation-manifest children. Discovery both
  targets `.sig`/`.att` 404, referrers 200 empty. A1.

### 54. pritunl-slack-app/pritunl-slack-app (rank 2926, S3, main) — pipeline eligible/A1 — AGREE
- Primary verbatim `nathanielvarona/pritunl-slack-app:0.1.10` (implicit
  docker.io). OCI index 200, D_root `sha256:b746a34e5597`,
  D_arch linux/amd64 `sha256:84787dee955b`.
- Linux amd64, arm64; 2 attestation-manifest children. Discovery both
  targets `.sig`/`.att` 404, referrers 200 empty. A1.

### 55. t3n/snipeit (rank 521, S2, pilot) — pipeline eligible/A1 — AGREE
- Trap: primary verbatim `busybox` (no registry/tag: docker.io,
  `library/busybox`, tag latest); `snipe/snipe-it:v6.0.14` is second.
  OCI index 200, D_root `sha256:850f8d5ddea5`,
  D_arch linux/amd64 `sha256:60b3536cdae2`.
- Nine linux children amd64, arm/v5, arm/v6, arm/v7, arm64/v8, 386,
  ppc64le, riscv64, s390x but only 8 attestation-manifest children
  (arm/v6 has no attestation counterpart) — A1 needs only presence of
  the trap, which is amply met. Discovery both targets `.sig`/`.att`
  404, referrers 200 empty. A1.

### 56. lucenia/lucenia (rank 1945, S3, pilot) — pipeline eligible/A1 — AGREE
- Trap: primary verbatim `busybox:latest` (`library/busybox`), same
  index as case 55 (D_root `sha256:850f8d5ddea5`,
  D_arch `sha256:60b3536cdae2`); `lucenia/lucenia:1.0.1` is second and
  chart ['prov'] is Track B only.
- Same nine linux platforms and 8 attestation-manifest children as
  case 55. Discovery both targets `.sig`/`.att` 404, referrers 200
  empty. Eligible Track A / A1 on the busybox primary.

### 57. obeone/technitium-dnsserver (rank 889, S2, pilot) — pipeline eligible/A1 — AGREE
- Primary verbatim `technitium/dns-server:15.6.2` (implicit docker.io);
  chart ['prov'] ignored for class. OCI index 200,
  D_root `sha256:eb48ac5c135f`, D_arch linux/amd64 `sha256:1d5330f216d7`.
- Linux amd64, arm64, arm/v7; 3 attestation-manifest children (amd64
  one `sha256:25a35a7a565e`). Discovery `.sig`/`.att` 404 both targets;
  D_arch referrers 200 with that child as
  `application/vnd.docker.attestation.manifest.v1+json`, D_root empty.
  Unsigned attestation only: A1.

### 58. zekker6/nocodb (rank 1487, S2, main) — pipeline eligible/A1 — AGREE
- Primary verbatim `nocodb/nocodb:0.301.5` (implicit docker.io). OCI
  index 200, D_root `sha256:d9516f0bf546`,
  D_arch linux/amd64 `sha256:806f235988b0`.
- Linux amd64, arm64, arm/v7; 3 attestation-manifest children.
  Discovery both targets `.sig`/`.att` 404, referrers 200 empty. A1.

### 59. beaverdeck/beaverdeck (rank 785, S2, main) — pipeline eligible/A1 — AGREE
- Primary verbatim `docker.io/arequs/beaverdeck:1.6.5`; chart ['prov']
  is Track B only. OCI index 200, D_root `sha256:dab55dadd78b`,
  D_arch linux/amd64 `sha256:35d07bfe7862`.
- Linux amd64, arm64; 2 attestation-manifest children. Discovery both
  targets `.sig`/`.att` 404, referrers 200 empty. A1.

### 60. harbor/harbor (rank 14, S1, pilot) — pipeline eligible/A2 — AGREE
- Primary verbatim `docker.io/goharbor/harbor-core:v2.16.0` (first of
  eight goharbor images). Docker manifest-list 200,
  D_root `sha256:0cf4b2269955`, D_arch linux/amd64 `sha256:9174a38ef7de`.
- Linux amd64, arm64; no unknown/unknown or attestation-manifest child.
  Discovery both targets `.sig`/`.att` 404, referrers 200 empty.
  Bare Track A: A2.

### 61. softizy/coredns (rank 1342, S2, main) — pipeline eligible/A2 — AGREE
- Primary verbatim `coredns/coredns:1.10.1` (implicit docker.io).
  Docker manifest-list 200, D_root `sha256:a0ead06651cf`,
  D_arch linux/amd64 `sha256:be7652ce0b43`.
- Linux amd64, arm/v7, arm64, mips64le, ppc64le, s390x; mips64le is
  outside the spec arch list but amd64 qualifies on its own. No
  attestation child. Discovery both targets `.sig`/`.att` 404,
  referrers 200 empty. A2.

### 62. paradeum-team/geth (rank 1381, S2, main) — pipeline eligible/A2 — AGREE
- Primary verbatim `ethereum/client-go:v1.10.26` (implicit docker.io).
  Docker manifest-list 200, D_root `sha256:03604c12f612`,
  D_arch linux/amd64 `sha256:63c6f90782bb`; linux amd64, arm64, no
  attestation child.
- Discovery both targets `.sig`/`.att` 404, referrers 200 empty. A2.

### 63. ansible/ansible (rank 985, S2, main) — pipeline eligible/A2 — AGREE
- Primary verbatim `asks1012/ansible-centos` (implicit docker.io, tag
  defaults to latest). Single Docker manifest 200 (not a list), config
  `application/vnd.docker.container.image.v1+json`
  `sha256:8e7c76467afb`, 14 gzip rootfs layers, no artifactType/subject.
- D_root = D_arch = `sha256:34d1c981b7a6`, so discovery is one deduped
  target: `.sig` 404, `.att` 404, referrers 200 empty. No in-index
  attestation is possible in a single manifest: A2.

### 64. gmelillo/docker-registry (rank 2306, S3, pilot) — pipeline eligible/A2 — AGREE
- Primary verbatim `registry:2.8.1` (implicit docker.io,
  `library/registry`). Docker manifest-list 200,
  D_root `sha256:dbaa3e69f563`, D_arch linux/amd64 `sha256:85d4cd48754d`.
- Linux amd64, arm/v6, arm/v7, arm64/v8, ppc64le, s390x; no
  attestation child. Discovery both targets `.sig`/`.att` 404,
  referrers 200 empty. A2.

### 65. druid-helm/druid (rank 605, S2, pilot) — pipeline eligible/A2 — AGREE
- Primary verbatim `apache/druid:37.0.0` (implicit docker.io); bitnami
  postgresql/zookeeper follow, chart ['prov'] is Track B only. Single
  Docker manifest 200, config
  `application/vnd.docker.container.image.v1+json`
  `sha256:33bf0f2def52`, 45 gzip layers.
- D_root = D_arch = `sha256:0116fb802786`; deduped discovery `.sig`
  404, `.att` 404, referrers 200 empty. A2.

### 66. vmware-tanzu/velero (rank 30, S1, pilot) — pipeline eligible/A2 — AGREE
- Primary verbatim `docker.io/velero/velero:v1.18.2`. Docker
  manifest-list 200, D_root `sha256:37396519f399`,
  D_arch linux/amd64 `sha256:a77d493b80f6`.
- Linux amd64, arm64 plus one windows/amd64 child
  (`sha256:de4afbacb056`, os.version 10.0.20348.5256) with no
  annotations — not an attestation-manifest, so no A1 trap. Discovery
  both targets `.sig`/`.att` 404, referrers 200 empty. A2.

### 67. ealenn/echo-server (rank 651, S2, main) — pipeline eligible/A2 — AGREE
- Primary verbatim `ealen/echo-server:0.6.0` (implicit docker.io; note
  ealen, not chart spelling ealenn). Docker manifest-list 200,
  D_root `sha256:359761caae37`, D_arch linux/amd64 `sha256:6f5ac59b3107`.
- Linux amd64, arm/v6, arm/v7, arm64, ppc64le, s390x; no attestation
  child. Discovery both targets `.sig`/`.att` 404, referrers 200
  empty. A2.

### 68. sonatype/nexus-iq-server (rank 804, S2, pilot) — pipeline eligible/A2 — AGREE
- Primary verbatim `sonatype/nexus-iq-server:1.210.1` (implicit
  docker.io). OCI index 200 — but bare: linux amd64
  `sha256:fd60e479c76f` (= D_arch) and arm64 only, no unknown/unknown
  attestation child, so OCI format alone does not make A1.
  D_root `sha256:51d0f98a0407`.
- Discovery both targets `.sig`/`.att` 404, referrers 200 empty. A2.

### 69. ntfy/ntfy (rank 630, S2, pilot) — pipeline eligible/A2 — AGREE
- Primary verbatim `binwiederhier/ntfy:v2.38.4` (implicit docker.io).
  Docker manifest-list 200, D_root `sha256:921f9adcb868`,
  D_arch linux/amd64 `sha256:109bdc09ada1`.
- Linux amd64, arm64, arm/v6, arm/v7; no attestation child. Discovery
  both targets `.sig`/`.att` 404, referrers 200 empty. A2.

### 70. digitalist-open-cloud-matomo/matomo (rank 3690, S3, main) — pipeline eligible/A2 — AGREE
- Primary verbatim `digitalist/matomo:6.0.1` (implicit docker.io).
  Single Docker manifest 200, config
  `application/vnd.docker.container.image.v1+json`
  `sha256:aa144dfc704b`, 8 gzip layers.
- D_root = D_arch = `sha256:db9732855ef4`; deduped discovery `.sig`
  404, `.att` 404, referrers 200 empty. A2.

### 71. jenkins-x/vault-operator (rank 18969, S4, main) — pipeline eligible/A2 — AGREE
- Primary verbatim `banzaicloud/vault-operator:0.4.16` (implicit
  docker.io). Single Docker manifest 200, config
  `application/vnd.docker.container.image.v1+json`
  `sha256:54f465c7a5b4`, 3 gzip layers.
- D_root = D_arch = `sha256:db7223cb9183`; deduped discovery `.sig`
  404, `.att` 404, referrers 200 empty. A2.

### 72. djjudas21/autonodelabel (rank 4664, S3, main) — pipeline eligible/A2 — AGREE
- Primary verbatim `djjudas21/autonodelabel:0.0.8` (implicit docker.io).
  Single Docker manifest 200, config
  `application/vnd.docker.container.image.v1+json`
  `sha256:7f9f88542be4`, 8 gzip layers.
- D_root = D_arch = `sha256:7e807f73ec4d`; deduped discovery `.sig`
  404, `.att` 404, referrers 200 empty. A2.

### 73. belihelmapp/myhelmapp (rank 15956, S4, pilot) — pipeline eligible/A2 — AGREE
- Primary verbatim `belirta/beli-docker:v1.0.0` (implicit docker.io).
  Single Docker manifest 200, config
  `application/vnd.docker.container.image.v1+json`
  `sha256:06bce1655222`, 8 gzip layers.
- D_root = D_arch = `sha256:f65ad0e23b4d`; deduped discovery `.sig`
  404, `.att` 404, referrers 200 empty. A2.

### 74. void-xmh/go-eg (rank 3514, S3, pilot) — pipeline eligible/A2 — AGREE
- Primary verbatim `docker.io/voidxmh/xmh-auther:v1` (cacher/ui images
  follow). Single Docker manifest 200, config
  `application/vnd.docker.container.image.v1+json`
  `sha256:d9ba57d0611b`, 3 gzip layers.
- D_root = D_arch = `sha256:93e42a569ca8`; deduped discovery `.sig`
  404, `.att` 404, referrers 200 empty. A2.

### 75. free5gc/free5gc (rank 2388, S3, main) — pipeline eligible/A2 — AGREE
- Primary verbatim `docker.io/free5gc/amf:v3.4.3` (first of twelve;
  a registry-1.docker.io bitnami mongodb sits fourth and is not the
  primary). Single Docker manifest 200, config
  `application/vnd.docker.container.image.v1+json`
  `sha256:acdd5b6629a2`, 7 gzip layers.
- D_root = D_arch = `sha256:1bc96ff5a2a6`; deduped discovery `.sig`
  404, `.att` 404, referrers 200 empty. A2.

### 76. tor-snowflake-proxy/tor-snowflake-proxy (rank 3153, S3, pilot) — pipeline eligible/A2 — AGREE
- Primary verbatim `thetorproject/snowflake-proxy:v2.11.0` (implicit
  docker.io). Docker manifest-list 200, D_root `sha256:1ddc5069d354`,
  D_arch linux/amd64 `sha256:135c8ef69b0f`.
- Linux amd64, arm64, s390x; no attestation child. Discovery both
  targets `.sig`/`.att` 404, referrers 200 empty. A2.

### 77. frinx-helm-charts/inventory (rank 14373, S4, main) — pipeline eligible/A2 — AGREE
- Trap: primary verbatim `frinx/utilities-alpine:1.2` (implicit
  docker.io), not the inventory-server image (second). Single Docker
  manifest 200, config `application/vnd.docker.container.image.v1+json`
  `sha256:f5b95f509a06`, 6 gzip layers.
- D_root = D_arch = `sha256:9dbad9988e0a`; deduped discovery `.sig`
  404, `.att` 404, referrers 200 empty. A2.

### 78. kubmod/kubemod (rank 3640, S3, main) — pipeline eligible/A2 — AGREE
- Primary verbatim `kubemod/kubemod:v0.19.1` (implicit docker.io;
  kubemod-crt second). Docker manifest-list 200,
  D_root `sha256:1f8154f7e80c`, D_arch linux/amd64 `sha256:f171724d3632`.
- Linux amd64, arm64; no attestation child. Discovery both targets
  `.sig`/`.att` 404, referrers 200 empty. A2.

### 79. stakater/stakater-helm-push (rank 9921, S4, pilot) — pipeline eligible/A2 — AGREE
- Primary verbatim `stakater/pipeline-toolbox:v0.0.20` (implicit
  docker.io). Single Docker manifest 200, config
  `application/vnd.docker.container.image.v1+json`
  `sha256:98bde9489459`, 30 gzip layers (one layer digest repeats,
  immaterial).
- D_root = D_arch = `sha256:3b9990c32642`; deduped discovery `.sig`
  404, `.att` 404, referrers 200 empty. A2.

### 80. camptocamp3/haproxy-postgres (rank 13733, S4, pilot) — pipeline eligible/A2 — AGREE
- Primary verbatim `haproxy:2.3` (implicit docker.io,
  `library/haproxy`). Docker manifest-list 200,
  D_root `sha256:078319f4e37b`, D_arch linux/amd64 `sha256:058f434330f1`.
- Linux amd64, arm/v5, arm/v7, arm64/v8, 386, mips64le, ppc64le,
  s390x (mips64le outside spec arch list, amd64 qualifies); no
  attestation child despite being an official image. Discovery both
  targets `.sig`/`.att` 404, referrers 200 empty. A2.

## Summary

Agree 40/40 for cases 41-80: A1 19/19, A2 21/21, signed (including
signed_attestation_only) 0/0 in this half. No disagreements. Recurring
traps confirmed handled per spec: primary image is often not the chart's
namesake image (cases 42, 49, 55, 56, 77); chart-level cosign/.prov
flags never upgraded an unsigned primary (42, 51, 53, 56, 57, 59, 65);
`application/vnd.docker.attestation.manifest.v1+json` referrers in
43/47/48/57 are the unsigned BuildKit attestation child itself, not a
crypto signature; windows children (49, 66) and mips64le children
(61, 80) neither qualify nor create an A1 trap; D_arch follows the
amd64 child even when it is not listed first (47, 51); single-manifest
cases dedupe D_root/D_arch discovery (63, 65, 70-75, 77, 79).


---

# Full per-case notes: manual_audit/AUDIT_EXCLUDED.md

# P113R excluded audit — independent manual audit (32 cases)

> **R2 disclosure (2026-12-26):** this audit was **non-blind** — auditors saw the pipeline bucket/class in the selection/dump — and script-assisted (deterministic selection + evidence extraction). The R1 audit_dump dict/str bug left dump manifest fields null; verdicts below were derived from the raw originals, and dumps have been regenerated for the frozen selections. Full notes ship in AUDIT_EVIDENCE.md.


## Disclosure and method

- Scope: all 32 cases in `manual_audit/audit_excluded_selection.json`,
  including every error row in the selection (5 `detail_error` and
  1 `discovery_error`), plus 6 each of `chart_no_indexed_images`,
  `image_or_tag_not_found_404`, `non_docker_registry`, and
  `private_or_auth_gated`, and 1 each of
  `non_container_or_invalid_manifest` and `unparseable_ref`.
- Script-assisted extraction disclosure: `manual_audit/audit_excluded_dump.json`
  is a script-produced extract and was used only to locate cases and to
  cross-check fields. The auditor opened the full raw original at each
  case's `raw_file` and re-derived the bucket from that original against
  `SPEC_FREEZE.md` (per-chart collection items 1–6). No classifier code
  was used to produce any verdict in this audit; each agree/disagree call
  below is the auditor's own reading of the raw record.
- A mechanical cross-check confirmed the dump faithfully matches the raw
  originals for all 32 cases on chart, raw_file, bucket, detail status,
  `containers_images`, manifest status, discovery kind/status pairs, and
  `transport_error`. That check verified extraction fidelity only; it did
  not assign buckets.
- False-negative check applied to every case: the auditor specifically
  asked whether the recorded evidence could instead make the chart
  eligible — e.g. whether a supposedly non-Docker primary really names a
  non-Docker registry (and is really `containers_images[0]`, not a later
  image), whether a 404/401 is really the recorded manifest status for
  the verbatim primary ref's tag, whether a no-image chart really has
  absent/`null` `containers_images` in a 200 detail record, and whether
  an error status is really present in the raw record.
- Rows were not modified. This audit judges the bucket against the frozen
  spec and the recorded raw evidence; it does not re-fetch live endpoints,
  so it cannot distinguish, from the raw record alone, why an endpoint
  returned the recorded status (see the two pattern notes at the end).

## Result

**Agree 32 / 32. Disagreements: none.**

| Bucket | Agree | Total |
|---|---:|---:|
| detail_error | 5 | 5 |
| discovery_error | 1 | 1 |
| chart_no_indexed_images | 6 | 6 |
| image_or_tag_not_found_404 | 6 | 6 |
| non_container_or_invalid_manifest | 1 | 1 |
| non_docker_registry | 6 | 6 |
| private_or_auth_gated | 6 | 6 |
| unparseable_ref | 1 | 1 |

## Per-case notes

### detail_error (5)

1. **tezoslink/tezosLink** (pilot, rank 18659, S4;
   `data/raw/pilot/s4_r18659_tezoslink__tezosLink.json`) — pipeline
   `detail_error`, auditor `detail_error`, **agree**. Raw detail record is
   status 404, 15 bytes, 1 attempt, with no `extracted` block, `manifest`
   null, empty discovery, no transport error. With no detail body there is
   no `containers_images` to read, so this is correctly an error row and
   not `chart_no_indexed_images` (absence cannot be asserted from a 404)
   and not eligible.
2. **emmas-charts/Navidrome** (main, rank 8114, S4;
   `data/raw/main/s4_r08114_emmas-charts__Navidrome.json`) — pipeline
   `detail_error`, auditor `detail_error`, **agree**. Same raw shape:
   detail 404, 15 bytes, identical body hash to case 1, no extracted
   fields, manifest null. No primary image exists in the record to parse,
   so no eligibility false negative is possible on this evidence.
3. **wordpress-mariadb/Wordpress** (main, rank 19327, S4;
   `data/raw/main/s4_r19327_wordpress-mariadb__Wordpress.json`) — pipeline
   `detail_error`, auditor `detail_error`, **agree**. Detail 404, 15 bytes,
   no extracted block, manifest null, discovery empty. Correctly kept in
   the error bucket rather than treated as a no-image exclusion.
4. **homeenterpriseinc/IPsec** (main, rank 14395, S4;
   `data/raw/main/s4_r14395_homeenterpriseinc__IPsec.json`) — pipeline
   `detail_error`, auditor `detail_error`, **agree**. Detail 404, 15 bytes,
   no extracted block, manifest null. Nothing in the raw record supplies a
   primary image, so exclusion from eligibility is right and the error
   label is the honest one.
5. **smo-helm-chart/certInitializer** (main, rank 11861, S4;
   `data/raw/main/s4_r11861_smo-helm-chart__certInitializer.json`) —
   pipeline `detail_error`, auditor `detail_error`, **agree**. Detail 404,
   15 bytes, same body hash as the other four, manifest null, discovery
   empty. Same reasoning as cases 1–4.

### discovery_error (1)

6. **neomanexlabs/redis** (main, rank 9306, S4;
   `data/raw/main/s4_r09306_neomanexlabs__redis.json`) — pipeline
   `discovery_error`, auditor `discovery_error`, **agree**. Detail 200;
   primary `containers_images[0]` is `redis:7.4.2-alpine` (implicit
   docker.io, library/redis; the second image, the exporter, is correctly
   ignored). Manifest 200, OCI image index, with a linux/amd64 child
   `sha256:519f0189…` plus unknown/unknown attestation-manifest children,
   so the chart would otherwise be eligible. Discovery for the root digest
   `sha256:02419de7…` returned `.sig` 404, `.att` 404, referrers 200 with
   an empty manifest list; discovery for the linux/amd64 child digest
   returned `.sig` 401, `.att` 401, and referrers 401. Spec item 6 sends
   non-404 discovery HTTP errors to `discovery_error`, and 401 is such an
   error, so the row must not be called signed or Track A on this record.
   The recorded reason names the `.sig` 401 for the child digest, matching
   the raw discovery array.

### chart_no_indexed_images (6)

7. **devtron-labs/terraform-eks-cluster** (pilot, rank 18604, S4;
   `data/raw/pilot/s4_r18604_devtron-labs__terraform-eks-cluster.json`) —
   pipeline `chart_no_indexed_images`, auditor same, **agree**. Detail 200
   (chart 0.0.4) with `containers_images: null` in the extracted block,
   manifest null, discovery empty. Spec item 1: absent/empty indexed
   images exclude the chart; `null` is genuinely absent, not a parse
   artefact, since the rest of the extracted block is populated.
8. **kiwigrid/keycloak-controller** (main, rank 14830, S4;
   `data/raw/main/s4_r14830_kiwigrid__keycloak-controller.json`) — pipeline
   `chart_no_indexed_images`, auditor same, **agree**. Detail 200 (chart
   0.6.1, app 2.0.0), `containers_images: null`, manifest null. Whatever
   image the chart values may name, Artifact Hub indexes none, and the
   spec takes the primary image verbatim from `containers_images[0]`, so
   there is no eligible primary to miss.
9. **kubeblocks/greatsql** (pilot, rank 6478, S4;
   `data/raw/pilot/s4_r06478_kubeblocks__greatsql.json`) — pipeline
   `chart_no_indexed_images`, auditor same, **agree**. Detail 200 (chart
   0.9.0, app 8.0.32), `containers_images: null`, manifest null, discovery
   empty. Absence is explicit in a successful detail record.
10. **grafana/mimir-distributed** (pilot, rank 74, S1;
    `data/raw/pilot/s1_r00074_grafana__mimir-distributed.json`) — pipeline
    `chart_no_indexed_images`, auditor same, **agree**. Detail 200 with a
    large body (39,934 bytes, chart 6.4.0-weekly.425) yet
    `containers_images: null` and manifest null. This is the case most
    likely to hide a false negative — a major chart surely runs images —
    but the extracted record is complete in its other fields and the
    indexed-images field is plainly null, so under the frozen verbatim
    rule the exclusion stands.
11. **choerodon/issue-service** (main, rank 14408, S4;
    `data/raw/main/s4_r14408_choerodon__issue-service.json`) — pipeline
    `chart_no_indexed_images`, auditor same, **agree**. Detail 200 (chart
    0.18.0), `containers_images: null`, manifest null. No primary image is
    recorded anywhere in the raw file.
12. **cloudbees/cloudbees-flow** (main, rank 12034, S4;
    `data/raw/main/s4_r12034_cloudbees__cloudbees-flow.json`) — pipeline
    `chart_no_indexed_images`, auditor same, **agree**. Detail 200 (chart
    2026.12.2), `containers_images: null`, manifest null, discovery empty.
    Same explicit-absence pattern as cases 7–11.

### image_or_tag_not_found_404 (6)

13. **cloudnativeapp/zookeeper** (pilot, rank 4030, S3;
    `data/raw/pilot/s3_r04030_cloudnativeapp__zookeeper.json`) — pipeline
    `image_or_tag_not_found_404`, auditor same, **agree**. Detail 200;
    sole indexed image `docker.io/bitnami/zookeeper:3.4.14`, explicitly
    Docker Hub; manifest record status 404 with ref `3.4.14`, exactly the
    primary tag. Spec item 3 maps manifest 404 to this bucket.
14. **bitnami/rabbitmq** (pilot, rank 20, S1;
    `data/raw/pilot/s1_r00020_bitnami__rabbitmq.json`) — pipeline
    `image_or_tag_not_found_404`, auditor same, **agree**. Primary
    `docker.io/bitnami/rabbitmq:4.1.3-debian-12-r1`; manifest 404, ref
    `4.1.3-debian-12-r1` matches the tag character for character. A real
    404 for the verbatim ref, not a wrong-tag fetch.
15. **bitnami/contour** (main, rank 235, S2;
    `data/raw/main/s2_r00235_bitnami__contour.json`) — pipeline
    `image_or_tag_not_found_404`, auditor same, **agree**. Two indexed
    images; the primary is `docker.io/bitnami/contour:1.32.1-debian-12-r0`
    (the envoy image is second and correctly not used); manifest 404 with
    ref `1.32.1-debian-12-r0`. The 404 belongs to the primary, so no
    false negative via the secondary image.
16. **bitnami/kube-prometheus** (pilot, rank 134, S1;
    `data/raw/pilot/s1_r00134_bitnami__kube-prometheus.json`) — pipeline
    `image_or_tag_not_found_404`, auditor same, **agree**. Six indexed
    images; `containers_images[0]` is
    `docker.io/bitnami/node-exporter:1.9.1-debian-12-r14`, not the
    prometheus image a reader might assume, and the manifest 404 ref is
    `1.9.1-debian-12-r14`, matching that first image. Correct primary,
    correct status mapping.
17. **bitnami/kubernetes-event-exporter** (main, rank 153, S1;
    `data/raw/main/s1_r00153_bitnami__kubernetes-event-exporter.json`) —
    pipeline `image_or_tag_not_found_404`, auditor same, **agree**.
    Primary `docker.io/bitnami/kubernetes-event-exporter:1.7.0-debian-12-r46`;
    manifest 404, ref `1.7.0-debian-12-r46`. Verbatim tag, recorded 404.
18. **midokura-community/librenms** (pilot, rank 2653, S3;
    `data/raw/pilot/s3_r02653_midokura-community__librenms.json`) —
    pipeline `image_or_tag_not_found_404`, auditor same, **agree**. Six
    indexed images; the primary is `docker.io/bitnami/memcached:1.6.24-debian-12-r0`
    (the librenms image itself is second), and the manifest 404 ref is
    `1.6.24-debian-12-r0`. As in case 16, the bucket follows the first
    indexed image, per spec, even though a later image might resolve.

### non_container_or_invalid_manifest (1)

19. **marcinkujawski/flask-app** (pilot, rank 3472, S3;
    `data/raw/pilot/s3_r03472_marcinkujawski__flask-app.json`) — pipeline
    `non_container_or_invalid_manifest`, auditor same, **agree**. Primary
    `radial/busyboxplus:curl` (implicit docker.io; flask-app and postgres
    images are later entries). Manifest 200, ref `curl`, but the body is a
    schemaVersion 1 manifest (`application/vnd.docker.distribution.manifest.v1+prettyjws`)
    with `fsLayers` and `history` only — no `manifests` list and no config
    descriptor. Spec item 4 admits an index with a linux platform child or
    a single manifest with an image config mediaType; this legacy v1 body
    is neither, even though its history strings describe a linux/amd64
    image from 2014. The recorded reason "no config descriptor" matches
    the body, and because the body parsed as JSON this is correctly not
    `parse_error`.

### non_docker_registry (6)

20. **pocket-id-operator/pocket-id-operator** (main, rank 2902, S3;
    `data/raw/main/s3_r02902_pocket-id-operator__pocket-id-operator.json`)
    — pipeline `non_docker_registry`, auditor same, **agree**. Sole
    indexed image `ghcr.io/aclerici38/pocket-id-operator:v1.2.0@sha256:6cab901f…`;
    the registry component is explicitly ghcr.io, digest pin and all, and
    manifest is null because no Docker Hub fetch is attempted. Really
    non-Docker.
21. **mhamzahkhan/littlelink-server** (pilot, rank 7467, S4;
    `data/raw/pilot/s4_r07467_mhamzahkhan__littlelink-server.json`) —
    pipeline `non_docker_registry`, auditor same, **agree**. Primary
    `ghcr.io/techno-tim/littlelink-server:latest@sha256:e84ea9d9…`;
    explicit ghcr.io host, manifest null. No Docker Hub reading of this
    ref is possible.
22. **backstage/backstage** (pilot, rank 119, S1;
    `data/raw/pilot/s1_r00119_backstage__backstage.json`) — pipeline
    `non_docker_registry`, auditor same, **agree**. Primary
    `ghcr.io/backstage/backstage:1.55.2`; explicit ghcr.io, manifest null.
    The chart's cosign signature field does not change the registry
    exclusion, which is decided before any signature question.
23. **appscode/license-proxyserver-addon-manager** (main, rank 7423, S4;
    `data/raw/main/s4_r07423_appscode__license-proxyserver-addon-manager.json`)
    — pipeline `non_docker_registry`, auditor same, **agree**. Primary
    `ghcr.io/appscode/license-proxyserver:v0.0.8`; explicit ghcr.io host,
    manifest null.
24. **azerothcore/azerothcore** (pilot, rank 4695, S3;
    `data/raw/pilot/s3_r04695_azerothcore__azerothcore.json`) — pipeline
    `non_docker_registry`, auditor same, **agree**. Eleven indexed images;
    `containers_images[0]` is the kubectl entry,
    `registry.k8s.io/kubectl:v1.35.9`, and every later image is ghcr.io.
    The primary is really registry.k8s.io — non-Docker — and there is no
    Docker Hub image anywhere in the list to rescue eligibility.
25. **distr/distr** (main, rank 1230, S2;
    `data/raw/main/s2_r01230_distr__distr.json`) — pipeline
    `non_docker_registry`, auditor same, **agree**. Primary
    `ghcr.io/distr-sh/distr-ce:4.14.0`; later entries include Docker Hub
    images (`rclone/rclone`, `docker.io/grafana/loki`,
    `docker.io/kiwigrid/k8s-sidecar`), but the spec fixes the primary as
    `containers_images[0]`, which is explicitly ghcr.io. Correctly
    excluded despite Docker Hub secondaries.

### private_or_auth_gated (6)

26. **appmo/app-mobility** (pilot, rank 11284, S4;
    `data/raw/pilot/s4_r11284_appmo__app-mobility.json`) — pipeline
    `private_or_auth_gated`, auditor same, **agree**. Primary
    `velero/velero:v1.8.1` (implicit docker.io, namespaced repo, so no
    library-prefix question); manifest status 401, ref `v1.8.1` matching
    the tag. Spec item 3 maps 401/403 to this bucket.
27. **bytectl/kratos** (main, rank 3624, S3;
    `data/raw/main/s3_r03624_bytectl__kratos.json`) — pipeline
    `private_or_auth_gated`, auditor same, **agree**. Primary `kratos:1.0.1`,
    a bare name that parses to docker.io library/kratos under the spec's
    implicit-registry and library-prefix rules, so it is not non-Docker
    and not unparseable; manifest 401, ref `1.0.1`. Status-based mapping
    gives this bucket.
28. **chromadb/distributed-chroma** (pilot, rank 3420, S3;
    `data/raw/pilot/s3_r03420_chromadb__distributed-chroma.json`) —
    pipeline `private_or_auth_gated`, auditor same, **agree**. Nine indexed
    images, all bare names; primary `fn-consumer:latest` parses to
    docker.io library/fn-consumer; manifest 401, ref `latest`. Correct
    primary and correct status mapping; the other bare service names do
    not change the outcome.
29. **pyredis-helm/pyredis** (pilot, rank 17381, S4;
    `data/raw/pilot/s4_r17381_pyredis-helm__pyredis.json`) — pipeline
    `private_or_auth_gated`, auditor same, **agree** on the recorded
    evidence. Primary `redis:alpine` (docker.io library/redis; the
    pyredis image is second); manifest 401, ref `alpine`. A 401 for the
    official redis image is surprising and may reflect an auth/token
    failure rather than a genuinely private repo, but the raw record
    contains no error body or token detail to establish that, and the
    frozen spec maps a manifest 401 to this bucket without exception.
    Flagged in the pattern note below; not a disagreement under the spec.
30. **lifen-charts/squid** (main, rank 1567, S3;
    `data/raw/main/s3_r01567_lifen-charts__squid.json`) — pipeline
    `private_or_auth_gated`, auditor same, **agree**. Sole indexed image
    `honestica/squid:4.69` (implicit docker.io); manifest 401, ref `4.69`
    matching the tag.
31. **forms-catalogue/postgresql** (pilot, rank 17064, S4;
    `data/raw/pilot/s4_r17064_forms-catalogue__postgresql.json`) — pipeline
    `private_or_auth_gated`, auditor same, **agree**. Primary
    `docker.io/bitnami/postgresql:11.10.0-debian-10-r9`, explicitly Docker
    Hub; manifest 401 (not 404, unlike the bitnami cases 13–18), ref
    `11.10.0-debian-10-r9`. The recorded status, not the bitnami pattern,
    decides the bucket, and 401 maps here.

### unparseable_ref (1)

32. **mya/12factor** (main, rank 2020, S3;
    `data/raw/main/s3_r02020_mya__12factor.json`) — pipeline
    `unparseable_ref`, auditor same, **agree**. Detail 200; sole indexed
    image is the literal string `nginx:` — a colon followed by an empty
    tag. That is not a missing tag (which would default to `latest` under
    spec item 2) but a present, empty, invalid tag, so the ref is
    genuinely unparseable; manifest null, correctly never fetched. The
    chart's `prov` signature is irrelevant to image-ref parsing. The
    recorded reason quotes the ref exactly.

## Pattern notes (not disagreements)

- All five `detail_error` chart names contain uppercase letters
  (tezosLink, Navidrome, Wordpress, IPsec, certInitializer) and all five
  detail fetches returned the identical 15-byte 404 body. That pattern is
  consistent with a case-sensitive detail endpoint being queried with the
  frame's verbatim mixed-case name. The frozen spec prescribes the detail
  GET by repository/name and does not prescribe case normalisation, and
  the raw records contain no evidence that a differently-cased request
  would succeed, so the auditor agrees with `detail_error` for all five
  while flagging the pattern as a possible upstream false-negative source
  outside the frozen rule.
- Three `private_or_auth_gated` primaries are bare library names
  (`kratos:1.0.1`, `fn-consumer:latest`, `redis:alpine`) and the
  `discovery_error` case also turned on 401 responses for the official
  redis image's child digest. A 401 on `library/redis` in particular
  suggests some 401s may be token/auth failures rather than genuinely
  private repositories. The raw records store no error body or token
  scope, so this cannot be resolved from the originals, and the frozen
  spec's status-based mapping (401/403 to `private_or_auth_gated`,
  non-404 discovery errors to `discovery_error`) was applied as written.
  The buckets agree with the spec; the underlying cause of those 401s is
  unverified.
- No case in this selection had a 403 manifest status, a 429, a timeout,
  a 5xx, or a transport error; every `transport_error` in the 32 raw
  originals is null, so no retry or rate-limit-stop question arises here.

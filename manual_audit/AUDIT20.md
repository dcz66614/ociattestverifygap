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

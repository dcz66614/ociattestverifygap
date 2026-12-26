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

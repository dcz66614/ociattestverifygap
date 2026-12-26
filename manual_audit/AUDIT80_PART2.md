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

# P113R OciAttestVerifyGap — results

Pooled n=1,800 (pilot 960 seed 113202701 +
main 840 seed 113202799, disjoint), frame
N=19,451 Artifact Hub kind=0 non-deprecated charts
(SHA-256 4fccbbc20d6e08f7c53ec186bfc1c47648281b81c3ac3b69775be5f10425cca8), strata Nh 200/1300/3500/14451,
pooled nh 200/534/534/532
(S1 census). Eligible (Docker Hub primary image, linux manifest)
600/1800.

**Headline: Track A (no crypto signature) 96.7% HT CI [95.0, 98.4], raw 562/600; A1 trap 45.5% HT raw 268/600; A2 51.2% HT raw 294/600; signed 3.3% HT raw 38/600 (signed 35 + signed_attestation_only 3).**

- Pilot gates: 8/8 pass
  (eligible 327 >= 240; errors 0.1%;
  Track A HT 97.5% CI [95.5, 99.4];
  A1 raw 138 publishers 118; owners
  216; LOO min 97.2%; recent HT
  95.0%; audit20
  20/20).
- Unconditional Track A over frame:
  28.6% HT.
- Recent (ts >= 2025-01-01) Track A HT
  94.6% (eligible
  382).
- LOO min 96.0% over 375 owner
  clusters (all rows retained).
- Manski identification bounds (not CIs): errors-only
  [94.1, 96.8];
  errors+404 [87.6,
  97.0]; all-chart
  [28.6, 99.0].
- Manski all-chart denominator: full frame, every non-eligible
  bucket unknown (incl. private_or_auth_gated
  47), so the lower bound
  equals the unconditional Track A share above.
- Discovery channels (pooled eligible): status counts
  {"att_tag:200": 15, "att_tag:404": 1041, "referrers:200": 1056, "referrers_tag:200": 21, "referrers_tag:404": 1035, "sig_tag:200": 37, "sig_tag:404": 1019};
  signed channel combinations
  {"att_tag+referrers": 1, "att_tag+referrers+referrers_tag+sig_tag": 9, "att_tag+referrers_tag+sig_tag": 1, "att_tag+sig_tag": 4, "referrers": 12, "referrers+referrers_tag": 2, "referrers+sig_tag": 1, "sig_tag": 8};
  referrer artifactTypes
  {"None": 1, "application/vnd.cncf.notary.signature": 39, "application/vnd.cyclonedx+json": 1, "application/vnd.dev.sigstore.bundle.v0.3+json": 44, "application/vnd.docker.attestation.manifest.v1+json": 111}.
  Referrers API answered 200 for every pooled query (no 404);
  referrers tag-schema fallback (sha256-<hex>) was probed live for
  every eligible chart (see status counts).
- Buckets pooled: {"chart_no_indexed_images": 473, "detail_error": 5, "discovery_error": 1, "eligible": 600, "image_or_tag_not_found_404": 79, "non_container_or_invalid_manifest": 1, "non_docker_registry": 593, "private_or_auth_gated": 47, "unparseable_ref": 1}.
- Non-Docker registries: {"8gears.container-registry.com": 1, "acrmapfredevops.azurecr.io": 1, "apecloud-registry.cn-zhangjiakou.cr.aliyuncs.com": 1, "artifactory.cloud.statcan.ca": 2, "artifactory.dyn.ntnxdpro.com": 3, "artifacts.plane.so": 1, "cgr.dev": 3, "code.forgejo.org": 1, "codeberg.org": 2, "container-registry.oracle.com": 2, "containers.instana.io": 1, "containers.promitor.io": 2, "cr.fluentbit.io": 1, "cr.l5d.io": 1, "cr.siemens.com": 1, "cr.yandex": 1, "cx-harbor.btech.id": 1, "dcr.deniz.denizbank.com": 2, "dkr.fraq.io": 1, "docker-registry.wikimedia.org": 3, "docker.dragonflydb.io": 1, "docker.elastic.co": 11, "docker.gitea.com": 1, "docker.osgeo.org": 1, "docker.redpanda.com": 2, "docker.stirlingpdf.com": 1, "europe-west3-docker.pkg.dev": 1, "europe-west6-docker.pkg.dev": 1, "factory.talos.dev": 1, "gcr.io": 15, "ghcr.io": 297, "gitlab.assist-iot.eu:5050": 1, "gitlab.desy.de:5555": 1, "gitlab.example.com": 1, "harbor.docker-service.de": 2, "harbor.ntppool.org": 1, "icr.io": 5, "infracreate-registry.cn-zhangjiakou.cr.aliyuncs.com": 1, "jugit-registry.fz-juelich.de": 1, "k8s.gcr.io": 4, "k8scc01covidacr.azurecr.io": 1, "litmuschaos.docker.scarf.sh": 1, "lscr.io": 2, "marketplace.azurecr.io": 6, "mcr.microsoft.com": 1, "mirror.gcr.io": 2, "nvcr.io": 1, "oci.stackable.tech": 8, "ocr.sh": 2, "public.ecr.aws": 16, "quay.io": 102, "reg.kyverno.io": 1, "registry.access.redhat.com": 1, "registry.aliyuncs.com": 1, "registry.cloud.soda.io": 1, "registry.cn-beijing.aliyuncs.com": 3, "registry.cn-hangzhou.aliyuncs.com": 4, "registry.cn-shanghai.aliyuncs.com": 3, "registry.datadoghq.com": 2, "registry.gitlab.com": 7, "registry.hub.docker.com": 2, "registry.invalid": 1, "registry.k8s.io": 27, "registry.opsmill.io": 1, "registry.outcold.solutions": 2, "registry.redhat.io": 2, "registry.upwind.io": 2, "share.ankra.cloud": 2, "us-central1-docker.pkg.dev": 1, "us-docker.pkg.dev": 4, "us.gcr.io": 1, "vcr.vngcloud.vn": 1, "xpkg.crossplane.io": 2}.
- Track B: mutable tag 582/600
  eligible; digest-pinned 18;
  chart-signed 105 eligible
  (chart .prov does not sign the image).
- Discovery channels: {"crypto_evidence_artifacts": {"att_tag:sig=False,signed_att=True": 15, "referrers:sig=False,signed_att=True": 4, "referrers:sig=True,signed_att=False": 33, "referrers:sig=True,signed_att=True": 2, "referrers_tag:sig=False,signed_att=True": 1, "referrers_tag:sig=True,signed_att=False": 20, "sig_tag:sig=True,signed_att=False": 37}, "eligible_charts": 600, "has_signature_k": 35, "has_signed_attestation_k": 20, "has_unsigned_attestation_k": 103, "referrer_artifact_types": {"None": 1, "application/vnd.cncf.notary.signature": 39, "application/vnd.cyclonedx+json": 1, "application/vnd.dev.sigstore.bundle.v0.3+json": 44, "application/vnd.docker.attestation.manifest.v1+json": 111}, "referrers_descriptor_counts": {"referrers:200:desc=0": 917, "referrers:200:desc=1": 123, "referrers:200:desc=15": 1, "referrers:200:desc=2": 10, "referrers:200:desc=3": 3, "referrers:200:desc=4": 2, "referrers_tag:200:desc=1": 21, "referrers_tag:404:desc=0": 1035}, "signed_attestation_only_k": 3, "signed_channel_combinations": {"att_tag+referrers": 1, "att_tag+referrers+referrers_tag+sig_tag": 9, "att_tag+referrers_tag+sig_tag": 1, "att_tag+sig_tag": 4, "referrers": 12, "referrers+referrers_tag": 2, "referrers+sig_tag": 1, "sig_tag": 8}, "status_counts": {"att_tag:200": 15, "att_tag:404": 1041, "referrers:200": 1056, "referrers_tag:200": 21, "referrers_tag:404": 1035, "sig_tag:200": 37, "sig_tag:404": 1019}}
Signed split: signed 35 + signed_attestation_only 3 (38+1 before R1 correction).
Manski all-chart denominator: full frame, all non-eligible unknown.
Audits: pilot20 20/20, pooled80
  80/80, excluded
  32/32 (non-blind, script-assisted extraction
  disclosed; each case verified against raw original; full
  per-case notes in AUDIT_EVIDENCE.md).
- Scope: Docker Hub primary images only (ghcr/quay manifest endpoints
  unreachable from collection VM, disclosed pre-freeze); structural
  signature existence only, no trust-root/Rekor verification;
  chart-equal-weight, not dependent-repo-weighted exposure.
- P113 disclosure: predecessor pilot n=640 failed gate 1 only
  (eligible 237 < 240); P113R same thresholds, fresh seeds, live
  re-fetch. P113 overlap in pooled sample:
  250 units
  (76 eligible);
  overlap-excluded Track A HT
  96.7%.
- Main-only Track A HT 96.0%
  CI [93.1, 98.8].

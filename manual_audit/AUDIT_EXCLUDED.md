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

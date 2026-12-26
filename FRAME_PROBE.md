# P113 Artifact Hub frame probe

Probed 2026-12-26 ~05:16–06:05 GMT, read-only static HTTP from this VM, Python stdlib only,
≤~1.8 req/s (0.55 s spacing), response bodies capped (AH detail 1.5 MB, manifests 1 MB, docs 0.6–1.5 MB).
No layers/blobs fetched, nothing executed from samples. Raw summaries + scripts:
`data/probe/` (`ah_*.json`, `registry_*.json`, `edge_cases.json`, `openapi.yaml`, `probe_lib.py`,
`ah_sample2.py`/`ah_details_resume.py`, `registry_probe*.py`).

## Headline numbers

| Quantity | Value |
|---|---|
| Frame: kind=0 Helm, non-deprecated | **19,466** (`Pagination-Total-Count`, also facets Kind total) |
| kind=0 incl. deprecated (`deprecated=true` = include) | 19,909 (⇒ ~443 deprecated; omitted param = `false`, OpenAPI default) |
| p_img (chart detail exposes ≥1 `containers_images[]`), rank-stratified weighted | **0.81** (approx. 95% CI 0.67–0.95, n=60; see caveat) |
| Estimated charts with images | ~15,700 of 19,466 |
| Images per chart (weighted mean) | 1.25 ⇒ ~24,400 image refs frame-wide (sample: 92 refs / 60 charts) |
| Search enumeration cost | 325 pages at limit=60; +19,466 detail calls for full census ≈ 2.75 h at 2 req/s |
| Registry mix of image refs (weighted share) | docker.io ~76% (56% implicit + 20% explicit), ghcr.io ~12%, quay.io ~3.5%, rest ~8% |
| Ref formats (92 sampled refs) | 88 tag-only, 2 tag+digest, 2 bare (no tag/digest) |

## Artifact Hub API

Docs: `GET https://artifacthub.io/docs/api/` is a Swagger UI shell loading
`https://artifacthub.io/docs/api/openapi.yaml` (200, 194,041 B, saved). Relevant endpoints (base `https://artifacthub.io/api/v1`):

- Search: `GET /packages/search?kind=0&deprecated=false&sort=stars&limit=60&offset=N&facets=false`
  - `kind=0` = Helm charts; `sort` ∈ {relevance, stars, last_updated}; `deprecated` default false.
  - `limit` default 20, **max 60**: limit=60 → 200 (54,193 B for top page); limit=61 and 100 → 400
    `{"message":"invalid input: invalid limit (0 < l <= 60)"}`.
  - Total is **only in the `Pagination-Total-Count` response header** (body is just `{"packages":[...]}`,
    plus `facets` if `facets=true`). Offset ≥ total → 200 `{"packages":[]}` (tested offset=19466, 999999).
  - No rate-limit headers observed on any AH response; OpenAPI documents a 429 response for detail/search.
  - Search summary fields (observed): `package_id, name, normalized_name, stars, version, app_version,
    deprecated, signed, signatures, security_report_summary, all_containers_images_whitelisted,
    production_organizations_count, category(_display_name), license, official, has_values_schema, ts,
    description, logo_image_id, repository{...name,url,kind,...}`.
    **Search does NOT include `containers_images`** — images require the detail call per chart.
    (`signed`/`signatures:["prov"]` in search = Helm chart provenance, not image cosign.)
- Detail: `GET /packages/helm/{repoName}/{packageName}` → 200 for all 60 sampled; unknown repo/chart → 404 `{"message":""}`.
  Detail body size: min 1,152 B, median 11,814 B, max 241,284 B (readme/values embedded — cap reads).
  Extra fields vs search include `containers_images, available_versions, digest, readme, data, crds,
  maintainers, links, keywords, stats, security_report_created_at, sign_key, prerelease, cncf`.
  `containers_images[]` entries are `{image, name, whitelisted}` (OpenAPI: `image` required).
  **Key is absent (not empty list) when a chart has no images**: present in 51/60 details, exactly the 51 with ≥1 image.
- `GET /api/v1/packages/stats` → 200 `{"packages":23292,"releases":540811}` (all kinds; not the frame).

### Star distribution (sort=stars, limit=1 spot checks, all 200, total 19,466)

| Rank | 1 | 10 | 50 | 100 | 200 | 500 | 600 | 800 | 1,000 | 1,500 | 2,000 | 2,500 | 3,500 | 4,000 | 4,500 | 5,000 | 19,466 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| Stars | 1,238 | 332 | 103 | 54 | 25 | 8 | 6 | 4 | 3 | 2 | 1 | 1 | 1 | 1 | 0 | 0 | 0 |

Top chart: prometheus-community/kube-prometheus-stack (1,238). Stars ≥1 ends somewhere in ranks ~4,000–4,500,
so ~77–80% of the frame is zero-star; star strata must be **rank-based**, not star-value-based, below the top ~1,000.
Feasible strata (used here): **top ranks 1–1,000 (stars ≥~3), mid 1,001–4,500 (stars ~0–3), tail 4,501–19,466 (stars 0)**.
Exact ≥1-star boundary was not binary-searched; do not quote 4,500 as a star threshold.

### Sample: 60 charts, systematic within rank strata, detail per chart

20 per stratum at evenly spaced ranks (search limit=1 at each offset, then detail). All 60 details 200.

| Stratum | N_h | Sample stars | With images | p_img | Images (mean/chart) |
|---|---|---|---|---|---|
| Top 1–1,000 | 1,000 | 3–198 | 19/20 | 0.95 | 44 (2.2) |
| Mid 1,001–4,500 | 3,500 | 0–3 | 16/20 | 0.80 | 24 (1.2) |
| Tail 4,501–19,466 | 14,966 | 0 | 16/20 | 0.80 | 24 (1.2) |

Weighted p_img = Σ(N_h/N·p_h) = **0.808**; unweighted 51/60 = 0.85 (top-heavy, don't use).
Approx. SE 0.073 (stratified, systematic treated as random) ⇒ 95% CI ~0.67–0.95: the tail stratum is 77% of
the frame but only n=20, so a real estimate needs a much larger tail sample (or full detail census, 2.7 h at 2 req/s).
No-image charts (9): microsoft/spark (top), lacework-agent, microfunctions/cert-manager, htnn-controller,
op-charts/op-node (mid), synatainer, mintel/basic-config, jenkins-x/jx-app-gloo, openshift/redhat-rhem (tail) —
library/operator-style charts plausibly template images in ways AH doesn't extract; treat p_img as
"AH-exposed images", not "chart uses no image".

Registry distribution of the 92 sampled refs (unweighted count / weighted share):
docker.io implicit (`apache/airflow:3.2.2`) 47 / 56.5%; `docker.io/...` explicit 18 / 20.1%;
ghcr.io 12 / 12.1%; quay.io 7 / 3.5%; dolphinscheduler.docker.scarf.sh 5 / 1.0%; public.ecr.aws 1;
oneharbor.azurecr.io 1; gcr.io 1 (weighted 3.1% is a single tail chart — noise); registry.k8s.io 0 in sample.
Implication: collection is overwhelmingly a **docker.io problem** (~3/4 of refs), then ghcr.io.

## Registry manifest access (anonymous)

Manifest `Accept` used throughout:
`application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.docker.distribution.manifest.v2+json`;
referrers `Accept: application/vnd.oci.image.index.v1+json`. Digest from `Docker-Content-Digest` header.
(Note: this VM's log scrubber rewrites `realm=` in saved headers to `<redacted>`; realms below are the literal URLs returned.)

| Registry | `GET /v2/` | WWW-Authenticate (401) | Anonymous token | Manifest with token |
|---|---|---|---|---|
| registry-1.docker.io | 401, `x-ratelimit-limit: 1500;w=60`, remaining 1499 | `Bearer realm="https://auth.docker.io/token",service="registry.docker.io"` (+scope on repo paths) | **Failed from this VM**: `auth.docker.io/token?...` → IncompleteRead/RemoteDisconnected (4 tries, encoded + unencoded scope) | Not reached (unauth manifest 401 fast) |
| ghcr.io | 401 | `Bearer realm="https://ghcr.io/token",service="ghcr.io",scope="repository:user/image:pull"` | 200, `{token}` only (73 B) | **Timeout** 20 s and 60 s, GET and HEAD |
| quay.io | 401 | `Bearer realm="https://quay.io/v2/auth",service="quay.io"` | 200 (822 B) | **Timeout** 20 s |
| gcr.io | 401 | `Bearer realm="https://gcr.io/v2/token",service=gcr.io` (service unquoted) | 200 (291 B), even with empty service | **Timeout** 20 s |
| cgr.dev (chainguard, extra) | 401 | `Bearer realm="https://cgr.dev/token",service="cgr.dev"` | 200 (1,853 B) | **Timeout** 20 s |
| registry.k8s.io | 401 | `Bearer realm="https://registry.k8s.io/token",service="registry.k8s.io"` | Not needed | **200 anonymous** (redirects to `*.docker.pkg.dev/v2/k8s-artifacts-prod/images/...?rid=...`) |
| mirror.gcr.io (extra) | 401 | `Bearer realm="https://mirror.gcr.io/v2/token"` | Not needed | **200 anonymous** |
| public.ecr.aws (extra) | 401 | `Bearer realm="https://public.ecr.aws/token/",service="public.ecr.aws",scope="aws"` | Not tried | 401 unauth |

**Critical caveat:** on this VM, every *authorized* manifest request (ghcr/quay/gcr/cgr) hung until timeout,
while unauthenticated 401s, token endpoints (except auth.docker.io), AH, and anonymous k8s/mirror manifests
returned fast; direct (no-proxy) egress is intercepted (TLS wrong-version). This looks like an egress-proxy
interaction with `Authorization: Bearer …` manifest requests, not registry behaviour. The standard recipe —
parse `WWW-Authenticate`, `GET {realm}?service={service}&scope=repository:{repo}:pull`, then
`GET /v2/{repo}/manifests/{ref}` with `Authorization: Bearer {token}` + Accept above — is verified only up to
token issuance here. **Re-verify end-to-end from the actual collection host before designing around docker.io/ghcr.io**,
since they carry ~88% of sampled refs. No rate-limit headers observed except docker.io's 1500/60 s.

### Referrers API + cosign tag fallback (verified where anonymous access worked)

`GET /v2/{repo}/referrers/{digest}`: registry.k8s.io, mirror.gcr.io, gcr.io → 200 empty OCI index
(`manifests: null`/0 entries), **including for images that do have a cosign `.sig` tag** — referrers alone
misses cosign signatures; the `sha256-<hex>.sig` / `.att` tag fallback is essential.
quay.io dummy-digest referrers (unauth) → 400 `MANIFEST_INVALID`; ghcr.io/docker.io → 401 (auth first, support untested).

| Image (tag) | Index digest (short) | `.sig` tag | `.att` tag | Referrers |
|---|---|---|---|---|
| registry.k8s.io/pause:3.10 | ee6521f2… | **200** OCI manifest, 1 layer | 404 | 200, 0 |
| registry.k8s.io/ingress-nginx/controller:v1.10.1 | e24f39d3… | **200** OCI manifest | 404 | 200, 0 |
| registry.k8s.io/kube-apiserver:v1.30.0 | 6b8e197b… | 404 | 404 | 200, 0 |
| mirror.gcr.io/library/alpine:latest | deacde40… | 404 | 404 | 200, 0 |

Signed target is the **index/manifest-list digest**: pause's first child manifest digest had `.sig` 404 and
empty referrers while the index `.sig` was 200. Check `.sig` on the index digest first; child-digest checks
multiply requests. `.att` was 404 in all four cases (attestations absent or stored elsewhere).
sigstore/cosign (docker.io + ghcr.io), bitnami/kubectl, chainguard/static (cgr.dev), distroless/static (gcr.io),
coreos/etcd (quay.io), library/alpine + library/nginx (docker.io) could **not** be verified either way from
this VM due to the authorized-manifest hang / auth.docker.io failure above — do not cite them as signed/unsigned from this probe.

## Design implications

1. Frame enumeration is cheap and exact: 325 search pages (limit=60, sort=stars or relevance — use a stable
   snapshot order and record `Pagination-Total-Count` per page; frame drifts as charts are added).
2. `containers_images` costs one detail call per chart; full census ~19.5k calls ≈ 2.7 h at 2 req/s, median
   12 KB/response. Sampling must overweight the tail (77% of frame, p_img ~0.80, stars all 0).
3. Expect ~81% of charts to expose ≥1 image, ~1.25 refs/chart, ~76% docker.io + ~12% ghcr.io; normalize
   implicit docker.io refs (`name[:tag]` → `docker.io/library/name`, `user/name` → `docker.io/user/name`)
   and bare refs (implicit `:latest`).
4. Signature detection: referrers API is not sufficient (empty even when signed); probe
   `sha256-<index-digest-hex>.sig` (and `.att`) tags. Budget 2 extra manifest calls per unique image digest.
5. Blocker to resolve first: authorized manifest access to docker.io/ghcr.io/quay.io/gcr.io from the
   collection environment (this VM: token OK except docker.io auth host unreachable; authorized manifests hang).

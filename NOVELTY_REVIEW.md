# P113R note

Prior-art full-text review carried over from P113 (same question, same
conjunction); read date 2026-12-26 for all sources. P113R changes only
sample size/seeds, not the claim. Original review follows.

---

# P113 OciAttestVerifyGap — Prior-Art Full-Text Novelty Review

Read date for every source below: **2026-12-26**. Full texts were read, not
snippets: MobiWac 2026 PDF via text extraction of the complete paper
(direct `curl` to mswimconf.com returned empty reply; the full 1,273-line
extracted text was read end-to-end), Minna et al. PMC HTML full text,
Chen et al. arXiv PDF full text (127,419 chars extracted), Docker Learn
guide full HTML, Harbor issue via GitHub API JSON (full body), plus
Sigstore/cosign and zizmor documentation pages, and the synonymous-classic
search results opened/read as noted. No browser login was used.

## What P113 claims to measure (the yardstick used throughout)

1. **Frame:** Artifact Hub Helm charts (a chart catalogue frame, not a
   hand-picked project list and not a registry census).
2. **Unit:** the chart's **primary image** (chart → image resolution is part
   of the measurement).
3. **A1 trap:** image carries a BuildKit **unsigned attestation-manifest**
   inside its OCI index (`unknown/unknown`,
   `vnd.docker.reference.type: attestation-manifest`) but **no verifiable
   signature** — looks attested, verifies as nothing.
4. **A2:** **no signature and no attestation** at all.
5. **Discovery completeness:** OCI referrers API **plus** legacy
   `.sig`/`.att` digest-tag fallback (so "unsigned" is not an artefact of
   checking only one storage model).
6. **Estimation:** stratified sampling with Horvitz–Thompson (HT) weighting
   back to the Artifact Hub frame, with uncertainty.
7. **Deliverable:** a preflight CLI an operator runs before install.

Novelty must be judged against that conjunction. Any single ingredient
(signing prevalence, attestation prevalence, "neither" rate, Helm-chart
mining, Artifact Hub mining, cosign verification tooling) already exists.

---

## 1. Nearest neighbour — Company & Compastié, MobiWac 2026 ⚠️

- **Citation:** David Company, Maxime Compastié (i2CAT Foundation),
  "Supply Chain Security Assessment of Container Images in Automated
  5G/6G Deployments", MobiWac 2026 proceedings, pp. 51–…,
  ISBN 979-8-3195-0167-7/26, ©2026 IEEE.
  URL: https://mswimconf.com/2026/proceedings/mobiwac/0051_1189090.pdf
  Companion dataset: Zenodo https://zenodo.org/records/22112421 (Aug 2026).
  No DOI printed in the PDF text extracted.
- **Frame / n:** Curated corpus, **23 OSS projects, 105 images**, chosen by
  six inclusion criteria to fill seven functional layers of a 5G/6G
  cloud-native stack (GitOps/CD, NFV orchestration, core NFs, RAN/RIC,
  edge/MEC, CN networking, zero-trust/PKI). Registries: Docker Hub, Quay.io,
  GHCR. Pinned semver tags, publicly pullable, developer-published only;
  O-RAN SC and TeraFlowSDN explicitly excluded. Per-project image counts
  1–12, per-category 8–35.
- **Method:** STELA-6G prototype, four dimensions scored [0,1] and
  equal-weighted: source hygiene (OpenSSF Scorecard v5.0.0), build
  provenance (slsa-verifier v2.7.0 / cosign v3.0.5 verification of SLSA
  provenance against a pre-configured root of trust), dependency exposure
  (Syft v1.44.0 SBOM + Grype v0.112.0, EPSS/KEV-weighted), artifact signing
  (cosign/Sigstore signature present **and verified** against trusted
  identity). Unmeasurable dimension → excluded and weights renormalised;
  measurable-but-absent → 0. Mean 3–4 min/image, sequential, JSON output.
  Robustness check: category means recomputed weighting projects equally.
- **Headline numbers:** corpus means source 0.603, **build 0.105**,
  deps 0.791, **artifact signing 0.305**, composite 0.451.
  **Provenance: 11/105 (10.5%)** — concentrated in Flux 6/6, Argo CD 1/1,
  Argo Rollouts 1/1, KubeEdge 3/4. **Signed: 32/105 (30.5%)** — GitOps 8/8,
  zero-trust/PKI 16/18. **Neither signature nor provenance attestation:
  70/105 (66.7%)** — stated in §V-B and repeated as the striking figure in
  the conclusion. Patterns: P1 signing-without-provenance 26 images /
  7 projects (Istio 5/5, Cilium 4/5); **P2 provenance-or-SBOM-without-
  signing** (KubeEdge: SLSA L3 provenance on 3/4, zero signatures);
  P3 inconsistent intra-project coverage (4 projects, e.g. Nephio 4/5);
  P4 source hygiene uncorrelated with artifact controls (r≈0.32/0.36;
  SD-Core source 0.82–0.95, build/artifact 0). GitOps composite 0.910 vs
  RAN/RIC 0.139. Authors' own limitation T1: curated selection, small
  uneven categories, "indicative rather than definitive".
- **What they did NOT measure vs P113:**
  - No Artifact Hub / Helm chart frame; no chart→primary-image resolution.
    Their unit is a hand-selected component image of a named 5G/6G project.
  - **No A1 trap as defined.** Their build dimension counts only
    *verifiable, signed* SLSA provenance (slsa-verifier/cosign against a
    root of trust). An unsigned BuildKit attestation-manifest sitting in
    the index would score build = 0 and be indistinguishable in their data
    from A2 (nothing at all). They never enumerate index children,
    `unknown/unknown` entries, or `vnd.docker.reference.*` annotations,
    so they cannot say how much of their 70/105 is "looks attested but
    unsigned" vs "bare". P2 (KubeEdge) is the closest analogue but it is
    *signed* SLSA provenance without an image signature — the opposite
    failure mode from A1's *unsigned* attestation.
  - Their A2-equivalent (70/105 neither) is real and prior — P113 cannot
    claim first measurement of the no-sig-no-att rate. But it is a raw
    count over a curated corpus: no sampling frame, no inclusion
    probabilities, no HT weighting, no confidence interval, no
    generalisation beyond the 23 projects (they say so themselves).
  - Discovery: cosign verification against configured identities; the
    paper does not describe a referrers-API + `.sig`/`.att` tag-fallback
    completeness protocol, nor Notation/GitHub-attestation storage, nor
    what a 404 from the referrers endpoint means. A signature stored only
    under a legacy tag on a registry without referrers support is a
    plausible false-negative channel they do not audit.
  - Deliverable is a 5G/6G admission-scoring prototype (STELA-6G FastAPI),
    not a Helm-operator preflight CLI; no chart-level verdict.
- **Risk to P113: HIGH, and it is the binding constraint.** A reviewer who
  knows this paper will say: "signing 30.5%, provenance 10.5%, neither
  66.7%, signing-without-provenance and provenance-without-signing
  patterns — already published in 2026, with a tool." P113 survives only
  if its contribution is framed as (a) a different, operator-facing frame
  (Artifact Hub charts → primary image), (b) the A1/A2 decomposition of
  the "neither" bucket that MobiWac cannot produce, (c) discovery
  completeness across storage models, and (d) design-based HT estimation
  to a defined population. If A1 turns out rare in the pilot, P113
  collapses into a replication of MobiWac's headline on a new frame and
  must be sold as exactly that (frame generalisation + estimation rigour),
  not as a new phenomenon.

## 2. Minna, Massacci & Tuma — Artifact Hub Helm misconfigurations (2025)

- **Citation:** Francesco Minna, Fabio Massacci, Katja Tuma, "Analyzing
  and mitigating (with LLMs) the security misconfigurations of Helm charts
  from Artifact Hub", *Empirical Software Engineering* 30(5):132,
  4 Jul 2025. DOI 10.1007/s10664-025-10688-0; PMCID PMC12227474;
  PMID 40621059. URL: https://pmc.ncbi.nlm.nih.gov/articles/PMC12227474/
- **Frame / n:** Artifact Hub, latest version of all listed charts via the
  `/helm-exported` API: **8,965 charts → 8,960 after dedup → 5,138 whose
  `helm template` rendered** without manual setup (3,822 failed, e.g.
  required values / missing operators). Smaller semicolon-count-based
  subsample for extra LLMs; manual validation subset.
- **Method:** Checkov / Datree / KICS / Kubelinter / Kubeaudit / Terrascan
  default policies on rendered YAML; LLM (GPT/Gemini-class) refactoring to
  remove each misconfiguration; re-analysis; manual false-positive check.
- **Headline numbers:** at least one misconfiguration in most charts;
  tools disagree substantially (unique policies per tool); top
  misconfigurations are environment-dependent (namespace limits, network
  policies) or AppArmor/Seccomp profiles; LLMs differ significantly,
  snippet input insufficient vs full resources, fixes sometimes delete
  unrelated config.
- **What they did NOT measure vs P113:** everything about images.
  Full-text search: "cosign" 0, "Sigstore" 0, "signature" 0,
  "attestation" 0. No primary-image resolution, no registry queries, no
  A1/A2, no referrers/fallback, no HT (census-then-render-filter, with
  the 3,822 render failures dropped — a selection effect P113 should
  note and avoid repeating silently), no preflight CLI (LLM mitigation
  pipeline instead). Their value to P113 is frame precedent: Artifact Hub
  mining at ~9k-chart scale is published and feasible, and their
  render-failure attrition is a warning for any chart→image extraction
  step. They do not anticipate P113's measurement at all.

## 3. Chen, Lin, Adams & Hassan — Helm chart vulnerabilities (2023)

- **Citation:** Yihao Chen, Jiahuei Lin, Bram Adams, Ahmed E. Hassan,
  "Why Not Mitigate Vulnerabilities in Helm Charts?", arXiv:2312.15350v1
  [cs.CR], 23 Dec 2023. DOI 10.48550/arXiv.2312.15350.
  URL: https://arxiv.org/abs/2312.15350
- **Frame / n:** **11,035 Helm charts affected by 10,982 fixable
  vulnerabilities** (mixed-methods; charts published/shared via Artifact
  Hub discussed as the distribution channel).
- **Method:** vulnerability prevalence/severity, chart complexity
  correlates, official vs unofficial chart comparison, grounded-theory
  coding of mitigation strategies from commits/issues/PRs/discussions.
- **Headline numbers:** fixable vulns at median high severity, easily
  exploitable; complexity correlates with vuln count; official charts do
  **not** contain fewer vulns than unofficial; 11 mitigation strategies in
  3 categories (6 ad-hoc, 2 automated, 3 informative); automation use low
  (false positives); shared-responsibility model proposed.
- **What they did NOT measure vs P113:** no signature/attestation
  measurement of charts or their images, no primary-image unit, no
  A1/A2, no referrers/fallback discovery, no HT estimation to a frame
  (affected-chart corpus), no preflight tool. Closest overlap is the
  Helm-chart-as-attack-surface motivation and the official/unofficial
  stratification idea, which P113 can cite as precedent for stratifying
  (e.g. by publisher type) but which does not touch verifiability.

## 4. Docker Learn — "Prove where your container image came from" (2026)

- **Citation:** Michael Irwin, Docker Learn guide, published 15 Oct 2026,
  verified 16 Oct 2026. URL:
  https://docs.docker.com/learn/content/prove-where-your-image-came-from/
- **Frame / n:** none — a simulated-terminal tutorial on one synthetic
  image (`myorg/my-app:1.0`, Docker Hardened Image base). n = 1 worked
  example, by design.
- **Method/content:** digest vs tag; `cosign generate-key-pair`,
  `cosign sign --key` by digest, `cosign verify --key`, `cosign tree`
  showing the signature as an **OCI referrer** (Cosign 3; triangulate
  deprecated since 3.0.5); tag-overwrite makes verification fail
  ("no signatures found"); `cosign attest`/`verify-attestation` with a
  signed OpenVEX predicate; admission rejection. Notably, its own
  `imagetools inspect` output shows the BuildKit attestation-manifest as
  a `platform: unknown/unknown` index child with
  `vnd.docker.reference.type: attestation-manifest` — presented as normal
  plumbing, with no discussion that this attestation is **unsigned** and
  that its presence does not make `cosign verify` pass.
- **What it did NOT measure vs P113:** no prevalence anything; no Artifact
  Hub, no primary image, no A1/A2 rates, no fallback discovery, no HT.
  Its significance is (a) vendor-canonical confirmation of the referrer
  storage model P113 must query, and (b) evidence for the A1 trap's
  plausibility: even Docker's own teaching material displays the unsigned
  attestation-manifest next to the signed referrer without flagging the
  difference in verifiability. Cite as motivation, not prior art against
  novelty.

## 5. Harbor issue #22848 — BuildKit attestation manifests as unknown/unknown

- **Citation:** Vad1mo, "BuildKit attestation manifests shown as
  unknown/unknown in multi-arch artifact list", goharbor/harbor issue
  #22848, opened 13 Feb 2026, still open at read date, labels
  kind/requirement, needs/design, target/2.17.0.
  URL: https://github.com/goharbor/harbor/issues/22848
- **Frame / n:** none — a registry-UI bug/feature report with one worked
  example (2 platform images + 2 attestation manifests of 2.49 KiB shown
  as 4 artifact rows).
- **Content:** BuildKit provenance/SBOM attestations live inside the OCI
  index as `unknown/unknown` entries linked by
  `vnd.docker.reference.digest`, per the BuildKit attestation-storage
  spec; they appear regardless of `oci-artifact=true` because BuildKit
  intentionally keeps attestations in the index (docker/buildx#3047).
  Proposed fix: treat them as accessories of the platform image, like
  cosign signatures already are in Harbor.
- **What it did NOT measure vs P113:** no prevalence, no signing status,
  no A1/A2, no frame, no estimation, no CLI. Significance: independent,
  dated, public confirmation that the A1 object (in-index unsigned
  attestation-manifest) is real, common enough to confuse registry users,
  and *visually* indistinguishable from a real artifact row — exactly the
  "looks attested" hazard. It also warns P113 that index-child counting
  must exclude attestation manifests from platform-image enumeration.

## 6. Synonymous classics found by search (2024–2026)

Searches run 2026-12-26: "container image signing adoption measurement
Sigstore cosign prevalence study"; "OCI referrers attestation survey
2024 2025 2026 container images signed percentage"; "Helm chart image
signature cosign attestation Artifact Hub measurement study"; plus
title search for the four-registries paper. Junk/SEO survey pages
(johal.in "85% of enterprises…", LinkedIn "CNCF 2026 survey 61% signing")
were discarded as unverifiable — P113 must not cite them.

### 6a. Schorlemmer et al. — Signing in Four Public Software Package Registries (IEEE S&P 2024)

- **Citation:** Taylor R. Schorlemmer, Kelechi G. Kalu, Luke Chigges,
  Kyung Myung Ko, Eman Abu Ishgair, Saurabh Bagchi, Santiago Torres-Arias,
  James C. Davis, IEEE Symposium on Security and Privacy 2024;
  arXiv:2401.14635. Data as of Apr 2024, longitudinal 2015–2023,
  ~475,000 packages.
- **Frame/method/headline:** Maven Central, PyPI, **Docker Hub**, Hugging
  Face quasi-experiment. Docker Hub signing = **Docker Content Trust
  (Notary v1) only**; packages filtered to ≥5 tags. **1.0% of Docker Hub
  tags signed in 2023** (Maven 97.1% under mandate, PyPI 0.2%, HF 0.1%);
  Docker Hub signature quality 100% valid (integrated CLI tooling).
- **Not measured vs P113:** pre-cosign-era mechanism (DCT, since retired);
  no OCI referrers, no `.sig`/`.att`, no attestations, no BuildKit index
  manifests, no A1/A2 decomposition, no Helm/Artifact Hub frame, no
  primary image, census-style registry mining rather than stratified HT
  to a chart frame, no preflight CLI. It is the classic "signing adoption
  is ~1% without a mandate" citation and P113 should position against it
  as the DCT-era baseline — while noting its 1.0% is not comparable to a
  cosign-era A2 rate.

### 6b. Safeguard — Container Image Signing and Provenance in 2026: The Adoption Data (vendor blog, 23 Oct 2026)

- **Citation:** Safeguard Security Team, 23 Oct 2026.
  URL: https://safeguard.sh/resources/blog/container-image-signing-and-provenance-adoption-2026
  (full HTML read).
- **Content/headline:** Docker's 29 Jul 2025 figure that **<0.05% of
  Docker Hub pulls used Docker Content Trust** (pulls, not images);
  Notary v1 shutdown 8 Dec 2026; OCI 1.1 (15 Feb 2024) referrers +
  fallback tag schema; registry referrers-support matrix from vendor docs
  (ECR/ACR/Harbor documented, Docker Hub/GHCR not documented in pages
  read); **three coexisting storage models** — referrers, digest-named
  tags, BuildKit in-index attestation manifests (plus GitHub Artifact
  Attestations as a fourth location); a sample-it-yourself script
  (legacy `.sig` tag + referrers count). Explicit claim: **"No public
  dataset measures what share of images are signed today."**
- **Not measured vs P113:** it measures nothing itself — no frame, no n,
  no A1/A2, no HT, no chart unit; its script is a convenience sampler,
  not a preflight verdict tool. Two-edged for P113: the "no public
  dataset" sentence (Oct 2026) supports the gap claim, but it is a vendor
  blog that apparently missed or discounted MobiWac 2026, so P113 cannot
  lean on it as proof of absence — and a reviewer may quote MobiWac back.
  Its storage-model taxonomy is, however, exactly the discovery-
  completeness checklist P113's referrers+fallback protocol must cover
  (and extend: Notation, GitHub attestations).

### 6c. Tooling/docs layer — cosign/Sigstore docs, zizmor

- Sigstore cosign docs (read 2026-12-26,
  https://docs.sigstore.dev/cosign/signing/signing_with_containers/):
  "Signatures use the OCI 1.1 referrer specification", `cosign tree` for
  discovery. zizmor audit-rules docs (https://docs.zizmor.sh/audits/):
  GitHub Actions static analysis; attestation-adjacent rules concern CI
  permissions/artifacts, not image-signature prevalence. Neither measures
  adoption; both confirm P113's CLI is building on documented primitives,
  not inventing verification. P113's CLI novelty, if any, is the
  chart→primary-image→A1/A2 verdict packaging, not the crypto checks.

### 6d. Search leads noted but not relied on

- A "Markovian Protocol" measurements page lists SM-007 "Docker's
  attestations arrived unsigned" (7,368/7,372 Linux images carry
  attestations, 0/45 sampled signed, Oct 2026, Zenodo DOI). If verified,
  it is A1-phenomenon prior art for Docker's own images specifically —
  P113 should full-text check it before claiming A1 is unmeasured
  anywhere; it does not touch the Artifact Hub frame either way.
- Helm-chart cosign-signing blog posts and per-project verifying-releases
  pages (Smarter, Klio, DeltaLLM, FalkorDB) show individual publishers
  signing charts/images; no prevalence measurement. Artifact Hub's own
  signed-chart annotation (`artifacthub.io/signKey`, `.tgz.prov` PGP for
  HTTP repos) concerns the **chart artifact**, not the primary image —
  P113 must keep that distinction explicit, as conflating chart-signing
  with image-signing is an obvious reviewer attack.

---

## Honest novelty verdict

**Novel as a conjunction; not novel in any single ingredient. Proceed,
with claims fenced as follows.**

Defensible claims:
1. First design-based (stratified, HT-weighted, with uncertainty)
   estimate of signature/attestation verifiability over the **Artifact
   Hub Helm chart frame**, at the **primary-image** unit. No neighbour
   has this frame+unit+estimator combination; Minna/Chen have the frame
   without images, MobiWac/Schorlemmer have images without the frame or
   the estimator.
2. First **A1 vs A2 decomposition** of the unverifiable bucket:
   separating "unsigned BuildKit attestation-manifest present, no
   signature" (looks attested, verifies as nothing) from "nothing at
   all". MobiWac's 70/105 cannot be split this way from its published
   data; Harbor/Docker docs establish the object exists but measure no
   prevalence.
3. **Discovery-completeness protocol** (referrers API + `.sig`/`.att`
   fallback, with 404 semantics) as a measured part of the method, so
   "unsigned" is not a storage-model artefact. Neighbours verify with
   cosign against configured identities and do not audit this channel.
4. Operator preflight CLI delivering a per-chart verdict — packaging
   novelty only, stated as such.

Claims P113 must **not** make:
- "First measurement of container-image signing/attestation adoption" —
  false (Schorlemmer 2024 DCT-era; MobiWac 2026 cosign/SLSA-era).
- "First to find most images carry neither signature nor attestation" —
  false (MobiWac 70/105 = 66.7%, 2026).
- "No public dataset measures signed share" without qualification —
  Safeguard's sentence is vendor-blog-grade and sits awkwardly next to
  MobiWac; cite it only as industry-perception evidence.
- Any comparison of P113's A2 rate to Schorlemmer's 1.0% or Docker's
  <0.05% as if same-mechanism: DCT tags/pulls ≠ cosign-era chart primary
  images.

## Risks, ranked

1. **MobiWac 70/105 (highest).** Same year, same "neither" headline,
   patterns P1/P2 adjacent to A1/A2, plus a tool. Mitigation: cite it
   prominently, differentiate on frame/unit/A1-split/discovery/HT, and
   pre-commit to the fallback framing (frame generalisation + estimation
   rigour) if pilot A1 prevalence is small. Do not let the abstract say
   "we measure signing adoption" unqualified.
2. **A1 may be rare or registry-concentrated** in the Artifact Hub frame
   (BuildKit attestations depend on publisher CI defaults). If A1 ≈ 0,
   the trap is a documented hazard with low prevalence — still a finding,
   but the headline becomes A2-on-a-new-frame. Pilot must estimate A1
   before the design freezes.
3. **Chart→primary-image resolution attrition** (Minna lost 3,822/8,960
   at render). If extraction failures correlate with publisher type, HT
   weights do not fix non-ignorable missingness; report attrition by
   stratum and bound it.
4. **Discovery false negatives** beyond referrers+`.sig`/`.att`:
   Notation signatures, GitHub Artifact Attestations stored off-registry,
   keyless identities P113 cannot enumerate. "No signature found by
   protocol X" must be the literal claim; sensitivity analysis over
   storage models required.
5. **Chart-signing vs image-signing conflation** by readers/reviewers
   (Artifact Hub `signKey`/`.prov`). State the unit in every headline
   number.
6. **Unverified leads** (Markovian SM-007 unsigned-attestation count;
   SEO "CNCF survey" percentages). Verify or drop; never cite the SEO
   numbers.
7. **Temporal drift:** cosign 3 referrer migration and Notary v1 shutdown
   (8 Dec 2026) mean storage-model mix is moving during measurement;
   freeze a measurement window and record per-image discovery path.

## Bottom line

P113 is a legitimate, publishable measurement **if** it is sold as:
Artifact Hub frame + primary-image unit + A1/A2 decomposition +
discovery-complete protocol + HT estimation + preflight CLI. Sold as
"images mostly aren't signed/attested", it is scooped by MobiWac 2026
(70/105) and, for the DCT era, Schorlemmer et al. 2024.

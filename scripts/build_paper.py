#!/usr/bin/env python3
"""Generate paper/main.tex + figure1.png from summary.json, compile
paper/main.pdf FROM the shipped main.tex with pdflatex."""
import json
import os
import subprocess
import sys

ROOT = os.path.join(os.path.dirname(__file__), "..")
S = json.load(open(os.path.join(ROOT, "summary.json")))
P = S["pooled"]
PI = S["pilot"]


def pct(x, d=1):
    return f"{100*x:.{d}f}\\%"


def ci(v):
    return f"[{100*v['ci'][0]:.1f}, {100*v['ci'][1]:.1f}]"


def esc(s):
    return (str(s).replace("\\", r"\textbackslash{}").replace("%", r"\%")
            .replace("_", r"\_").replace("&", r"\&").replace("#", r"\#"))


def figure():
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    labels = ["Track A\n(no crypto sig.)", "A1 trap\n(unsigned BuildKit\nattestation)",
              "A2 bare", "Signed"]
    vals = [P["track_a_ht"], P["a1_ht"], P["a2_ht"], P["signed_ht"]]
    fig, axes = plt.subplots(1, 2, figsize=(7.2, 2.9))
    y = range(len(labels))
    axes[0].barh(list(y), [100 * v["estimate"] for v in vals],
                 xerr=[[100 * (v["estimate"] - v["ci"][0]) for v in vals],
                       [100 * (v["ci"][1] - v["estimate"]) for v in vals]],
                 capsize=3, color=["#b03a2e", "#e67e22", "#7d3c98", "#1e8449"])
    axes[0].set_yticks(list(y), labels, fontsize=7)
    axes[0].invert_yaxis()
    axes[0].set_xlim(0, 105)
    axes[0].set_xlabel("HT % of eligible (95% CI)", fontsize=8)
    axes[0].axvline(25, ls="--", color="gray", lw=1)
    axes[0].text(26, 3.55, "25% gate", fontsize=7, color="gray")
    strata = [P["per_stratum"][str(h)] for h in (1, 2, 3, 4)]
    axes[1].bar(["S1\n1\u2013200", "S2\n201\u20131,500", "S3\n1,501\u20135,000", "S4\n5,001\u2013end"],
                [100 * s["track_a_raw"] for s in strata], color="#2e6da4")
    axes[1].set_ylim(0, 105)
    axes[1].set_ylabel("Track A raw % of eligible", fontsize=8)
    axes[1].tick_params(labelsize=7)
    for i, s in enumerate(strata):
        axes[1].text(i, 100 * s["track_a_raw"] + 2,
                     f"{s['track_a']}/{s['eligible']}", ha="center", fontsize=7)
    fig.tight_layout()
    fig.savefig(os.path.join(ROOT, "paper", "figure1.png"), dpi=200)


def main():
    figure()
    gates = S["gates"]["gates"]
    gates_passed = sum(1 for g in gates if g["pass"])
    buckets = P["buckets"]
    bucket_rows = "\n".join(
        f"{esc(k)} & {v} \\\\" for k, v in sorted(buckets.items(),
                                                  key=lambda kv: -kv[1]))
    strata_rows = "\n".join(
        f"S{h} & {P['per_stratum'][str(h)]['n']} & "
        f"{P['per_stratum'][str(h)]['eligible']} & "
        f"{100*P['per_stratum'][str(h)]['eligible_rate']:.1f}\\% & "
        f"{P['per_stratum'][str(h)]['track_a']}/"
        f"{P['per_stratum'][str(h)]['eligible']} & "
        f"{100*P['per_stratum'][str(h)]['track_a_raw']:.1f}\\% \\\\"
        for h in (1, 2, 3, 4))
    tex = r"""\documentclass[11pt]{article}
\usepackage[margin=1in]{geometry}
\usepackage{graphicx}
\usepackage{booktabs}
\usepackage[hidelinks]{hyperref}
\title{Looks Attested, Verifies as Nothing:\\Unsigned BuildKit Attestations and Missing Signatures\\in Helm Charts' Primary Images (P113R)}
\author{OciAttestVerifyGap measurement}
\date{2026-12-26}
\begin{document}
\maketitle

\begin{abstract}
Strict admission controllers (Kyverno \texttt{verifyImages}, Ratify,
Binary Authorization, \texttt{cosign verify}) reject an image with no
discoverable cryptographic signature artifact, even when the author's
build, push and deploy are all green. We measure how often that
happens for the primary image of public Artifact Hub Helm charts.
From a frozen frame of """ + f"{S['frame_N']:,}" + r""" charts we drew a stratified
pilot (n=""" + f"{PI['n_sampled']}" + r""") and main sample (n=""" + f"{S['main']['n_sampled']}" + r"""),
pooled n=""" + f"{P['n_sampled']:,}" + r""". Among eligible charts (primary image on
Docker Hub, linux manifest; """ + P["raw_counts"]["eligible_of_sampled"] + r""" sampled),
""" + pct(P["track_a_ht"]["estimate"]) + r""" (HT 95\% CI """ + ci(P["track_a_ht"]) + r""";
raw """ + P["raw_counts"]["track_a"] + r""") carry no crypto signature discoverable via
OCI referrers or cosign \texttt{.sig}/\texttt{.att} tags (Track A).
Of eligible charts, """ + pct(P["a1_ht"]["estimate"]) + r""" are the A1 trap: the index
carries an unsigned BuildKit attestation-manifest, so the image looks
attested, yet nothing verifies. A further """ + pct(P["a2_ht"]["estimate"]) + r""" are bare
(A2). Only """ + pct(P["signed_ht"]["estimate"]) + r""" are signed. The headline is
chart-equal-weight (one primary image per chart), not
dependent-repository-weighted exposure. A preflight CLI
(\texttt{oci-attest-audit}) ships with the measurement.
\end{abstract}

\section{Question and scope}
A Helm chart installs green in a permissive cluster. The same chart
fails deterministically the day an operator enables signature-verifying
admission, if its primary image has no signature artifact that
admission tooling can discover. BuildKit makes this worse: by default
it attaches provenance/SBOM attestation-manifests
(\texttt{vnd.docker.reference.type=attestation-manifest},
\texttt{unknown/unknown} platform) inside the image index with no
cryptographic signature at all. An author who checks ``we have
provenance'' reasonably believes admission will pass; it will not.

Scope, disclosed pre-freeze: from the collection VM, Docker Hub,
registry.k8s.io and mirror.gcr.io manifest endpoints respond, while
ghcr.io/quay.io/gcr.io/cgr.dev manifest endpoints hang. The eligible
population is therefore explicitly charts whose primary image registry
is Docker Hub. Non-Docker primaries are an excluded bucket, counted by
registry, with Manski sensitivity bounds for the all-chart estimand;
we make no claim about ghcr/quay signing rates. Signature discovery
is structural existence only (referrers API, referrers tag-schema
fallback \texttt{sha256-<hex>}, and cosign \texttt{.sig}/\texttt{.att}
tags, for both the root and the linux/amd64 child digest; the
referrers API answered 200 for every pooled query and the tag
fallback was probed live for every eligible chart); we do
not verify trust roots, identities or Rekor inclusion, so ``signed''
is an upper bound on admission-passing.

\section{Method}
Frame: Artifact Hub kind=0, non-deprecated charts, stars descending,
frozen 2026-12-26 (N=""" + f"{S['frame_N']:,}" + r""", SHA-256 in
\texttt{summary.json}). Strata by rank S1 1--200, S2 201--1,500,
S3 1,501--5,000, S4 5,001--end. P113R is a replacement for P113,
whose pilot (n=640) failed only the eligible-count gate (237 $<$ 240);
thresholds are unchanged, seeds are fresh, and every unit was
re-fetched live (overlap sensitivity in the repository summary).
Pilot n=""" + f"{PI['n_sampled']}" + r""" (160/267/267/266), main n=""" + f"{S['main']['n_sampled']}" + r"""
(40/267/267/266, disjoint; pooled S1 is a census), pooled
n=""" + f"{P['n_sampled']:,}" + r""". Per chart: Artifact Hub detail, primary image =
\texttt{containers\_images[0]} verbatim, manifest fetch (no layers,
no sample code executed), eligibility (linux child or image-config
single manifest), then signature discovery. Estimators are
Horvitz--Thompson domain ratios with Taylor linearisation and
stratified finite-population correction over the full sampled set;
leave-one-owner-out retains all rows; Manski bounds treat
error/404/excluded buckets as unknown on the same HT scale.
Pilot gates: """ + f"{gates_passed}/8" + r""" pass (eligible """ + f"{PI['eligible']}" + r""" $\ge$ 240;
errors """ + pct(PI["error_share"]) + r"""; audit 20/20).

\begin{table}[h]
\centering
\begin{tabular}{lr}
\toprule
Bucket (pooled) & Count \\
\midrule
""" + bucket_rows + r"""
\bottomrule
\end{tabular}
\caption{Pooled buckets, n=""" + f"{P['n_sampled']:,}" + r""". Eligible = Docker Hub
primary image with a linux manifest.}
\end{table}

\section{Results}
Track A (no crypto signature) is """ + pct(P["track_a_ht"]["estimate"]) + r"""
HT (CI """ + ci(P["track_a_ht"]) + r"""), raw """ + P["raw_counts"]["track_a"] + r"""
(""" + pct(P["track_a_raw"]) + r"""). A1 (unsigned BuildKit attestation trap) is
""" + pct(P["a1_ht"]["estimate"]) + r""" HT (CI """ + ci(P["a1_ht"]) + r"""), raw
""" + P["raw_counts"]["a1"] + r""", spanning """ + f"{P['a1_publishers']}" + r""" publishers.
A2 (bare) is """ + pct(P["a2_ht"]["estimate"]) + r""" HT, raw """ + P["raw_counts"]["a2"] + r""".
Signed is """ + pct(P["signed_ht"]["estimate"]) + r""" HT, raw """ + P["raw_counts"]["signed"] + r"""
(signed """ + f"{P['signed_k']}" + r""" + signed-attestation-only
""" + f"{P['signed_attestation_only_k']}" + r"""; 38+1 before the R1
correction: bare CycloneDX referrer out, sigstore provenance
bundles into signed-attestation-only).
Signed channel combinations (pooled, of 38): referrers only 12,
sig-tag only 8, att+sig tags 4, all channels 9, other mixes 5.
Discovery queries: referrers API 1,056 (all 200, 917 empty);
referrers-tag fallback 1,056 (21 present, 1,035 absent, no Track A
flips); sig tags 37 present of 1,056; att tags 15 of 1,056.
Unconditional Track A over the whole frame is
""" + pct(P["unconditional_track_a_ht"]["estimate"]) + r""". Recent charts
(updated $\ge$2025-01-01) are """ + pct(P["recent"]["track_a_ht"]["estimate"]) + r"""
Track A HT. Leave-one-owner-out minimum is """ + pct(P["loo"]["min"]) + r"""
(""" + f"{P['loo']['clusters']}" + r""" owner clusters). Manski bounds: errors-only
[""" + f"{100*P['manski_errors_only'][0]:.1f}, {100*P['manski_errors_only'][1]:.1f}" + r"""],
errors+404 [""" + f"{100*P['manski_errors_plus_404'][0]:.1f}, {100*P['manski_errors_plus_404'][1]:.1f}" + r"""],
all-chart sensitivity [""" + f"{100*P['manski_all_chart'][0]:.1f}, {100*P['manski_all_chart'][1]:.1f}" + r"""]
(full-frame denominator, every non-eligible bucket unknown incl.
private/auth-gated, so the lower bound equals the unconditional
share; identification bounds, not confidence intervals). Mutable tags:
""" + f"{P['track_b']['mutable_tag_eligible_k']}/{P['eligible']}" + r""" eligible primaries
are not digest-pinned. Chart-level signing (\texttt{.prov}) does not
sign the image: """ + f"{P['track_b']['chart_signed_eligible_k']}" + r""" eligible charts
are chart-signed, most of them still Track A at the image layer.

\begin{figure}[h]
\centering
\includegraphics[width=\textwidth]{figure1.png}
\caption{Left: HT estimates with 95\% CIs (dashed line at the 25\%
pilot gate for Track A). Right: Track A raw share by popularity
stratum, with k/n labels.}
\end{figure}

\begin{table}[h]
\centering
\begin{tabular}{lrrrrr}
\toprule
Stratum & n & Eligible & Eligible rate & Track A k/n & Track A raw \\
\midrule
""" + strata_rows + r"""
\bottomrule
\end{tabular}
\caption{Strata gradient (pooled). Track A raw share rises from the
most popular stratum to the long tail, while eligibility (Docker Hub
primary) is non-monotonic across strata; signing is rare everywhere.}
\end{table}

\section{Related work and novelty}
David Company and Maxime Compasti\'e (MobiWac 2026) measured 105 curated 5G/6G
images and found 66.7\% with neither signature nor attestation; that
is the binding prior art and we do not claim the first signing-rate
measurement. Francesco Minna, Fabio Massacci and Katja Tuma (2025) mined Artifact Hub charts for
misconfigurations; Yihao Chen, Jiahuei Lin, Bram Adams and Ahmed E. Hassan (2023) mined Helm charts for
vulnerabilities; neither probed referrers/\texttt{.sig}/\texttt{.att}
discovery or the unsigned-attestation trap. Our contribution is the
conjunction: Artifact Hub chart-to-primary-image frame, A1/A2
decomposition, discovery-complete structural check, stratified HT
estimation, and a preflight CLI. Full-text review in
\texttt{NOVELTY\_REVIEW.md}.

\section{Limitations}
Docker Hub scope only (above); the frozen alias list is docker.io / index.docker.io / registry-1.docker.io, so 2 pooled charts naming registry.hub.docker.com count as non-Docker excluded. Structural existence, not verified
trust: a ``signed'' image may still fail admission on identity or
policy. Primary image only; sidecars and init containers are out of
scope. One snapshot in time; tags are mutable, so re-fetching later
can change a chart's class. Chart-equal weighting, not exposure
weighting by dependent repositories or installs.

\section{Deliverable}
\texttt{oci-attest-audit} CLI (image / chart / audit-record modes;
exit 0 signed, 1 Track A, 2 error), shared \texttt{core.py}
classifier, tests, raw artifacts for every sampled chart, manual
audits (pilot 20, pooled eligible 80, excluded audit; non-blind,
script-assisted extraction disclosed, each case verified against
the raw original, full notes in \texttt{AUDIT\_EVIDENCE.md}),
fail-closed \texttt{verify.py}. This PDF was compiled with pdflatex
from the shipped \texttt{paper/main.tex}.

\begin{thebibliography}{9}
\bibitem{mobiwac} David Company, Maxime Compasti\'e, Supply Chain Security
Assessment of Container Images in Automated 5G/6G Deployments,
MobiWac 2026. \url{https://mswimconf.com/2026/proceedings/mobiwac/0051_1189090.pdf} (read 2026-12-26).
\bibitem{minna} Francesco Minna, Fabio Massacci, Katja Tuma,
Analyzing and mitigating (with LLMs) the security misconfigurations
of Helm charts from Artifact Hub, Empirical Software Engineering
30(5):132, 2025, doi:10.1007/s10664-025-10688-0. \url{https://pmc.ncbi.nlm.nih.gov/articles/PMC12227474/} (read 2026-12-26).
\bibitem{chen} Yihao Chen, Jiahuei Lin, Bram Adams, Ahmed E. Hassan,
Why Not Mitigate Vulnerabilities in Helm Charts?, arXiv:2312.15350,
2023, doi:10.48550/arXiv.2312.15350.
\url{https://arxiv.org/abs/2312.15350} (read 2026-12-26).
\bibitem{docker} Docker Learn, Prove where your container image came
from. \url{https://docs.docker.com/learn/content/prove-where-your-image-came-from/} (read 2026-12-26).
\bibitem{harbor} Harbor issue \#22848, BuildKit attestation manifests.
\url{https://github.com/goharbor/harbor/issues/22848} (read 2026-12-26).
\bibitem{ah} Artifact Hub API documentation.
\url{https://artifacthub.io/docs/api/} (read 2026-12-26).
\bibitem{kyverno} Kyverno verifyImages documentation.
\url{https://kyverno.io/docs/writing-policies/verify-images/} (read 2026-12-26).
\bibitem{cosign} Sigstore cosign documentation.
\url{https://docs.sigstore.dev/cosign/system_config/installation/} (read 2026-12-26).
\bibitem{oci} OCI distribution specification, referrers API.
\url{https://github.com/opencontainers/distribution-spec/blob/main/spec.md} (read 2026-12-26).
\end{thebibliography}
\end{document}
"""
    with open(os.path.join(ROOT, "paper", "main.tex"), "w") as f:
        f.write(tex)
    for _ in range(2):
        r = subprocess.run(
            ["pdflatex", "-interaction=nonstopmode", "-halt-on-error",
             "-output-directory", "paper", "paper/main.tex"],
            capture_output=True, text=True, cwd=ROOT)
        if r.returncode != 0:
            print(r.stdout[-4000:])
            raise SystemExit("pdflatex failed")
    print("main.pdf compiled with pdflatex from paper/main.tex")


if __name__ == "__main__":
    main()

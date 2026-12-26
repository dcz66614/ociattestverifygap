#!/usr/bin/env python3
"""Build handoff/final-review-r2/ with exactly 10 flat files:
BRIEF.md SPEC_FREEZE.md summary.json RESULTS_SUMMARY.md
NOVELTY_REVIEW.md RECORDS_DIGEST.md AUDIT_EVIDENCE.md paper.tex
paper.pdf SOURCE_BUNDLE.py (src+scripts+tests+VERIFY_LOG+SHA256SUMS
verbatim)."""
import hashlib
import json
import os
import shutil

ROOT = os.path.join(os.path.dirname(__file__), "..")
OUT = os.path.join(ROOT, "handoff", "final-review-r2")
S = json.load(open(os.path.join(ROOT, "summary.json")))
P, PI = S["pooled"], S["pilot"]


def main():
    os.makedirs(OUT, exist_ok=True)
    for f in os.listdir(OUT):
        os.remove(os.path.join(OUT, f))
    copies = {
        "SPEC_FREEZE.md": "SPEC_FREEZE.md",
        "summary.json": "summary.json",
        "RESULTS_SUMMARY.md": "RESULTS_SUMMARY.md",
        "NOVELTY_REVIEW.md": "NOVELTY_REVIEW.md",
        "RECORDS_DIGEST.md": "RECORDS_DIGEST.md",
        "AUDIT_EVIDENCE.md": "AUDIT_EVIDENCE.md",
        "paper.tex": "paper/main.tex",
        "paper.pdf": "paper/main.pdf",
    }
    for dst, src in copies.items():
        shutil.copyfile(os.path.join(ROOT, src), os.path.join(OUT, dst))
    bundle_parts = ['"""SOURCE_BUNDLE: verbatim source + evidence logs."""\n']
    for rel in ("src/core.py", "src/fetch.py", "src/pipeline.py", "src/cli.py",
                "tests/test_core.py", "scripts/collect.py",
                "scripts/analyze.py", "scripts/audit_dump.py",
                "scripts/build_paper.py", "scripts/build_docs.py",
                "scripts/build_release.py", "scripts/build_handoff.py",
                "scripts/probe_referrers_tag.py",
                "scripts/verify.py"):
        bundle_parts.append(f"\n# ===== {rel} =====\n")
        bundle_parts.append(open(os.path.join(ROOT, rel)).read())
    for rel in ("release/VERIFY_LOG.txt", "release/SHA256SUMS"):
        bundle_parts.append(f"\n# ===== {rel} (verbatim) =====\n# ")
        bundle_parts.append(open(os.path.join(ROOT, rel)).read()
                            .replace("\n", "\n# "))
        bundle_parts.append("\n")
    with open(os.path.join(OUT, "SOURCE_BUNDLE.py"), "w") as f:
        f.write("".join(bundle_parts))
    zpath = os.path.join(ROOT, "release", "oci-attest-verify-gap-p113r.zip")
    zsha = hashlib.sha256(open(zpath, "rb").read()).hexdigest()
    import zipfile
    with zipfile.ZipFile(zpath) as zf:
        members = len(zf.namelist())
    brief = f"""# P113R OciAttestVerifyGap — final review R2 brief

Independent review requested. Read the 10 attached files; say plainly
anything you cannot read. Do not assume the numbers are right:
recompute what you can from summary.json and the source bundle.

Claim: among Artifact Hub Helm charts whose primary image is on
Docker Hub (eligible {P['raw_counts']['eligible_of_sampled']} of pooled
sampled {P['n_sampled']:,}, frame N={S['frame_N']:,}), Track A (no
crypto signature discoverable via OCI referrers or .sig/.att tags)
is {100*P['track_a_ht']['estimate']:.1f}% HT CI
[{100*P['track_a_ht']['ci'][0]:.1f}, {100*P['track_a_ht']['ci'][1]:.1f}],
raw {P['raw_counts']['track_a']}; A1 unsigned-BuildKit-attestation
trap {100*P['a1_ht']['estimate']:.1f}% HT raw {P['raw_counts']['a1']};
A2 {100*P['a2_ht']['estimate']:.1f}% HT raw {P['raw_counts']['a2']};
signed {100*P['signed_ht']['estimate']:.1f}% HT raw
{P['raw_counts']['signed']}. Pilot gates 8/8 (eligible {PI['eligible']});
audits pilot20/pooled80/excluded in AUDIT_EVIDENCE.md.
Zip: {members} members, {os.path.getsize(zpath):,} bytes,
sha256 {zsha} (also in SOURCE_BUNDLE SHA256SUMS verbatim).

R1 REVISE fixes in this round: (1) referrers tag-schema fallback
(sha256-<hex>) probed live for every pooled eligible chart, merged
into raw records; referrers 200/404 distribution and signed channel
combinations in summary.json/RECORDS_DIGEST/paper. (2) audit_dump
dict/str bug fixed, dumps regenerated for frozen selections, audits
disclosed non-blind + script-assisted, full per-case notes in
AUDIT_EVIDENCE.md. (3) all-chart Manski on full-frame denominator
(private 47 etc. unknown; lower = unconditional). (4) bare
SBOM/provenance referrer no longer counts as signed attestation:
percona/psmdb-db reclassified, signed split 35+3 (38+1 before).
(5) citation authors/titles/DOIs corrected, Table 2 caption fixed,
Figure 1 en-dashes, token-cache expiry + repository case
normalisation fixed in shipped CLI. Check especially those, plus
Docker-Hub-only scope, HT/Taylor/FPC, novelty vs MobiWac 2026,
paper/TeX/PDF consistency, CLI exit codes.

End with exactly one literal line:
FINAL_VERDICT: PASS
or FINAL_VERDICT: REVISE
or FINAL_VERDICT: FAIL

请使用谷歌云盘以及任何需要的插件，如果有了的话就算了。
"""
    with open(os.path.join(OUT, "BRIEF.md"), "w") as f:
        f.write(brief)
    files = sorted(os.listdir(OUT))
    print(len(files), files)
    assert len(files) == 10


if __name__ == "__main__":
    main()

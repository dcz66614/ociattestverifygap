"""oci-attest-audit CLI.

Modes:
  image <ref>            live audit of one Docker Hub image ref
  chart <repo>/<name>    live audit of an Artifact Hub chart's primary image
  audit-record <file>    offline reclassification of a recorded raw JSON
Exit: 0 signed (crypto signature artifact discoverable),
      1 Track A (eligible, no crypto signature; A1/A2 in output),
      2 error/excluded (fail closed; bucket in output).
Structural discovery only; no trust-root/Rekor verification.
"""
import argparse
import json
import sys

import pipeline


def _emit(verdict, raw=None, include_raw=False, trap_only=False):
    out = dict(verdict)
    if include_raw and raw is not None:
        out["raw"] = raw
    print(json.dumps(out, indent=1, default=str))
    if verdict["bucket"] == "eligible":
        if trap_only:
            return 1 if verdict.get("class") == "A1" else 0
        return 1 if verdict["track_a"] else 0
    return 2


def main(argv=None):
    p = argparse.ArgumentParser(prog="oci-attest-audit")
    sub = p.add_subparsers(dest="mode", required=True)
    pi = sub.add_parser("image", help="audit one image reference (live)")
    pi.add_argument("ref")
    pi.add_argument("--raw", action="store_true", help="include raw artifacts")
    pi.add_argument("--buildkit-trap-only", action="store_true",
                    help="exit 1 only for A1 trap, 0 for A2/signed")
    pc = sub.add_parser("chart", help="audit Artifact Hub chart repo/name (live)")
    pc.add_argument("chart", help="repository/name")
    pc.add_argument("--raw", action="store_true", help="include raw artifacts")
    pc.add_argument("--buildkit-trap-only", action="store_true",
                    help="exit 1 only for A1 trap, 0 for A2/signed")
    pa = sub.add_parser("audit-record",
                        help="reclassify a recorded raw JSON file (offline)")
    pa.add_argument("file")
    pa.add_argument("--buildkit-trap-only", action="store_true",
                    help="exit 1 only for A1 trap, 0 for A2/signed")
    args = p.parse_args(argv)

    if args.mode == "image":
        raw, verdict = pipeline.audit_image_live(args.ref)
        return _emit(verdict, raw, args.raw, args.buildkit_trap_only)
    if args.mode == "chart":
        if "/" not in args.chart:
            print(json.dumps({"bucket": "error",
                              "reason": "chart must be repository/name"}))
            return 2
        repo, _, name = args.chart.partition("/")
        raw, verdict = pipeline.audit_chart_live(repo, name)
        return _emit(verdict, raw, args.raw, args.buildkit_trap_only)
    # audit-record
    try:
        with open(args.file) as f:
            raw = json.load(f)
    except Exception as e:
        print(json.dumps({"bucket": "parse_error", "reason": str(e)}))
        return 2
    if not isinstance(raw, dict):
        print(json.dumps({"bucket": "parse_error",
                          "reason": "record is not a JSON object"}))
        return 2
    if "detail" in raw or "chart" in raw:
        verdict = pipeline.classify_raw(raw)
    elif "image_ref" in raw:
        verdict = pipeline.classify_image_raw(raw)
    else:
        print(json.dumps({"bucket": "parse_error",
                          "reason": "unrecognised record shape"}))
        return 2
    return _emit(verdict, trap_only=args.buildkit_trap_only)


if __name__ == "__main__":
    sys.exit(main())

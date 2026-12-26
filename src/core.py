"""P113R OciAttestVerifyGap core: pure classification + estimation.

Fail-closed throughout: unparseable refs/manifests/discovery artifacts
raise or classify as error, never as eligible/unsigned. Structural
signature discovery only; no trust-root/Rekor verification (SPEC_FREEZE).
"""
import hashlib
import json
import math
import re
from collections import defaultdict
from datetime import datetime, timezone

DOCKER_ALIASES = {"docker.io", "index.docker.io", "registry-1.docker.io"}
LINUX_ARCHES = {"amd64", "arm64", "arm", "386", "ppc64le", "s390x", "riscv64"}
IMAGE_CONFIG_MEDIA_TYPES = {
    "application/vnd.oci.image.config.v1+json",
    "application/vnd.docker.container.image.v1+json",
    # legacy Docker schema2 configs (mediaType often octet-stream)
    "application/octet-stream",
}
INDEX_MEDIA_TYPES = {
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
}
MANIFEST_MEDIA_TYPES = {
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
}
ERROR_BUCKETS = {
    "rate_limited_or_network_error", "rate_limited_stop", "parse_error",
    "discovery_error", "detail_error",
}
# distribution reference grammar: separators ., _, __, or one-or-more -
_REPO_COMPONENT = re.compile(r"[a-z0-9]+(?:(?:\.|_|__|-+)[a-z0-9]+)*")
_TAG = re.compile(r"[\w][\w.\-]{0,127}")
_DIGEST = re.compile(r"([a-z0-9]+(?:[.+_-][a-z0-9]+)*):([0-9a-fA-F]{32,})")


class ParseError(ValueError):
    """Recorded artifact cannot be parsed; fail closed to error bucket."""


# ---------------------------------------------------------------- image refs
def parse_image_ref(ref):
    """Parse an OCI/Docker image reference.

    Implicit registry = docker.io; docker.io/index.docker.io/
    registry-1.docker.io all normalise to docker.io; a single-component
    Docker Hub name gets the library/ prefix; tag defaults to latest
    (only when no digest pin either). Raises ValueError if unparseable.
    """
    if not isinstance(ref, str) or not ref.strip():
        raise ValueError("empty image ref")
    s = ref.strip()
    if s != ref or any(c.isspace() for c in s) or "://" in s or s.endswith("/"):
        raise ValueError(f"unparseable image ref: {ref!r}")
    digest = None
    if "@" in s:
        s, _, digest = s.partition("@")
        if not s or "@" in digest:
            raise ValueError(f"unparseable image ref: {ref!r}")
        m = _DIGEST.fullmatch(digest)
        if not m:
            raise ValueError(f"unparseable digest in ref: {ref!r}")
        digest = f"{m.group(1)}:{m.group(2).lower()}"
        if m.group(1) == "sha256" and len(m.group(2)) != 64:
            raise ValueError(f"sha256 digest must be 64 hex: {ref!r}")
    tag = None
    last_slash = s.rfind("/")
    last_colon = s.rfind(":")
    if last_colon > last_slash:
        tag = s[last_colon + 1:]
        s = s[:last_colon]
        if not _TAG.fullmatch(tag):
            raise ValueError(f"unparseable tag in ref: {ref!r}")
    parts = s.split("/")
    if any(not p for p in parts):
        raise ValueError(f"unparseable image ref: {ref!r}")
    first = parts[0]
    if len(parts) > 1 and ("." in first or ":" in first or first == "localhost"):
        registry = first.lower()
        repo_parts = parts[1:]
    else:
        registry = "docker.io"
        repo_parts = parts
    registry = registry.lower()
    # Docker/OCI repository names are lowercase; normalise case in the
    # repository (normalized_name) while preserving tag case verbatim.
    repo_parts = [x.lower() for x in repo_parts]
    if registry in DOCKER_ALIASES:
        registry = "docker.io"
    is_docker = registry == "docker.io"
    if is_docker and len(repo_parts) == 1:
        repo_parts = ["library", repo_parts[0]]
    for p in repo_parts:
        if not _REPO_COMPONENT.fullmatch(p):
            raise ValueError(f"unparseable repository component {p!r} in {ref!r}")
    repository = "/".join(repo_parts)
    if tag is None and digest is None:
        tag = "latest"
    return {
        "registry": registry,
        "is_docker_hub": is_docker,
        "repository": repository,
        "namespace": repo_parts[0] if len(repo_parts) > 1 else "",
        "name": repo_parts[-1],
        "tag": tag,
        "digest": digest,
        "pinned": digest is not None,
        "mutable": digest is None,
    }


# ---------------------------------------------------------------- manifests
def _load_json_artifact(obj, what):
    if isinstance(obj, (bytes, bytearray)):
        try:
            obj = json.loads(bytes(obj).decode("utf-8"))
        except Exception as e:
            raise ParseError(f"{what}: invalid JSON: {e}") from e
    elif isinstance(obj, str):
        try:
            obj = json.loads(obj)
        except Exception as e:
            raise ParseError(f"{what}: invalid JSON: {e}") from e
    if not isinstance(obj, dict):
        raise ParseError(f"{what}: not a JSON object")
    return obj


def classify_manifest(manifest):
    """Classify a top-level manifest/index object (or raw bytes/str).

    Returns dict with eligible/kind/has_attestation_manifest/D_arch etc.
    Raises ParseError on structurally broken artifacts (fail closed);
    semantically valid non-container artifacts return eligible=False.
    """
    m = _load_json_artifact(manifest, "manifest")
    media_type = m.get("mediaType")
    if "manifests" in m:
        entries = m["manifests"]
        if not isinstance(entries, list):
            raise ParseError("index manifests is not a list")
        linux_children, attestations, platforms = [], [], []
        for e in entries:
            if not isinstance(e, dict) or not isinstance(e.get("digest"), str) \
                    or not _DIGEST.fullmatch(e["digest"]):
                raise ParseError("index descriptor without valid digest")
            ann = e.get("annotations") or {}
            if not isinstance(ann, dict):
                raise ParseError("index descriptor annotations not an object")
            plat = e.get("platform") or {}
            if not isinstance(plat, dict):
                raise ParseError("index descriptor platform not an object")
            is_att = ann.get("vnd.docker.reference.type") == "attestation-manifest"
            if is_att:
                attestations.append(e)
                continue
            if plat.get("os") == "linux" and plat.get("architecture") in LINUX_ARCHES:
                linux_children.append(e)
                platforms.append(f"linux/{plat['architecture']}")
        if not linux_children:
            return {"eligible": False, "kind": "index",
                    "reason": "no linux platform child",
                    "has_attestation_manifest": bool(attestations),
                    "attestation_count": len(attestations),
                    "linux_platforms": platforms, "D_arch": None,
                    "media_type": media_type}
        amd64 = [e for e in linux_children
                 if (e.get("platform") or {}).get("architecture") == "amd64"]
        d_arch = (amd64[0] if amd64 else linux_children[0])["digest"]
        return {"eligible": True, "kind": "index", "reason": None,
                "has_attestation_manifest": bool(attestations),
                "attestation_count": len(attestations),
                "linux_platforms": platforms, "D_arch": d_arch,
                "media_type": media_type}
    # single manifest
    cfg = m.get("config")
    if not isinstance(cfg, dict):
        return {"eligible": False, "kind": "single",
                "reason": "no config descriptor",
                "has_attestation_manifest": False, "attestation_count": 0,
                "linux_platforms": [], "D_arch": None,
                "media_type": media_type}
    cfg_mt = cfg.get("mediaType")
    if cfg_mt not in IMAGE_CONFIG_MEDIA_TYPES:
        return {"eligible": False, "kind": "single",
                "reason": f"non-image config mediaType: {cfg_mt!r}",
                "has_attestation_manifest": False, "attestation_count": 0,
                "linux_platforms": [], "D_arch": None,
                "media_type": media_type,
                "config_media_type": cfg_mt}
    layers = m.get("layers")
    if not isinstance(layers, list) or any(not isinstance(x, dict) for x in layers):
        raise ParseError("single image manifest without layers list")
    return {"eligible": True, "kind": "single", "reason": None,
            "has_attestation_manifest": False, "attestation_count": 0,
            "linux_platforms": [], "D_arch": None,  # caller sets D_root
            "media_type": media_type, "config_media_type": cfg_mt}


# ---------------------------------------------------------------- discovery
_SIG_MARKERS = ("sigstore", "cosign", "notation", "notary.signature",
                "simplesigning")
_ATT_MARKERS = ("dsse", "in-toto", "intoto")


def _layer_media_types(manifest):
    layers = manifest.get("layers")
    if layers is None:
        return []
    if not isinstance(layers, list) or any(not isinstance(x, dict) for x in layers):
        raise ParseError("discovery manifest layers not a list of objects")
    return [x.get("mediaType") or "" for x in layers]


def classify_discovery_artifact(art):
    """One recorded discovery artifact -> evidence dict.

    art: {kind: sig_tag|att_tag|referrers, target_digest, status,
          manifest: obj/bytes (200 tag manifests), descriptors: [...]}
    Non-200/404 statuses are the caller's error bucket; here status!=200
    simply yields no evidence. Raises ParseError on broken 200 bodies.
    """
    kind = art.get("kind")
    ev = {"kind": kind, "target_digest": art.get("target_digest"),
          "status": art.get("status"), "signature": False,
          "signed_attestation": False, "unsigned_attestation": False,
          "detail": None}
    if art.get("status") != 200:
        return ev
    if kind in ("sig_tag", "att_tag"):
        m = _load_json_artifact(art.get("manifest"), f"{kind} manifest")
        mts = _layer_media_types(m)
        ev["layer_media_types"] = mts
        ann = m.get("annotations") or {}
        layer_ann_keys = []
        for layer in m.get("layers") or []:
            la = layer.get("annotations") or {}
            if isinstance(la, dict):
                layer_ann_keys += list(la.keys())
        if kind == "sig_tag":
            if any(any(mk in mt.lower() for mk in _SIG_MARKERS) for mt in mts) \
                    or "dev.cosignproject.cosign/signature" in ann \
                    or "dev.cosignproject.cosign/signature" in layer_ann_keys:
                ev["signature"] = True
                ev["detail"] = "sig tag with signature layer/annotation"
        else:  # att_tag: DSSE/in-toto layer = signed attestation
            if any(any(mk in mt.lower() for mk in _ATT_MARKERS) for mt in mts):
                ev["signed_attestation"] = True
                ev["detail"] = "att tag with DSSE/in-toto layer"
        return ev
    if kind in ("referrers", "referrers_tag"):
        descs = art.get("descriptors")
        if descs is None:
            body = _load_json_artifact(art.get("manifest"), "referrers index")
            descs = body.get("manifests") or []
        if not isinstance(descs, list) or any(not isinstance(d, dict) for d in descs):
            raise ParseError("referrers descriptors not a list of objects")
        ev["descriptor_artifact_types"] = [d.get("artifactType") for d in descs]
        for d in descs:
            at = (d.get("artifactType") or "").lower()
            ann = d.get("annotations") or {}
            if not isinstance(ann, dict):
                ann = {}
            predicate = str(ann.get("dev.sigstore.bundle.predicateType") or "")
            if "sigstore.bundle" in at:
                # A Sigstore bundle is a DSSE envelope: cosign/sign
                # predicate = signature; any other predicate (SLSA,
                # SPDX, CycloneDX, ...) = signed attestation.
                if predicate.rstrip("/").endswith("cosign/sign/v1"):
                    ev["signature"] = True
                    ev["detail"] = "referrer sigstore bundle, cosign/sign predicate"
                else:
                    ev["signed_attestation"] = True
                    ev["detail"] = (f"referrer sigstore DSSE bundle, "
                                    f"predicateType {predicate or 'unspecified'}")
            elif any(mk in at for mk in ("notation", "notary.signature",
                                         "cosign")):
                ev["signature"] = True
                ev["detail"] = f"referrer signature artifactType {d.get('artifactType')}"
            elif any(mk in at for mk in ("in-toto", "intoto", "slsa",
                                         "spdx", "cyclonedx",
                                         "docker.attestation")):
                # Plain SBOM/provenance referrer with no DSSE/bundle
                # evidence is NOT a cryptographic signature (R1 fix:
                # the sole pooled case was a bare CycloneDX referrer).
                ev["unsigned_attestation"] = True
                if ev["detail"] is None:
                    ev["detail"] = (f"unsigned attestation referrer "
                                    f"artifactType {d.get('artifactType')}")
        return ev
    raise ParseError(f"unknown discovery artifact kind: {kind!r}")


def classify_discovery(artifacts):
    """All discovery artifacts for an image -> crypto-signature verdict."""
    evidence = [classify_discovery_artifact(a) for a in artifacts]
    has_sig = any(e["signature"] for e in evidence)
    has_att = any(e["signed_attestation"] for e in evidence)
    return {
        "has_signature": has_sig,
        "has_signed_attestation": has_att,
        "has_crypto_signature": has_sig or has_att,
        "signed_attestation_only": has_att and not has_sig,
        "has_unsigned_attestation": any(e["unsigned_attestation"]
                                        for e in evidence),
        "evidence": evidence,
    }


def classify_eligible(has_attestation_manifest, discovery):
    """Track A / A1 / A2 / signed class for an eligible image."""
    if discovery["has_crypto_signature"]:
        cls = "signed_attestation_only" if discovery["signed_attestation_only"] \
            else "signed"
        return {"track_a": False, "class": cls}
    cls = "A1" if has_attestation_manifest else "A2"
    return {"track_a": True, "class": cls}


def sha256_digest(raw_bytes):
    return "sha256:" + hashlib.sha256(raw_bytes).hexdigest()


def sig_tag_for(digest, suffix):
    algo, _, hexpart = digest.partition(":")
    return f"{algo}-{hexpart}.{suffix}"


def parse_ts(ts):
    """Artifact Hub ts: epoch seconds (int) or ISO string -> epoch or None."""
    if ts is None:
        return None
    if isinstance(ts, (int, float)):
        return float(ts)
    if isinstance(ts, str):
        try:
            return float(ts)
        except ValueError:
            pass
        try:
            dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        except ValueError:
            return None
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    return None


RECENT_EPOCH = datetime(2025, 1, 1, tzinfo=timezone.utc).timestamp()


def is_recent(ts):
    v = parse_ts(ts)
    return v is not None and v >= RECENT_EPOCH


# ---------------------------------------------------------------- estimators
def ht_ratio(rows, yfun, dfun, Nh):
    """HT domain ratio estimator, Taylor linearisation + stratified FPC.

    rows must be the FULL sampled set; yfun/dfun encode domain membership
    as indicators (0 outside the domain). Nh: {stratum: frame count}.
    """
    by = defaultdict(list)
    for r in rows:
        by[r["stratum"]].append(r)
    Y = D = 0.0
    parts = {}
    for h, rs in by.items():
        if h not in Nh:
            raise ValueError(f"stratum {h} missing from Nh")
        nh = len(rs)
        w = Nh[h] / nh
        Y += w * sum(yfun(r) for r in rs)
        D += w * sum(dfun(r) for r in rs)
        parts[h] = (rs, nh)
    if D == 0:
        return {"estimate": None, "se": None, "ci": [None, None],
                "Y": Y, "D": D}
    R = Y / D
    var = 0.0
    for h, (rs, nh) in parts.items():
        if nh > 1:
            z = [yfun(r) - R * dfun(r) for r in rs]
            mz = sum(z) / nh
            sz2 = sum((v - mz) ** 2 for v in z) / (nh - 1)
            var += Nh[h] ** 2 * (1 - nh / Nh[h]) * sz2 / nh
    se = math.sqrt(var) / D
    return {"estimate": R, "se": se,
            "ci": [max(0.0, R - 1.959964 * se), min(1.0, R + 1.959964 * se)],
            "Y": Y, "D": D}


def loo(rows, yfun, dfun, Nh, cluster_key="owner"):
    """Leave-one-cluster-out HT estimates, retaining all rows (the deleted
    cluster's y/d are zeroed, rows stay in their strata)."""
    clusters = sorted({r.get(cluster_key) for r in rows
                       if r.get(cluster_key) and dfun(r)})
    vals = []
    for c in clusters:
        v = ht_ratio(rows,
                     lambda r, c=c: yfun(r) if r.get(cluster_key) != c else 0,
                     lambda r, c=c: dfun(r) if r.get(cluster_key) != c else 0,
                     Nh)["estimate"]
        if v is not None:
            vals.append((v, c))
    if not vals:
        return {"min": None, "min_cluster": None, "max": None,
                "max_cluster": None, "clusters": 0}
    lo, hi = min(vals), max(vals)
    return {"min": lo[0], "min_cluster": lo[1], "max": hi[0],
            "max_cluster": hi[1], "clusters": len(vals)}


def manski(rows, Nh, unknown_buckets, eligible_bucket="eligible"):
    """Manski bounds on Track A share: unknowns all non-A (lower) vs all
    A (upper), domain = eligible + unknown, HT scale."""
    e = lambda r: 1 if r["bucket"] == eligible_bucket else 0
    u = lambda r: 1 if r["bucket"] in unknown_buckets else 0
    a = lambda r: 1 if r.get("track_a") else 0
    lo = ht_ratio(rows, a, lambda r: e(r) + u(r), Nh)["estimate"]
    hi = ht_ratio(rows, lambda r: a(r) + u(r), lambda r: e(r) + u(r), Nh)["estimate"]
    return [lo, hi]


def manski_all_frame(rows, Nh):
    """All-chart bounds on the FULL frame denominator: every
    non-eligible bucket (non-Docker, no indexed images, 404, private,
    non-container, unparseable, errors) is unknown. Lower bound is
    therefore exactly the unconditional Track A share; upper bound
    adds all non-eligible HT mass. (R1 fix: the previous version
    omitted private/non-container/unparseable from both numerator
    unknowns and denominator, so its lower bound exceeded the
    unconditional share.)"""
    a = lambda r: 1 if r.get("track_a") else 0
    u = lambda r: 0 if r["bucket"] == "eligible" else 1
    lo = ht_ratio(rows, a, lambda r: 1, Nh)["estimate"]
    hi = ht_ratio(rows, lambda r: a(r) + u(r), lambda r: 1, Nh)["estimate"]
    return [lo, hi]


def wilson(k, n):
    if n == 0:
        return [None, None]
    z = 1.959964
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [max(0.0, c - h), min(1.0, c + h)]


# ---------------------------------------------------------------- gates
def evaluate_gates(res):
    """8 pilot gates from a results dict (see scripts/analyze.py).
    Gate 8 (manual audit) is left pending for a separate auditor."""
    def g(i, name, threshold, observed, passed):
        return {"id": i, "name": name, "threshold": threshold,
                "observed": observed, "pass": passed}
    ht = res["track_a_ht"]
    gates = [
        g(1, "eligible >= 240", 240, res["eligible"], res["eligible"] >= 240),
        g(2, "error bucket share of sampled <= 10%", 0.10,
          res["error_share"], res["error_share"] <= 0.10),
        g(3, "HT Track A >= 25% and 95% CI lower >= 20%",
          {"estimate": 0.25, "ci_lower": 0.20},
          {"estimate": ht["estimate"], "ci_lower": ht["ci"][0]},
          ht["estimate"] is not None and ht["estimate"] >= 0.25
          and ht["ci"][0] is not None and ht["ci"][0] >= 0.20),
        g(4, "A1 HT >= 5%, A1 raw >= 15, A1 publishers >= 10",
          {"a1_ht": 0.05, "a1_raw": 15, "a1_publishers": 10},
          {"a1_ht": res["a1_ht"]["estimate"], "a1_raw": res["a1_k"],
           "a1_publishers": res["a1_publishers"]},
          res["a1_ht"]["estimate"] is not None
          and res["a1_ht"]["estimate"] >= 0.05 and res["a1_k"] >= 15
          and res["a1_publishers"] >= 10),
        g(5, "Track A distinct owner namespaces >= 100", 100,
          res["track_a_owners"], res["track_a_owners"] >= 100),
        g(6, "LOO min Track A >= 20%", 0.20, res["loo"]["min"],
          res["loo"]["min"] is not None and res["loo"]["min"] >= 0.20),
        g(7, "recent eligible Track A HT >= 20% (recent eligible raw >= 30)",
          {"recent_ht": 0.20, "recent_eligible_raw": 30},
          {"recent_ht": res["recent"]["track_a_ht"]["estimate"],
           "recent_eligible_raw": res["recent"]["eligible"]},
          res["recent"]["eligible"] >= 30
          and res["recent"]["track_a_ht"]["estimate"] is not None
          and res["recent"]["track_a_ht"]["estimate"] >= 0.20),
        g(8, "manual audit 20/20 agree", "20/20", None, None),
    ]
    return {
        "gates": gates,
        "pass_excl_audit": all(x["pass"] for x in gates[:7]),
        "audit": "pending",
        "overall": "pending_audit" if all(x["pass"] for x in gates[:7])
                   else "FAIL",
    }

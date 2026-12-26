"""Per-chart / per-image audit pipeline (live collection + offline
reclassification of recorded raw artifacts share classify_raw, so a
manual auditor re-derives exactly the collector's verdict)."""
import hashlib
import json

import core
import fetch

DETAIL_FIELDS = ("name", "version", "app_version", "ts", "signed",
                 "signatures", "sign_key", "containers_images", "digest")


def _json_or_none(body):
    try:
        v = json.loads(body.decode("utf-8"))
        return v if isinstance(v, dict) else None
    except Exception:
        return None


def classify_raw(raw):
    """Pure verdict from recorded artifacts. Fail closed."""
    v = {"bucket": None, "primary_image": None, "parsed": None,
         "owner": None, "registry": None, "mutable": None,
         "D_root": None, "D_arch": None, "manifest_kind": None,
         "has_attestation_manifest": None, "attestation_count": None,
         "linux_platforms": None, "has_crypto_signature": None,
         "has_signature": None, "has_signed_attestation": None,
         "signed_attestation_only": None, "has_unsigned_attestation": None,
         "track_a": None, "class": None,
         "discovery_evidence": None, "reason": None}
    te = raw.get("transport_error")
    if te:
        v["bucket"] = te["bucket"]
        v["reason"] = te.get("error")
        return v
    detail = raw.get("detail") or {}
    if detail.get("status") == -1:
        v["bucket"] = "rate_limited_stop"
        return v
    if detail.get("status") == 429:
        v["bucket"] = "rate_limited_or_network_error"
        return v
    if detail.get("status") != 200:
        v["bucket"] = "detail_error"
        v["reason"] = f"detail HTTP {detail.get('status')}"
        return v
    ext = detail.get("extracted")
    if not isinstance(ext, dict):
        v["bucket"] = "parse_error"
        v["reason"] = "detail body not a JSON object"
        return v
    images = ext.get("containers_images")
    if images is not None and not isinstance(images, list):
        v["bucket"] = "parse_error"
        v["reason"] = "containers_images not a list"
        return v
    if not images or not isinstance(images[0], dict) \
            or not images[0].get("image"):
        v["bucket"] = "chart_no_indexed_images"
        return v
    ref = images[0]["image"]
    v["primary_image"] = ref
    return _classify_ref_and_artifacts(ref, raw, v)


def classify_image_raw(raw):
    """Verdict for image mode: raw has image_ref + manifest + discovery."""
    v = {"bucket": None, "primary_image": raw.get("image_ref"),
         "parsed": None, "owner": None, "registry": None, "mutable": None,
         "D_root": None, "D_arch": None, "manifest_kind": None,
         "has_attestation_manifest": None, "attestation_count": None,
         "linux_platforms": None, "has_crypto_signature": None,
         "has_signature": None, "has_signed_attestation": None,
         "signed_attestation_only": None, "has_unsigned_attestation": None,
         "track_a": None, "class": None,
         "discovery_evidence": None, "reason": None}
    te = raw.get("transport_error")
    if te:
        v["bucket"] = te["bucket"]
        v["reason"] = te.get("error")
        return v
    return _classify_ref_and_artifacts(raw.get("image_ref"), raw, v)


def _classify_ref_and_artifacts(ref, raw, v):
    try:
        parsed = core.parse_image_ref(ref)
    except ValueError as e:
        v["bucket"] = "unparseable_ref"
        v["reason"] = str(e)
        return v
    v["parsed"] = parsed
    v["owner"] = parsed["namespace"]
    v["registry"] = parsed["registry"]
    v["mutable"] = parsed["mutable"]
    if not parsed["is_docker_hub"]:
        v["bucket"] = "non_docker_registry"
        return v
    man = raw.get("manifest") or {}
    status = man.get("status")
    if status == -1:
        v["bucket"] = "rate_limited_stop"
        return v
    if status == 429:
        v["bucket"] = "rate_limited_or_network_error"
        return v
    if status == 404:
        v["bucket"] = "image_or_tag_not_found_404"
        return v
    if status in (401, 403):
        v["bucket"] = "private_or_auth_gated"
        return v
    if status != 200:
        v["bucket"] = "rate_limited_or_network_error"
        v["reason"] = f"manifest HTTP {status}: {man.get('error')}"
        return v
    if man.get("error"):
        v["bucket"] = "parse_error"
        v["reason"] = man["error"]
        return v
    v["D_root"] = man.get("sha256")
    try:
        mc = core.classify_manifest(man.get("body"))
    except core.ParseError as e:
        v["bucket"] = "parse_error"
        v["reason"] = str(e)
        return v
    v["manifest_kind"] = mc["kind"]
    v["has_attestation_manifest"] = mc["has_attestation_manifest"]
    v["attestation_count"] = mc["attestation_count"]
    v["linux_platforms"] = mc["linux_platforms"]
    if not mc["eligible"]:
        v["bucket"] = "non_container_or_invalid_manifest"
        v["reason"] = mc["reason"]
        return v
    v["D_arch"] = mc["D_arch"] or v["D_root"]
    artifacts = raw.get("discovery") or []
    for a in artifacts:
        st = a.get("status")
        if st == -1:
            v["bucket"] = "rate_limited_stop"
            return v
        if st == 429:
            v["bucket"] = "rate_limited_or_network_error"
            return v
        if st not in (200, 404):
            v["bucket"] = "discovery_error"
            v["reason"] = f"{a.get('kind')} HTTP {st} for {a.get('target_digest')}"
            return v
        if st == 200 and a.get("error"):
            v["bucket"] = "parse_error"
            v["reason"] = a["error"]
            return v
    # completeness: both digests x three frozen channels must be
    # recorded; referrers_tag (OCI referrers tag-schema fallback,
    # sha256-<hex>) is probed live and in the R1 supplementary probe
    # and validated when present, but pre-amendment records without
    # it remain classifiable offline.
    targets = list(dict.fromkeys([v["D_root"], v["D_arch"]]))
    have = {(a.get("kind"), a.get("target_digest")) for a in artifacts}
    for t in targets:
        for kind in ("sig_tag", "att_tag", "referrers"):
            if (kind, t) not in have:
                v["bucket"] = "discovery_error"
                v["reason"] = f"missing {kind} discovery for {t}"
                return v
    try:
        disc = core.classify_discovery(artifacts)
    except core.ParseError as e:
        v["bucket"] = "parse_error"
        v["reason"] = str(e)
        return v
    v["has_crypto_signature"] = disc["has_crypto_signature"]
    v["has_signature"] = disc["has_signature"]
    v["has_signed_attestation"] = disc["has_signed_attestation"]
    v["signed_attestation_only"] = disc["signed_attestation_only"]
    v["has_unsigned_attestation"] = disc["has_unsigned_attestation"]
    v["discovery_evidence"] = disc["evidence"]
    cls = core.classify_eligible(mc["has_attestation_manifest"], disc)
    v["track_a"] = cls["track_a"]
    v["class"] = cls["class"]
    v["bucket"] = "eligible"
    return v


# ---------------------------------------------------------------- live audit
def _discover(repository, token, digests, raw):
    """Fill raw['discovery'] for each digest (deduped by caller order)."""
    raw["discovery"] = []
    for d in digests:
        for kind, suffix in (("sig_tag", "sig"), ("att_tag", "att")):
            tag = core.sig_tag_for(d, suffix)
            status, hdrs, body, err, hit = fetch.docker_manifest(
                repository, tag, token)
            art = {"kind": kind, "target_digest": d, "tag": tag,
                   "status": status, "cache_hit": hit}
            if status == 200:
                obj = _json_or_none(body)
                if obj is None:
                    art["error"] = f"{kind} manifest not a JSON object"
                    art["body_text_capped"] = body[:65536].decode(
                        "utf-8", "replace")
                else:
                    art["manifest"] = obj
                    art["sha256"] = core.sha256_digest(body)
            elif err and status not in (404, -1):
                art["error"] = err
            raw["discovery"].append(art)
            if status in (429, -1):
                return
        status, hdrs, body, err, hit = fetch.docker_referrers(
            repository, d, token)
        art = {"kind": "referrers", "target_digest": d,
               "status": status, "cache_hit": hit}
        if status == 200:
            obj = _json_or_none(body)
            if obj is None or not isinstance(obj.get("manifests") or [], list):
                art["error"] = "referrers body not an OCI index object"
                art["body_text_capped"] = body[:65536].decode(
                    "utf-8", "replace")
            else:
                art["manifest"] = obj
                art["descriptors"] = obj.get("manifests") or []
        elif err and status not in (404, -1):
            art["error"] = err
        raw["discovery"].append(art)
        if status in (429, -1):
            return
        # OCI 1.1 referrers tag-schema fallback: tag sha256-<hex>
        # holds an index of referrer descriptors. Docker Hub answers
        # the referrers API (200 in every pooled query), so the spec
        # fallback is not triggered there; we probe it anyway so
        # "discovery-complete" does not rest on that assumption.
        tag = core.sig_tag_for(d, "")[:-1]  # sha256-<hex>
        status, hdrs, body, err, hit = fetch.docker_manifest(
            repository, tag, token)
        art = {"kind": "referrers_tag", "target_digest": d, "tag": tag,
               "status": status, "cache_hit": hit}
        if status == 200:
            obj = _json_or_none(body)
            if obj is None or not isinstance(obj.get("manifests") or [], list):
                art["error"] = "referrers tag body not an OCI index object"
                art["body_text_capped"] = body[:65536].decode(
                    "utf-8", "replace")
            else:
                art["manifest"] = obj
                art["descriptors"] = obj.get("manifests") or []
                art["sha256"] = core.sha256_digest(body)
        elif err and status not in (404, -1):
            art["error"] = err
        raw["discovery"].append(art)
        if status in (429, -1):
            return


def _audit_docker_image(parsed, raw):
    """Token + manifest + discovery into raw (parsed is Docker Hub)."""
    repo = parsed["repository"]
    token, tstatus, terr = fetch.docker_token(repo)
    if token is None:
        bucket = "rate_limited_stop" if fetch.STOP.is_set() and tstatus != 429 \
            else "rate_limited_or_network_error"
        raw["transport_error"] = {"stage": "token", "status": tstatus,
                                  "error": terr, "bucket": bucket}
        return
    ref = parsed["digest"] or parsed["tag"]
    status, hdrs, body, err, hit = fetch.docker_manifest(repo, ref, token)
    man = {"status": status, "ref": ref, "cache_hit": hit,
           "content_type": hdrs.get("content-type"),
           "docker_content_digest": hdrs.get("docker-content-digest")}
    if status == 200:
        man["sha256"] = core.sha256_digest(body)
        man["bytes"] = len(body)
        if err:  # size-cap overflow etc.
            man["error"] = err
        else:
            obj = _json_or_none(body)
            if obj is None:
                man["error"] = "manifest body not a JSON object"
                man["body_text_capped"] = body[:65536].decode(
                    "utf-8", "replace")
            else:
                man["body"] = obj
    elif err and status not in (404, 401, 403, -1):
        man["error"] = err
    raw["manifest"] = man
    if status != 200 or man.get("error"):
        return
    # discovery digests need manifest classification; if that fails the
    # verdict is parse/non-container and discovery is not attempted.
    try:
        mc = core.classify_manifest(man["body"])
    except core.ParseError:
        return
    if not mc["eligible"]:
        return
    digests = list(dict.fromkeys([man["sha256"], mc["D_arch"] or man["sha256"]]))
    _discover(repo, token, digests, raw)


def audit_image_live(ref):
    raw = {"image_ref": ref, "manifest": None, "discovery": [],
           "transport_error": None}
    if fetch.STOP.is_set():
        raw["transport_error"] = {"stage": "start", "status": -1,
                                  "error": "stop flag set after 429",
                                  "bucket": "rate_limited_stop"}
        return raw, classify_image_raw(raw)
    try:
        parsed = core.parse_image_ref(ref)
    except ValueError:
        return raw, classify_image_raw(raw)
    if parsed["is_docker_hub"]:
        _audit_docker_image(parsed, raw)
    return raw, classify_image_raw(raw)


def audit_chart_live(repo, name):
    raw = {"chart": {"repository": repo, "name": name}, "detail": None,
           "manifest": None, "discovery": [], "transport_error": None}
    if fetch.STOP.is_set():
        raw["detail"] = {"status": -1}
        return raw, classify_raw(raw)
    status, hdrs, body, err, attempts = fetch.ah_detail(repo, name)
    detail = {"status": status, "bytes": len(body), "attempts": attempts,
              "sha256": hashlib.sha256(body).hexdigest() if body else None}
    if status == 200:
        obj = _json_or_none(body)
        if obj is None:
            detail["extracted"] = None
            detail["error"] = "detail body not a JSON object"
        else:
            ext = {k: obj.get(k) for k in DETAIL_FIELDS}
            rep = obj.get("repository") or {}
            ext["repository"] = {
                "name": rep.get("name"),
                "organization_name": rep.get("organization_name")}
            detail["extracted"] = ext
    elif err and status not in (404, -1):
        detail["error"] = err
    raw["detail"] = detail
    if status != 200:
        return raw, classify_raw(raw)
    # only fetch image artifacts when ref parses to Docker Hub
    ext = detail.get("extracted") or {}
    images = ext.get("containers_images")
    if isinstance(images, list) and images and isinstance(images[0], dict) \
            and images[0].get("image"):
        try:
            parsed = core.parse_image_ref(images[0]["image"])
        except ValueError:
            parsed = None
        if parsed and parsed["is_docker_hub"]:
            _audit_docker_image(parsed, raw)
    return raw, classify_raw(raw)

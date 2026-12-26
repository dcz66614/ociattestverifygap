"""Offline fixtures only; no network. Run: python3 -m pytest tests/ -q
or python3 tests/test_core.py"""
import json
import os
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
import core
import fetch
import pipeline

D = "sha256:" + "a" * 64
D_AMD = "sha256:" + "b" * 64
D_ARM = "sha256:" + "c" * 64


def alpine_like_index():
    """A1 trap: linux children + unknown/unknown attestation-manifests."""
    return {
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": [
            {"mediaType": "application/vnd.oci.image.manifest.v1+json",
             "digest": D_AMD, "size": 100,
             "platform": {"os": "linux", "architecture": "amd64"}},
            {"mediaType": "application/vnd.oci.image.manifest.v1+json",
             "digest": "sha256:" + "d" * 64, "size": 50,
             "platform": {"os": "unknown", "architecture": "unknown"},
             "annotations": {
                 "vnd.docker.reference.type": "attestation-manifest",
                 "vnd.docker.reference.digest": D_AMD}},
            {"mediaType": "application/vnd.oci.image.manifest.v1+json",
             "digest": D_ARM, "size": 100,
             "platform": {"os": "linux", "architecture": "arm64"}},
        ],
    }


def absent_discovery(*digests):
    return [{"kind": k, "target_digest": d, "status": 404}
            for d in digests for k in ("sig_tag", "att_tag", "referrers")]


def raw_chart(image, manifest, discovery, d_root=D):
    return {
        "chart": {"repository": "repo", "name": "chart"},
        "detail": {"status": 200, "extracted": {
            "containers_images": [{"image": image, "name": "main"}],
            "signed": False, "signatures": [], "ts": 1767225600}},
        "manifest": {"status": 200, "sha256": d_root, "body": manifest},
        "discovery": discovery, "transport_error": None,
    }


# ---------------------------------------------------------------- parse refs
def test_parse_implicit_docker():
    p = core.parse_image_ref("apache/airflow:3.2.2")
    assert p["registry"] == "docker.io" and p["is_docker_hub"]
    assert p["repository"] == "apache/airflow" and p["namespace"] == "apache"
    assert p["tag"] == "3.2.2" and p["mutable"] and not p["pinned"]


def test_parse_library_and_bare():
    p = core.parse_image_ref("alpine")
    assert p["repository"] == "library/alpine" and p["namespace"] == "library"
    assert p["tag"] == "latest"
    p = core.parse_image_ref("docker.io/library/nginx:1.27")
    assert p["repository"] == "library/nginx" and p["tag"] == "1.27"
    p = core.parse_image_ref("index.docker.io/bitnami/kubectl")
    assert p["is_docker_hub"] and p["tag"] == "latest"
    p = core.parse_image_ref("registry-1.docker.io/library/redis:7")
    assert p["is_docker_hub"] and p["repository"] == "library/redis"


def test_parse_digest_and_tag_digest():
    p = core.parse_image_ref(f"ghcr.io/owner/img:v1@{D}")
    assert p["registry"] == "ghcr.io" and not p["is_docker_hub"]
    assert p["tag"] == "v1" and p["digest"] == D and p["pinned"]
    assert not p["mutable"]
    p = core.parse_image_ref(f"owner/img@{D}")
    assert p["tag"] is None and p["pinned"]


def test_parse_double_hyphen_component():
    # valid per distribution reference grammar (separator = -+)
    p = core.parse_image_ref(
        "ghcr.io/oguzhan-yilmaz/steampipe-powerpipe-kubernetes--powerpipe:latest")
    assert p["registry"] == "ghcr.io" and not p["is_docker_hub"]


def test_parse_non_docker_and_port():
    p = core.parse_image_ref("quay.io/coreos/etcd:v3.5")
    assert p["registry"] == "quay.io" and p["namespace"] == "coreos"
    p = core.parse_image_ref("localhost:5000/team/img")
    assert p["registry"] == "localhost:5000" and p["tag"] == "latest"


def test_parse_unparseable():
    for bad in ("", "  ", "has space/img", "https://x.io/a/b",
                "owner/img@sha256:xyz", "owner//img", "owner/img:",
                "owner/img@sha256:" + "a" * 10):
        try:
            core.parse_image_ref(bad)
        except ValueError:
            pass
        else:
            raise AssertionError(f"accepted unparseable ref {bad!r}")


# ---------------------------------------------------------------- manifests
def test_alpine_like_a1():
    mc = core.classify_manifest(alpine_like_index())
    assert mc["eligible"] and mc["kind"] == "index"
    assert mc["has_attestation_manifest"] and mc["attestation_count"] == 1
    assert mc["D_arch"] == D_AMD
    raw = raw_chart("alpine:latest", alpine_like_index(),
                    absent_discovery(D, D_AMD))
    v = pipeline.classify_raw(raw)
    assert v["bucket"] == "eligible" and v["track_a"] and v["class"] == "A1"
    assert v["owner"] == "library"


def test_bare_index_a2():
    idx = alpine_like_index()
    idx["manifests"] = [m for m in idx["manifests"]
                        if (m.get("platform") or {}).get("os") == "linux"]
    v = pipeline.classify_raw(raw_chart("owner/img:1", idx,
                                        absent_discovery(D, D_AMD)))
    assert v["bucket"] == "eligible" and v["class"] == "A2" and v["track_a"]


def test_single_manifest_and_non_container():
    single = {"schemaVersion": 2,
              "mediaType": "application/vnd.oci.image.manifest.v1+json",
              "config": {"mediaType": "application/vnd.oci.image.config.v1+json",
                         "digest": D_AMD, "size": 10},
              "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                          "digest": D_ARM, "size": 10}]}
    v = pipeline.classify_raw(raw_chart("owner/img:1", single,
                                        absent_discovery(D)))
    assert v["bucket"] == "eligible" and v["class"] == "A2"
    assert v["D_arch"] == D  # dedupe root==arch
    helm = dict(single)
    helm["config"] = {"mediaType": "application/vnd.cncf.helm.config.v1+json",
                      "digest": D_AMD, "size": 10}
    v = pipeline.classify_raw(raw_chart("owner/chart:1", helm, []))
    assert v["bucket"] == "non_container_or_invalid_manifest"
    win = alpine_like_index()
    for m in win["manifests"]:
        if (m.get("platform") or {}).get("os") == "linux":
            m["platform"] = {"os": "windows", "architecture": "amd64"}
    assert not core.classify_manifest(win)["eligible"]


def test_parse_error_fails_closed():
    for bad in (b"not json", {"manifests": "nope"},
                {"manifests": [{"platform": {"os": "linux",
                                             "architecture": "amd64"}}]}):
        try:
            core.classify_manifest(bad)
        except core.ParseError:
            pass
        else:
            raise AssertionError(f"accepted broken manifest {bad!r}")
    raw = raw_chart("owner/img:1", {"manifests": "nope"}, [])
    assert pipeline.classify_raw(raw)["bucket"] == "parse_error"


# ---------------------------------------------------------------- discovery
def test_signed_sig_tag():
    sig_manifest = {
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {"mediaType": "application/vnd.dev.cosign.config.v1+json",
                   "digest": D_AMD, "size": 2},
        "layers": [{"mediaType":
                    "application/vnd.dev.cosign.simplesigning.v1+json",
                    "digest": D_ARM, "size": 10,
                    "annotations": {
                        "dev.cosignproject.cosign/signature": "MEUCIQ..."}}]}
    disc = absent_discovery(D, D_AMD)
    disc[0] = {"kind": "sig_tag", "target_digest": D, "status": 200,
               "manifest": sig_manifest}
    v = pipeline.classify_raw(raw_chart("owner/img:1", alpine_like_index(),
                                        disc))
    assert v["bucket"] == "eligible" and not v["track_a"]
    assert v["class"] == "signed" and v["has_signature"]


def test_referrer_signature_and_attestation():
    disc = absent_discovery(D, D_AMD)
    disc[2] = {"kind": "referrers", "target_digest": D, "status": 200,
               "descriptors": [{
                   "mediaType": "application/vnd.oci.image.manifest.v1+json",
                   "digest": D_ARM, "size": 10,
                   "artifactType":
                   "application/vnd.dev.sigstore.bundle.v0.3+json",
                   "annotations": {
                       "dev.sigstore.bundle.content": "dsse-envelope",
                       "dev.sigstore.bundle.predicateType":
                       "https://sigstore.dev/cosign/sign/v1"}}]}
    v = pipeline.classify_raw(raw_chart("owner/img:1", alpine_like_index(),
                                        disc))
    assert v["class"] == "signed" and not v["track_a"]
    # plain in-toto/SBOM referrer, no DSSE: unsigned, still Track A
    # (R1 fix; sole pooled case was a bare CycloneDX referrer)
    for at in ("application/vnd.in-toto+json",
               "application/vnd.cyclonedx+json",
               "application/vnd.docker.attestation.manifest.v1+json"):
        disc[2] = {"kind": "referrers", "target_digest": D, "status": 200,
                   "descriptors": [{
                       "mediaType": "application/vnd.oci.image.manifest.v1+json",
                       "digest": D_ARM, "size": 10, "artifactType": at}]}
        v = pipeline.classify_raw(raw_chart("owner/img:1",
                                            alpine_like_index(), disc))
        assert v["track_a"] and v["has_unsigned_attestation"], at
    # sigstore DSSE bundle, non-sign predicate: signed-attestation-only
    disc[2] = {"kind": "referrers", "target_digest": D, "status": 200,
               "descriptors": [{
                   "mediaType": "application/vnd.oci.image.manifest.v1+json",
                   "digest": D_ARM, "size": 10,
                   "artifactType":
                   "application/vnd.dev.sigstore.bundle.v0.3+json",
                   "annotations": {
                       "dev.sigstore.bundle.content": "dsse-envelope",
                       "dev.sigstore.bundle.predicateType":
                       "https://slsa.dev/provenance/v1"}}]}
    v = pipeline.classify_raw(raw_chart("owner/img:1", alpine_like_index(),
                                        disc))
    assert v["class"] == "signed_attestation_only" and not v["track_a"]
    assert v["signed_attestation_only"]
    # referrers tag-schema fallback channel classifies identically
    disc2 = absent_discovery(D, D_AMD) + [{
        "kind": "referrers_tag", "target_digest": D, "status": 200,
        "descriptors": [{
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "digest": D_ARM, "size": 10,
            "artifactType": "application/vnd.cncf.notary.signature"}]}]
    v = pipeline.classify_raw(raw_chart("owner/img:1", alpine_like_index(),
                                        disc2))
    assert v["class"] == "signed" and not v["track_a"]


def test_att_tag_dsse():
    att_manifest = {
        "schemaVersion": 2, "layers": [{
            "mediaType": "application/vnd.dsse.envelope.v1+json",
            "digest": D_ARM, "size": 10,
            "annotations": {"predicateType": "https://slsa.dev/provenance/v1"}}]}
    disc = absent_discovery(D, D_AMD)
    disc[1] = {"kind": "att_tag", "target_digest": D, "status": 200,
               "manifest": att_manifest}
    v = pipeline.classify_raw(raw_chart("owner/img:1", alpine_like_index(),
                                        disc))
    assert v["class"] == "signed_attestation_only" and not v["track_a"]


def test_discovery_error_not_unsigned():
    disc = absent_discovery(D, D_AMD)
    disc[0] = {"kind": "sig_tag", "target_digest": D, "status": 500}
    v = pipeline.classify_raw(raw_chart("owner/img:1", alpine_like_index(),
                                        disc))
    assert v["bucket"] == "discovery_error" and v["track_a"] is None
    # missing channel also fails closed
    v = pipeline.classify_raw(raw_chart("owner/img:1", alpine_like_index(),
                                        absent_discovery(D)))
    assert v["bucket"] == "discovery_error"


def test_excluded_buckets():
    raw = raw_chart("ghcr.io/owner/img:1", alpine_like_index(), [])
    assert pipeline.classify_raw(raw)["bucket"] == "non_docker_registry"
    raw = raw_chart("owner/img:1", alpine_like_index(), [])
    raw["detail"]["extracted"]["containers_images"] = []
    assert pipeline.classify_raw(raw)["bucket"] == "chart_no_indexed_images"
    raw = raw_chart("owner/img:1", alpine_like_index(), [])
    raw["manifest"] = {"status": 404}
    assert pipeline.classify_raw(raw)["bucket"] == \
        "image_or_tag_not_found_404"
    raw["manifest"] = {"status": 403}
    assert pipeline.classify_raw(raw)["bucket"] == "private_or_auth_gated"


# ---------------------------------------------------------------- estimator
def test_ht_vs_hand_calc():
    # Hand calc: Nh={1:200,2:1000}, nh=4 each.
    # S1 (y,d): (1,1)(1,1)(0,1)(0,0)  S2: (1,1)(0,1)(0,1)(0,1)
    # Y = 50*2 + 250*1 = 350; D = 50*3 + 250*4 = 1150; R = 0.304347...
    # z1 = [.6957,.6957,-.3043,0], sz2_1 = 0.255041
    # z2 = [.6957,-.3043,-.3043,-.3043], sz2_2 = 0.25
    # var = 200^2*(1-4/200)*0.255041/4 + 1000^2*(1-4/1000)*0.25/4
    # se = sqrt(var)/1150 = 0.221269 (precomputed independently)
    rows = ([{"stratum": 1, "y": y, "d": d}
             for y, d in [(1, 1), (1, 1), (0, 1), (0, 0)]]
            + [{"stratum": 2, "y": y, "d": d}
               for y, d in [(1, 1), (0, 1), (0, 1), (0, 1)]])
    out = core.ht_ratio(rows, lambda r: r["y"], lambda r: r["d"],
                        {1: 200, 2: 1000})
    assert abs(out["estimate"] - 350 / 1150) < 1e-12
    assert abs(out["se"] - 0.22126872761301092) < 1e-12
    assert out["ci"][0] == 0.0  # clamped
    assert abs(out["ci"][1] - 0.7380265665342639) < 1e-9


def test_loo_and_manski():
    rows = []
    for h, Nh_ in ((1, 200), (2, 1000)):
        for i in range(4):
            rows.append({"stratum": h, "bucket": "eligible",
                         "track_a": i == 0, "owner": f"o{i}"})
    rows.append({"stratum": 1, "bucket": "parse_error", "track_a": None,
                 "owner": None})
    # note: stratum sizes now 5 and 4; estimator uses actual counts
    loo = core.loo(rows, lambda r: 1 if r.get("track_a") else 0,
                   lambda r: 1 if r["bucket"] == "eligible" else 0,
                   {1: 200, 2: 1000})
    assert loo["clusters"] == 4 and loo["min"] <= loo["max"]
    lo, hi = core.manski(rows, {1: 200, 2: 1000}, core.ERROR_BUCKETS)
    assert lo is not None and hi is not None and lo <= hi


def test_gates_audit_pending():
    res = {"eligible": 300, "error_share": 0.02,
           "track_a_ht": {"estimate": 0.8, "ci": [0.7, 0.9]},
           "a1_ht": {"estimate": 0.3}, "a1_k": 40, "a1_publishers": 20,
           "track_a_owners": 150, "loo": {"min": 0.75},
           "recent": {"eligible": 100,
                      "track_a_ht": {"estimate": 0.8}}}
    g = core.evaluate_gates(res)
    assert g["pass_excl_audit"] and g["audit"] == "pending"
    assert g["gates"][7]["pass"] is None
    res["eligible"] = 100
    assert core.evaluate_gates(res)["overall"] == "FAIL"


def test_cli_audit_record_exit_codes():
    src = os.path.join(os.path.dirname(__file__), "..", "src")
    cases = []
    # Track A -> 1
    cases.append((raw_chart("alpine:latest", alpine_like_index(),
                            absent_discovery(D, D_AMD)), 1))
    # signed -> 0
    disc = absent_discovery(D, D_AMD)
    disc[2] = {"kind": "referrers", "target_digest": D, "status": 200,
               "descriptors": [{"digest": D_ARM, "size": 1,
                                "artifactType":
                                "application/vnd.dev.sigstore.bundle.v0.3+json"}]}
    cases.append((raw_chart("owner/img:1", alpine_like_index(), disc), 0))
    # excluded -> 2
    cases.append((raw_chart("ghcr.io/owner/img:1", alpine_like_index(), []), 2))
    with tempfile.TemporaryDirectory() as td:
        for i, (raw, want) in enumerate(cases):
            path = os.path.join(td, f"r{i}.json")
            with open(path, "w") as f:
                json.dump(raw, f)
            r = subprocess.run([sys.executable, os.path.join(src, "cli.py"),
                                "audit-record", path],
                               capture_output=True, text=True)
            assert r.returncode == want, (i, r.returncode, r.stdout, r.stderr)
            json.loads(r.stdout)




def test_parse_uppercase_repository_normalised():
    p = core.parse_image_ref("Docker.IO/Owner/Img:Release_1")
    assert p["registry"] == "docker.io"
    assert p["repository"] == "owner/img"  # normalized_name lowercase
    assert p["tag"] == "Release_1"  # tag case preserved


def test_token_cache_expiry():
    assert fetch._token_fresh(("t", 2000), now=1000)
    assert not fetch._token_fresh(("t", 1030), now=1000)  # <60s margin
    assert not fetch._token_fresh(("t", None), now=1000)
    assert not fetch._token_fresh(None, now=1000)


def test_manski_all_frame_denominator():
    rows = ([{"stratum": 1, "bucket": "eligible", "track_a": True}]
            + [{"stratum": 1, "bucket": b, "track_a": None} for b in
               ("private_or_auth_gated", "non_docker_registry",
                "chart_no_indexed_images", "image_or_tag_not_found_404")])
    lo, hi = core.manski_all_frame(rows, {1: 100})
    assert abs(lo - 0.2) < 1e-12 and abs(hi - 1.0) < 1e-12

if __name__ == "__main__":
    fns = [(k, v) for k, v in sorted(globals().items())
           if k.startswith("test_") and callable(v)]
    for name, fn in fns:
        fn()
        print("PASS", name)
    print(f"{len(fns)} tests passed")

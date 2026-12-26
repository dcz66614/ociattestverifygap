"""Live transport for P113: curl subprocess (p111 pattern), tokens in
memory only (passed via curl config on stdin, never argv/logs), global
request-start spacing, concurrency handled by caller (<=8), retry rules
per SPEC_FREEZE: one retry after >=5s for timeout/5xx/network only,
never retry 429 -- a 429 sets the stop flag for all remaining work.
"""
import json
import subprocess
import threading
import time
import base64
import time as _time
import urllib.parse

STOP = threading.Event()
_SPACING_LOCK = threading.Lock()
_LAST_START = [0.0]
MIN_SPACING = 0.06  # max ~16 request starts/s across all workers
USER_AGENT = "oci-attest-audit/0.1 (read-only research)"
ACCEPT_MANIFEST = ("Accept: application/vnd.oci.image.index.v1+json,"
                   "application/vnd.docker.distribution.manifest.list.v2+json,"
                   "application/vnd.oci.image.manifest.v1+json,"
                   "application/vnd.docker.distribution.manifest.v2+json")
ACCEPT_REFERRERS = "Accept: application/vnd.oci.image.index.v1+json"
MANIFEST_CAP = 2 * 1024 * 1024
DETAIL_CAP = 2 * 1024 * 1024


def _pace():
    with _SPACING_LOCK:
        wait = MIN_SPACING - (time.time() - _LAST_START[0])
        if wait > 0:
            time.sleep(wait)
        _LAST_START[0] = time.time()


def _curl_once(url, headers, cap, timeout):
    """Returns (status, headers_dict_lower, body_bytes, error_str).
    status 0 = network/timeout/curl failure."""
    _pace()
    cfg = [f'url = "{url}"', "silent", "show-error", "location",
           f"max-time = {timeout}", f"max-filesize = {cap}",
           f'header = "User-Agent: {USER_AGENT}"']
    for h in headers:
        cfg.append('header = "' + h.replace("\\", "\\\\").replace('"', '\\"') + '"')
    try:
        r = subprocess.run(
            ["curl", "-K", "-", "-D", "-", "-w", "\n__CODE__%{http_code}"],
            input="\n".join(cfg).encode(), capture_output=True,
            timeout=timeout + 15)
    except subprocess.TimeoutExpired:
        return 0, {}, b"", "curl subprocess timeout"
    out = r.stdout
    body, _, code = out.rpartition(b"\n__CODE__")
    try:
        status = int(code)
    except ValueError:
        status = 0
    # split header blocks from payload: last HTTP/ block wins (redirects)
    idx = body.rfind(b"\nHTTP/")
    if idx >= 0:
        body = body[idx + 1:]
    head, sep, payload = body.partition(b"\r\n\r\n")
    if not sep:
        head, sep, payload = body.partition(b"\n\n")
    if not sep:
        head, payload = b"", body
    hdrs = {}
    for line in head.decode("utf-8", "replace").splitlines()[1:]:
        if ":" in line:
            k, _, v = line.partition(":")
            hdrs[k.strip().lower()] = v.strip()
    err = r.stderr.decode("utf-8", "replace").strip()[:200]
    if status == 429:
        STOP.set()
    if r.returncode == 63:  # max-filesize exceeded
        return status, hdrs, payload, "response exceeds size cap"
    if status == 0 and err:
        return 0, hdrs, b"", err
    return status, hdrs, payload, err or None


def curl(url, headers=(), cap=MANIFEST_CAP, timeout=40, retry=True):
    """One logical request with spec retry rules. Returns
    (status, headers, body, error, attempts). Status -1 = stop flag was
    already set (a prior 429); no request was made."""
    if STOP.is_set():
        return -1, {}, b"", "stop flag set after 429", 0
    status, hdrs, body, err = _curl_once(url, headers, cap, timeout)
    attempts = 1
    if retry and (status == 0 or status >= 500) and not STOP.is_set():
        time.sleep(5)
        if not STOP.is_set():
            status, hdrs, body, err = _curl_once(url, headers, cap, timeout)
            attempts = 2
    return status, hdrs, body, err, attempts


# ---------------------------------------------------------------- Artifact Hub
def ah_search_page(offset, limit=60):
    url = ("https://artifacthub.io/api/v1/packages/search?kind=0"
           f"&deprecated=false&sort=stars&limit={limit}&offset={offset}"
           "&facets=false")
    return curl(url, headers=["Accept: application/json"], cap=4 * 1024 * 1024)


def ah_detail(repo, name):
    url = ("https://artifacthub.io/api/v1/packages/helm/"
           f"{urllib.parse.quote(repo, safe='')}/"
           f"{urllib.parse.quote(name, safe='')}")
    return curl(url, headers=["Accept: application/json"], cap=DETAIL_CAP)


# ---------------------------------------------------------------- Docker Hub
_token_cache = {}  # repository -> (token, exp_epoch_or_None)
_token_lock = threading.Lock()


def _jwt_exp(token):
    """exp claim from a JWT without verifying/logging the token."""
    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        return float(json.loads(base64.urlsafe_b64decode(payload))["exp"])
    except Exception:
        return None


def _token_fresh(entry, now=None):
    if entry is None:
        return False
    _, exp = entry
    # Unknown expiry: do not cache-trust it beyond the current call
    # chain; known expiry: refresh 60s early (R1 fix: the previous
    # cache never expired, so a long collection could reuse a dead
    # token and manufacture 401/private buckets).
    return exp is not None and exp - 60 > (now or _time.time())


def _invalidate_token(repository):
    with _token_lock:
        _token_cache.pop(repository, None)


def docker_token(repository, force_refresh=False):
    """Anonymous pull token for a repository, cached in memory only
    until 60s before its JWT exp. Returns (token_or_None, status,
    error)."""
    with _token_lock:
        entry = _token_cache.get(repository)
        if not force_refresh and _token_fresh(entry):
            return entry[0], 200, None
    url = ("https://auth.docker.io/token?service=registry.docker.io"
           f"&scope=repository:{urllib.parse.quote(repository, safe='/')}:pull")
    status, _, body, err, _ = curl(url, cap=1024 * 1024)
    if status != 200:
        return None, status, err or f"token HTTP {status}"
    try:
        tok = json.loads(body.decode("utf-8"))["token"]
    except Exception as e:
        return None, status, f"token parse: {e}"
    with _token_lock:
        _token_cache[repository] = (tok, _jwt_exp(tok))
    return tok, 200, None


_manifest_cache = {}
_cache_lock = threading.Lock()


def docker_manifest(repository, ref, token):
    """GET manifest by tag/digest. Cached by (repository, ref) for 200/404
    within the measurement window. Returns (status, headers, body, err,
    cache_hit)."""
    key = (repository, ref)
    with _cache_lock:
        if key in _manifest_cache:
            s, h, b = _manifest_cache[key]
            return s, h, b, None, True
    url = (f"https://registry-1.docker.io/v2/{repository}/manifests/"
           f"{urllib.parse.quote(ref, safe=':.-')}")
    status, hdrs, body, err, _ = curl(
        url, headers=[f"Authorization: Bearer {token}", ACCEPT_MANIFEST])
    if status == 401 and not STOP.is_set():
        _invalidate_token(repository)
        fresh, _, _ = docker_token(repository, force_refresh=True)
        if fresh and fresh != token:
            status, hdrs, body, err, _ = curl(
                url, headers=[f"Authorization: Bearer {fresh}",
                              ACCEPT_MANIFEST])
    if status in (200, 404):
        with _cache_lock:
            _manifest_cache[key] = (status, hdrs, body)
    return status, hdrs, body, err, False


def docker_referrers(repository, digest, token):
    key = (repository, "referrers:" + digest)
    with _cache_lock:
        if key in _manifest_cache:
            s, h, b = _manifest_cache[key]
            return s, h, b, None, True
    url = (f"https://registry-1.docker.io/v2/{repository}/referrers/"
           f"{urllib.parse.quote(digest, safe=':')}")
    status, hdrs, body, err, _ = curl(
        url, headers=[f"Authorization: Bearer {token}", ACCEPT_REFERRERS])
    if status == 401 and not STOP.is_set():
        _invalidate_token(repository)
        fresh, _, _ = docker_token(repository, force_refresh=True)
        if fresh and fresh != token:
            status, hdrs, body, err, _ = curl(
                url, headers=[f"Authorization: Bearer {fresh}",
                              ACCEPT_REFERRERS])
    if status in (200, 404):
        with _cache_lock:
            _manifest_cache[key] = (status, hdrs, body)
    return status, hdrs, body, err, False

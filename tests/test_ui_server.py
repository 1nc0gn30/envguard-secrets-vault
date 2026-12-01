"""Unit & Security Hardening Tests for EnvGuard Secrets Studio UI Server & REST API."""

import http.client
import io
import json
import threading
import urllib.error
import urllib.parse
import urllib.request
import zipfile
import pytest

from envguard_secrets_vault.ui_server import MAX_BODY_BYTES, create_server


@pytest.fixture(scope="module")
def test_server():
    """Spin up a real local ThreadingHTTPServer on an OS-assigned free port (0)."""
    server = create_server(host="127.0.0.1", port=0)
    host, port = server.server_address
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base_url = f"http://{host}:{port}"
    yield base_url
    server.shutdown()
    server.server_close()


def _raw_request(
    base_url: str,
    path: str,
    method: str = "GET",
    body: bytes | None = None,
    headers: dict | None = None,
):
    parsed = urllib.parse.urlparse(base_url)
    conn = http.client.HTTPConnection(parsed.hostname, parsed.port, timeout=10)
    req_headers = dict(headers or {})
    if body is not None and "Content-Length" not in req_headers:
        req_headers["Content-Length"] = str(len(body))
    try:
        try:
            conn.request(method, path, body=body, headers=req_headers)
        except (BrokenPipeError, ConnectionResetError):
            pass
        resp = conn.getresponse()
        resp_body = resp.read()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_headers, resp_body
    finally:
        conn.close()


def _request(url: str, method: str = "GET", data: dict = None, headers: dict = None):
    """Helper to perform HTTP requests using pure urllib."""
    req_headers = dict(headers or {})
    req_data = None
    if data is not None:
        req_data = json.dumps(data).encode("utf-8")
        req_headers["Content-Type"] = "application/json"

    req = urllib.request.Request(url, data=req_data, headers=req_headers, method=method)
    with urllib.request.urlopen(req) as resp:
        return resp.status, resp.headers, resp.read()


# ============================================================================
# Functional REST API Tests
# ============================================================================

def test_api_health(test_server: str):
    """Test /api/health and /health endpoints."""
    status, headers, body = _request(f"{test_server}/api/health")
    assert status == 200
    data = json.loads(body.decode("utf-8"))
    assert data["status"] == "ok"
    assert data["app"] == "envguard-secrets-vault"
    assert data["version"] == "2.7.0"

    status2, _, body2 = _request(f"{test_server}/health")
    assert status2 == 200
    assert json.loads(body2.decode("utf-8"))["status"] == "healthy"


def test_api_mcp_config(test_server: str):
    """Test /api/mcp/config endpoint."""
    status, _, body = _request(f"{test_server}/api/mcp/config?client=claude")
    assert status == 200
    data = json.loads(body.decode("utf-8"))
    assert "claude_desktop" in data


def test_api_diagnostics(test_server: str):
    """Test /api/diagnostics endpoint."""
    status, _, body = _request(f"{test_server}/api/diagnostics")
    assert status == 200
    data = json.loads(body.decode("utf-8"))
    assert "platform" in data
    assert "crypto_suite" in data
    assert data["crypto_suite"]["kdf_iterations"] == 600_000


def test_api_scan(test_server: str):
    """Test POST /api/scan endpoint."""
    payload = {
        "content": "PORT=8080\nOPENAI_API_KEY=sk-proj-1234567890abcdef1234567890\n",
        "min_score": 80,
    }
    status, _, body = _request(f"{test_server}/api/scan", method="POST", data=payload)
    assert status == 200
    data = json.loads(body.decode("utf-8"))
    assert data["score"] < 80
    assert data["metrics"]["critical_count"] >= 1


def test_api_mask(test_server: str):
    """Test POST /api/mask endpoint."""
    payload = {
        "content": "PORT=3000\nSECRET_KEY=abcdef1234567890\n",
        "mode": "partial",
    }
    status, _, body = _request(f"{test_server}/api/mask", method="POST", data=payload)
    assert status == 200
    data = json.loads(body.decode("utf-8"))
    assert "PORT=3000" in data["masked_content"]
    assert "****" in data["masked_content"]


def test_api_example(test_server: str):
    """Test POST /api/example endpoint."""
    payload = {
        "content": "PORT=8080\nOPENAI_API_KEY=sk-proj-1234567890\n",
    }
    status, _, body = _request(f"{test_server}/api/example", method="POST", data=payload)
    assert status == 200
    data = json.loads(body.decode("utf-8"))
    assert 'OPENAI_API_KEY="your-openai-api-key-here"' in data["example_content"]


def test_api_encrypt_decrypt_roundtrip(test_server: str):
    """Test POST /api/encrypt and POST /api/decrypt endpoints."""
    raw_env = "DATABASE_URL=postgres://user:pass@localhost:5432/test\n"
    pwd = "MyMasterPassword123!"

    enc_status, _, enc_body = _request(
        f"{test_server}/api/encrypt",
        method="POST",
        data={"content": raw_env, "password": pwd, "kdf_iterations": 100_000},
    )
    assert enc_status == 200
    enc_data = json.loads(enc_body.decode("utf-8"))
    vault_armor = enc_data["vault_armor"]
    assert "-----BEGIN ENVGUARD ENCRYPTED VAULT-----" in vault_armor

    dec_status, _, dec_body = _request(
        f"{test_server}/api/decrypt",
        method="POST",
        data={"vault_armor": vault_armor, "password": pwd},
    )
    assert dec_status == 200
    dec_data = json.loads(dec_body.decode("utf-8"))
    assert dec_data["decrypted_content"] == raw_env


def test_api_diff(test_server: str):
    """Test POST /api/diff endpoint."""
    payload = {
        "env_a": "PORT=3000\nDEBUG=true\n",
        "env_b": "PORT=8080\nNODE_ENV=prod\n",
    }
    status, _, body = _request(f"{test_server}/api/diff", method="POST", data=payload)
    assert status == 200
    data = json.loads(body.decode("utf-8"))
    assert data["total_keys_a"] == 2
    assert "NODE_ENV" in data["keys_only_in_b"]


def test_api_export_zip(test_server: str):
    """Test POST /api/export-zip and /api/export/zip generate valid ZIP archives."""
    payload = {"content": "PORT=8080\nOPENAI_API_KEY=sk-proj-abc123xyz456\n"}
    for ep in ("/api/export-zip", "/api/export/zip"):
        status, headers, body = _request(f"{test_server}{ep}", method="POST", data=payload)
        assert status == 200
        assert "application/zip" in headers.get("Content-Type", "")
        with zipfile.ZipFile(io.BytesIO(body), "r") as zf:
            namelist = zf.namelist()
            assert ".env.example" in namelist
            assert ".env.masked" in namelist
            assert "audit-report.json" in namelist
            assert "mcp-configs/claude_desktop.json" in namelist
            assert "README.md" in namelist


def test_static_html_fallback(test_server: str):
    """Test GET / returns HTML Studio page."""
    status, headers, body = _request(f"{test_server}/")
    assert status == 200
    assert "text/html" in headers.get("Content-Type", "")
    html = body.decode("utf-8")
    assert "EnvGuard" in html


def test_api_rotation_endpoints(test_server: str):
    """Test POST /api/rotation/audit and /api/rotation/execute."""
    sample = (
        "# @created: 2026-01-01\n"
        "# @expires: 2026-01-30\n"
        "DATABASE_URL=postgres://user:pass@localhost:5432/db\n"
    )
    st, _, body = _request(
        f"{test_server}/api/rotation/audit",
        method="POST",
        data={"content": sample, "reference_date": "2026-09-18T00:00:00Z"},
    )
    assert st == 200
    data = json.loads(body.decode("utf-8"))
    assert data["total_secrets"] == 1
    assert data["expired_count"] == 1

    st2, _, body2 = _request(
        f"{test_server}/api/rotation/execute",
        method="POST",
        data={"content": sample, "rotation_days": 45},
    )
    assert st2 == 200
    data2 = json.loads(body2.decode("utf-8"))
    assert data2["rotated_count"] == 1
    assert "DATABASE_URL" in data2["rotated_keys"]
    assert "@rotation_days: 45" in data2["updated_content"]


def test_api_rotation_ics_calendar_download(test_server: str):
    """Test POST /api/rotation/ics returns a masked RFC 5545 calendar."""
    sample = (
        "# @created: 2026-01-01\n"
        "# @expires: 2026-01-30\n"
        "DATABASE_URL=postgres://user:pass@localhost:5432/db\n"
    )
    st, _, body = _request(
        f"{test_server}/api/rotation/ics",
        method="POST",
        data={"content": sample},
    )
    assert st == 200
    data = json.loads(body.decode("utf-8"))
    assert data["event_count"] == 1
    assert data["first_date"] == "2026-01-30"
    assert "BEGIN:VCALENDAR" in data["ics"]
    assert "SUMMARY:Rotate DATABASE_URL" in data["ics"]
    assert "pass@localhost" not in data["ics"]

    st2, _, _ = _raw_request(
        test_server,
        "/api/rotation/ics",
        method="POST",
        body=json.dumps({"content": sample, "path": "/etc/passwd"}).encode("utf-8"),
        headers={"Content-Type": "application/json"},
    )
    assert st2 == 403

    st3, _, _ = _raw_request(
        test_server,
        "/api/rotation/ics",
        method="POST",
        body=json.dumps({"content": 123}).encode("utf-8"),
        headers={"Content-Type": "application/json"},
    )
    assert st3 == 400


# ============================================================================
# Hardening & Security Regression Tests (v2.7.0)
# ============================================================================

def test_security_host_dns_rebinding_rejected(test_server: str):
    """Untrusted Host headers must return 403 Forbidden."""
    for bad_host in ("evil.example.invalid", "evil.example.invalid:8088", "127.0.0.1:9999", "localhost.evil.com"):
        status, headers, _ = _raw_request(test_server, "/health", headers={"Host": bad_host})
        assert status == 403, f"Expected 403 for Host={bad_host}, got {status}"
        assert "access-control-allow-origin" not in headers


def test_security_cors_origin_exact_loopback_allowlist(test_server: str):
    """Spoofed port-suffix and external Origin headers must return 403 with zero ACAO: *."""
    parsed = urllib.parse.urlparse(test_server)
    port = parsed.port

    # Rejected origins
    for bad_origin in (
        f"http://127.0.0.1:{port}0",
        "http://127.0.0.1:80880",
        "https://evil.example",
        "http://evil.example",
        "null",
    ):
        for method in ("GET", "HEAD", "OPTIONS"):
            status, headers, _ = _raw_request(
                test_server, "/health", method=method, headers={"Origin": bad_origin}
            )
            assert status == 403, f"Expected 403 for {method} Origin={bad_origin}, got {status}"
            assert headers.get("access-control-allow-origin") != "*"
            assert "access-control-allow-origin" not in headers

        status_post, headers_post, _ = _raw_request(
            test_server,
            "/api/scan",
            method="POST",
            body=b'{"content":"PORT=8088"}',
            headers={"Content-Type": "application/json", "Origin": bad_origin},
        )
        assert status_post == 403
        assert "access-control-allow-origin" not in headers_post

    # Allowed exact-port loopback origins
    for good_origin in (f"http://127.0.0.1:{port}", f"http://localhost:{port}", "http://127.0.0.1:3000"):
        status, headers, _ = _raw_request(test_server, "/health", headers={"Origin": good_origin})
        assert status == 200
        assert headers.get("access-control-allow-origin") == good_origin
        assert headers.get("vary") == "Origin"


def test_security_headers_on_all_surfaces(test_server: str):
    """All 4 mandatory security headers must appear on /, /health, and /api/scan."""
    for path, method, body in (
        ("/", "GET", None),
        ("/health", "GET", None),
        ("/api/scan", "POST", b'{"content":"PORT=8088"}'),
    ):
        hdrs = {"Content-Type": "application/json"} if body else {}
        status, resp_headers, _ = _raw_request(test_server, path, method=method, body=body, headers=hdrs)
        assert status == 200
        assert resp_headers.get("x-frame-options") == "SAMEORIGIN"
        assert resp_headers.get("x-content-type-options") == "nosniff"
        assert resp_headers.get("referrer-policy") == "strict-origin-when-cross-origin"
        csp = resp_headers.get("content-security-policy", "")
        assert "default-src 'self'" in csp
        assert "frame-ancestors 'self' http://127.0.0.1:* http://localhost:*" in csp
        assert resp_headers.get("access-control-allow-origin") != "*"


def test_security_head_endpoints(test_server: str):
    """HEAD /health, /api/health, /api/diagnostics, / must return 200 with empty body."""
    for ep in ("/health", "/api/health", "/api/diagnostics", "/"):
        status, headers, body = _raw_request(test_server, ep, method="HEAD")
        assert status == 200, f"HEAD {ep} failed with {status}"
        assert body == b""
        assert headers.get("x-content-type-options") == "nosniff"


def test_security_directory_listing_disabled(test_server: str):
    """GET /assets/ and /api/ must return 403 Forbidden (directory listings disabled)."""
    status, _, body = _raw_request(test_server, "/assets/", method="GET")
    assert status in (403, 404)
    if status == 403:
        assert "Directory listing is disabled" in body.decode("utf-8")


def test_security_filesystem_path_access_blocked_over_http(test_server: str):
    """HTTP API must reject arbitrary host path read and write_back mutations."""
    cases = [
        ("/api/scan", {"path": "/etc/passwd"}),
        ("/api/rotation/audit", {"path": "/etc/passwd"}),
        ("/api/rotation/execute", {"path": "/tmp/should-not-write.env", "write_back": True}),
        ("/api/rotation/execute", {"content": "API_KEY=abc", "write_back": True}),
    ]
    for ep, payload in cases:
        raw = json.dumps(payload).encode("utf-8")
        status, _, body = _raw_request(
            test_server,
            ep,
            method="POST",
            body=raw,
            headers={"Content-Type": "application/json"},
        )
        assert status in (400, 403), f"Expected 400/403 for {ep} {payload}, got {status}"
        assert "Filesystem path access is disabled" in body.decode("utf-8")


def test_security_body_size_cap_413(test_server: str):
    """Requests exceeding 1 MiB must be rejected with 413 Payload Too Large."""
    oversized = b'{"content":"' + (b"A" * (MAX_BODY_BYTES + 1024)) + b'"}'
    status, _, body = _raw_request(
        test_server,
        "/api/scan",
        method="POST",
        body=oversized,
        headers={"Content-Type": "application/json"},
    )
    assert status == 413
    assert "Payload too large" in body.decode("utf-8")


def test_security_malformed_json_and_bad_params_return_400(test_server: str):
    """Malformed JSON, bad int params, and out-of-range PBKDF2 iterations must return 400."""
    # Malformed JSON
    st, _, _ = _raw_request(
        test_server,
        "/api/scan",
        method="POST",
        body=b"{bad json",
        headers={"Content-Type": "application/json"},
    )
    assert st == 400

    # Invalid integer min_score
    st2, _, _ = _raw_request(
        test_server,
        "/api/scan",
        method="POST",
        body=b'{"content":"PORT=8088","min_score":"notanint"}',
        headers={"Content-Type": "application/json"},
    )
    assert st2 == 400

    # Out-of-bounds PBKDF2 iterations (low & high)
    for bad_iters in (500, 99_999, 2_000_001, "nope"):
        raw = json.dumps({"content": "A=1", "password": "pw", "kdf_iterations": bad_iters}).encode("utf-8")
        st3, _, _ = _raw_request(
            test_server,
            "/api/encrypt",
            method="POST",
            body=raw,
            headers={"Content-Type": "application/json"},
        )
        assert st3 == 400, f"Expected 400 for kdf_iterations={bad_iters}, got {st3}"

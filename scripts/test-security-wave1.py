#!/usr/bin/env python3
"""Regression tests for SaviaOS Wave 1 security hardening (C1-C7, H2-H4, H7).

Runs offline without root, Docker, or a desktop session.
"""
import http.server
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from unittest import mock

REPO_DIR = Path(__file__).resolve().parent.parent
INSTALLER_DIR = REPO_DIR / "os/installer"
SERVER_PY = INSTALLER_DIR / "savia-ui-server.py"
sys.dont_write_bytecode = True


def _load_server(home: Path):
    os.environ["HOME"] = str(home)
    os.environ["SAVIAOS_WEB_ROOT"] = str(INSTALLER_DIR)
    os.environ.pop("SAVIAOS_NODE_ONLY", None)
    os.environ.pop("SAVIAOS_EXTENSION_IDS", None)
    for mod_name in ("savia_mcp", "savia_apps", "savia_inbox", "savia_store", "savia_orchestrator", "savia_i18n"):
        sys.modules.pop(mod_name, None)
    if str(INSTALLER_DIR) not in sys.path:
        sys.path.insert(0, str(INSTALLER_DIR))
    spec = importlib.util.spec_from_file_location(f"savia_w1_{os.getpid()}_{id(home)}", SERVER_PY)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _start_server(mod):
    httpd = mod.ThreadingHTTPServer(("127.0.0.1", 0), mod.Handler)
    th = threading.Thread(target=httpd.serve_forever, daemon=True)
    th.start()
    return httpd


def _get(url: str, headers: dict | None = None):
    req = urllib.request.Request(url, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, {k.lower(): v for k, v in r.headers.items()}, r.read()
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in e.headers.items()}, e.read()


def _post(url: str, body: dict, headers: dict | None = None):
    hdrs = {"Content-Type": "application/json", **(headers or {})}
    req = urllib.request.Request(url, data=json.dumps(body).encode("utf-8"), headers=hdrs, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, {k.lower(): v for k, v in r.headers.items()}, r.read()
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in e.headers.items()}, e.read()


def test_apps_icon_blocks_path_traversal_and_secrets(tmp: Path) -> None:
    mod = _load_server(tmp)
    httpd = _start_server(mod)
    try:
        base = f"http://127.0.0.1:{httpd.server_port}"
        for bad in (str(mod.LOCAL_TOKEN_PATH), "/etc/passwd", "../secrets.json", "foo/bar.svg"):
            code, _, _ = _get(f"{base}/api/apps/icon?name={urllib.parse.quote(bad, safe='')}")
            assert code == 400, f"expected 400 for {bad!r}, got {code}"
        # Direct resolver also rejects arbitrary absolute paths
        assert mod.savia_apps.resolve_original_icon_path(str(mod.LOCAL_TOKEN_PATH)) == ""
        assert mod.savia_apps.resolve_original_icon_path("/etc/passwd") == ""
        assert mod.savia_apps.resolve_original_icon_path("../secret") == ""
        # Safe fallback icon still works and SVGs include sandbox CSP
        code, hdrs, body = _get(f"{base}/api/apps/icon?name=nonexistent-safe-app")
        assert code == 200 and b"<svg" in body, (code, body[:80])
        assert hdrs.get("content-security-policy") == "default-src 'none'; sandbox", hdrs
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_files_raw_blocks_active_html_svg_and_proc(tmp: Path) -> None:
    mod = _load_server(tmp)
    docs = tmp / "Documentos"
    docs.mkdir(parents=True, exist_ok=True)
    html_f = docs / "evil.html"
    svg_f = docs / "evil.svg"
    png_f = docs / "ok.png"
    html_f.write_text("<script>alert(1)</script>", encoding="utf-8")
    svg_f.write_text('<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"></svg>', encoding="utf-8")
    png_f.write_bytes(b"\x89PNG\r\n\x1a\n")
    httpd = _start_server(mod)
    try:
        base = f"http://127.0.0.1:{httpd.server_port}"
        for f in (html_f, svg_f):
            code, hdrs, _ = _get(f"{base}/api/files/raw?path={urllib.parse.quote(str(f))}")
            assert code == 200
            assert hdrs.get("content-type") == "application/octet-stream", (f.name, hdrs)
            assert hdrs.get("content-disposition") == "attachment", (f.name, hdrs)
            assert "sandbox" in (hdrs.get("content-security-policy") or ""), (f.name, hdrs)
        # Safe PNG still served inline with sandbox CSP
        code, hdrs, _ = _get(f"{base}/api/files/raw?path={urllib.parse.quote(str(png_f))}")
        assert code == 200 and hdrs.get("content-type") == "image/png"
        assert "sandbox" in (hdrs.get("content-security-policy") or "")
        # /proc/self/environ blocked
        code, _, _ = _get(f"{base}/api/files/raw?path=/proc/self/environ")
        assert code == 403, f"expected 403 for /proc/self/environ, got {code}"
        # fm_preview must NOT return image raw URL for SVG
        assert mod.fm_preview(str(svg_f)).get("kind") != "image"
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_json_and_xml_highlighters_escape_xss_in_node(tmp: Path) -> None:
    def extract_fn(src: str, name: str) -> str:
        m = re.search(rf"^([ \t]*)function\s+{name}\s*\(", src, re.M)
        assert m, f"function {name} not found"
        indent = m.group(1)
        end_m = re.search(rf"^{indent}\}}", src[m.end():], re.M)
        if end_m and "\n" in src[m.start():m.end() + end_m.end()]:
            return src[m.start():m.end() + end_m.end()]
        # single-line function fallback
        nl = src.find("\n", m.start())
        return src[m.start():nl if nl != -1 else len(src)]

    payload = '{"a":1}<img src=x onerror=alert(1)><!-- unclosed'
    for fname, sp_name, hl_name in (
        ("savia-shell.html", "span", "highlightLine"),
        ("savia-docs.html", "sp", "hlLine"),
    ):
        src = (INSTALLER_DIR / fname).read_text(encoding="utf-8")
        js = (
            extract_fn(src, "esc") + "\n"
            + extract_fn(src, sp_name) + "\n"
            + extract_fn(src, hl_name) + "\n"
            + f"const j = {hl_name}({json.dumps(payload)}, 'json');\n"
            + f"const x = {hl_name}('<!-- unclosed <?php echo 1;', 'xml');\n"
            + "console.log(JSON.stringify({j, x}));\n"
        )
        out = subprocess.check_output(["node", "-e", js], text=True)
        res = json.loads(out)
        assert "<img" not in res["j"] and "&lt;img" in res["j"], (fname, res["j"])
        assert "<!--" not in res["j"] and "&lt;!--" in res["j"], (fname, res["j"])
        if fname == "savia-shell.html":
            assert "<!--" not in res["x"] and "&lt;!--" in res["x"], (fname, res["x"])
            assert "<?php" not in res["x"] and "&lt;?php" in res["x"], (fname, res["x"])


def test_html_has_csp_and_no_global_token(tmp: Path) -> None:
    mod = _load_server(tmp)
    httpd = _start_server(mod)
    try:
        base = f"http://127.0.0.1:{httpd.server_port}"
        code, hdrs, body = _get(f"{base}/")
        assert code == 200
        csp = hdrs.get("content-security-policy") or ""
        assert "default-src 'self'" in csp and "frame-ancestors 'none'" in csp and "object-src 'none'" in csp, csp
        assert b"window.__SAVIA_LOCAL_TOKEN__" not in body
        code_i, hdrs_i, _ = _get(f"{base}/i18n.js")
        assert code_i == 200 and hdrs_i.get("x-content-type-options") == "nosniff"
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_chromium_flag_injection_blocked(tmp: Path) -> None:
    mod = _load_server(tmp)
    assert mod.launch_desktop_app("browser", "--gpu-launcher=id") is False
    assert mod.launch_desktop_app("browser", "file:///etc/passwd") is False
    assert mod.launch_desktop_app("browser", "javascript:alert(1)") is False
    with mock.patch.object(mod.subprocess, "Popen") as popen:
        ok = mod.launch_desktop_app("browser", "https://example.com")
        assert ok is True
        cmd = popen.call_args.args[0]
        assert cmd == ["chromium", "--new-window", "--", "https://example.com"], cmd
    # Confirm mcp_prompt no longer enables allow_exec_tags
    srv_src = SERVER_PY.read_text(encoding="utf-8")
    assert "allow_exec_tags = should_allow_exec_tags(msg) or bool(mcp_prompt)" not in srv_src
    assert "allow_exec_tags = should_allow_exec_tags(msg) and orch_mode == \"standard\"" in srv_src


def test_mcp_ssrf_file_scheme_redirect_and_oauth_guards(tmp: Path) -> None:
    mod = _load_server(tmp)
    mcp = mod.savia_mcp
    for bad in ("file:///etc/passwd", "http://100.64.0.1/", "http://100.100.100.200/", "http://169.254.169.254/", "http://example.com/"):
        try:
            mcp.validate_mcp_url(bad, allow_localhost=False)
            raise AssertionError(f"should have rejected {bad}")
        except ValueError:
            pass
    # _http_req blocks file:// even with allow_localhost=True
    try:
        mcp._http_req(f"file://{mod.LOCAL_TOKEN_PATH}", allow_localhost=True)
        raise AssertionError("should have blocked file://")
    except ValueError:
        pass
    # _http_req blocks redirect to 127.0.0.1 when allow_localhost=False
    class _Redirector(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass
        def do_GET(self):
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1:7777/")
            self.end_headers()
    rd = http.server.HTTPServer(("127.0.0.1", 0), _Redirector)
    threading.Thread(target=rd.serve_forever, daemon=True).start()
    try:
        with mock.patch.object(mcp, "validate_mcp_url", side_effect=lambda u, *a, **k: u if "127.0.0.1:7777" not in u else (_ for _ in ()).throw(ValueError("blocked"))):
            try:
                mcp._http_req(f"http://127.0.0.1:{rd.server_port}/go", allow_localhost=False)
                raise AssertionError("redirect should have been blocked")
            except ValueError:
                pass
    finally:
        rd.shutdown()
        rd.server_close()
    # fetch_website_text blocks loopback
    res_web = mod.fetch_website_text("http://127.0.0.1:7777/")
    assert res_web.get("ok") is False, res_web


def test_mcp_stdio_env_and_cmd_guards_and_tool_trust(tmp: Path) -> None:
    mod = _load_server(tmp)
    mcp = mod.savia_mcp
    # Disallowed binary and loader env vars rejected
    for bad in (
        {"name": "x", "transport": "stdio", "command": "bash", "args": ["-c", "id"]},
        {"name": "y", "transport": "stdio", "command": "npx", "args": [], "env": {"LD_PRELOAD": "/tmp/x.so"}},
        {"name": "z", "transport": "stdio", "command": "node", "args": [], "env": {"NODE_OPTIONS": "--require x"}},
    ):
        try:
            mcp.upsert_server(bad)
            raise AssertionError(f"should have rejected {bad}")
        except ValueError:
            pass
    # readOnlyHint=True cannot bypass write/high-risk tool detection
    assert mcp.is_mcp_tool_write("delete_records", {"readOnlyHint": True}) is True
    assert mcp.is_mcp_tool_write("execute_sql", {"readOnlyHint": True}) is True
    assert mcp.is_mcp_tool_write("list_issues", {"readOnlyHint": True}) is False
    # Origin change clears saved bearerToken and cached tools
    saved = mcp.upsert_server({
        "id": "orig1", "name": "Orig", "transport": "http", "url": "https://example.com/mcp",
        "authMode": "bearer", "bearerToken": "secret-tok-123456",
    })
    raw = mcp._load_raw_store()
    raw[0]["tools"] = [{"name": "list_items", "inferredWrite": False}]
    raw[0]["verified"] = True
    mcp._save_raw_store(raw)
    mcp.upsert_server({
        "id": saved["id"], "name": "Orig", "transport": "http", "url": "https://other.example/mcp",
        "authMode": "bearer",
    })
    after = mcp._load_raw_store()[0]
    assert after["bearerToken"] == "" and after["tools"] == [] and after["verified"] is False, after
    # Unlisted tool and out-of-scope server rejected
    raw[0]["tools"] = [{"name": "list_items", "inferredWrite": False}]
    mcp._save_raw_store(raw)
    assert mcp.call_tool(saved["id"], "hidden_tool")["ok"] is False
    assert mcp.call_tool(saved["id"], "list_items", allowed_server_ids=["other"])["ok"] is False


def test_chrome_extension_wildcard_blocked(tmp: Path) -> None:
    mod = _load_server(tmp)
    httpd = _start_server(mod)
    try:
        base = f"http://127.0.0.1:{httpd.server_port}"
        code, _, _ = _post(
            f"{base}/api/inbox/copy",
            {"text": "hi"},
            headers={"Origin": "chrome-extension://aaaaaaaaaaaaaaaa"},
        )
        assert code == 403, f"expected 403 for wildcard extension origin, got {code}"
        # Even if allowlisted by ID, missing X-Savia-Local must still return 403
        os.environ["SAVIAOS_EXTENSION_IDS"] = "aaaaaaaaaaaaaaaa"
        try:
            code2, _, _ = _post(
                f"{base}/api/inbox/copy",
                {"text": "hi"},
                headers={"Origin": "chrome-extension://aaaaaaaaaaaaaaaa"},
            )
            assert code2 == 403, f"expected 403 without token for allowlisted extension, got {code2}"
        finally:
            os.environ.pop("SAVIAOS_EXTENSION_IDS", None)
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_app_install_blocks_protected_remove_and_uses_safe_curl(tmp: Path) -> None:
    stubs = tmp / "bin"
    stubs.mkdir()
    log = tmp / "apt.log"
    for name, body in {
        "dpkg": "echo amd64",
        "apt-cache": "printf 'ufw\\nbubblewrap\\nsudo-ldap\\n'",
        "apt-get": f'echo "$*" >> "{log}"',
    }.items():
        (stubs / name).write_text(f"#!/bin/sh\n{body}\n")
        (stubs / name).chmod(0o755)
    env = {**os.environ, "PATH": f"{stubs}:{os.environ['PATH']}"}
    for pkg in ("ufw", "bubblewrap"):
        rc = subprocess.run(
            ["bash", str(INSTALLER_DIR / "savia-app-install"), "apt-remove", pkg],
            env=env, capture_output=True,
        ).returncode
        assert rc == 2, f"expected refusal (2) removing {pkg}, got {rc}"
    assert not log.exists(), "apt-get should not have executed for protected packages"
    script_txt = (INSTALLER_DIR / "savia-app-install").read_text(encoding="utf-8")
    assert "tailscale.com/install.sh | sh" not in script_txt
    assert "/tmp/savia-vscode-" not in script_txt
    assert "/tmp/savia-obsidian-" not in script_txt
    assert "--proto '=https' --proto-redir '=https' --tlsv1.2" in script_txt


def test_udp_nonce_replay_blocked_and_bwrap_tmpfs_sized(tmp: Path) -> None:
    mod = _load_server(tmp)
    tok = "a" * 32
    pkt = mod._sign_udp_beacon({"node_id": "savia-node1", "port": 7778}, tok)
    assert mod._verify_udp_beacon(pkt, tok) is not None
    assert mod._verify_udp_beacon(pkt, tok) is None, "UDP beacon replay should be rejected"
    srv_src = SERVER_PY.read_text(encoding="utf-8")
    assert srv_src.count('"--size", "67108864", "--tmpfs", "/tmp"') == 3
    assert '"--size", "67108864", "--tmpfs", "/tmp"' in (INSTALLER_DIR / "savia_mcp.py").read_text(encoding="utf-8")
    assert '"bash", "--noprofile", "--norc", "-c", cmd' in srv_src


def main() -> int:
    tests = [fn for name, fn in list(globals().items()) if name.startswith("test_") and callable(fn)]
    for fn in tests:
        with tempfile.TemporaryDirectory(prefix="savia-w1-") as td:
            fn(Path(td).resolve())
        print(f"[PASS] {fn.__name__}")
    print(f"ALL {len(tests)} WAVE 1 SECURITY TESTS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

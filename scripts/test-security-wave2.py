#!/usr/bin/env python3
"""Regression tests for SaviaOS Wave 2 security hardening (H1, H5, H6, M1-M9, Infra/CI).

Runs offline without root, Docker, or a desktop session.
"""
import importlib.util
import json
import os
import re
import stat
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
    for mod_name in ("savia_mcp", "savia_apps", "savia_inbox", "savia_store", "savia_orchestrator", "savia_i18n"):
        sys.modules.pop(mod_name, None)
    if str(INSTALLER_DIR) not in sys.path:
        sys.path.insert(0, str(INSTALLER_DIR))
    spec = importlib.util.spec_from_file_location(f"savia_w2_{os.getpid()}_{id(home)}", SERVER_PY)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _start_server(mod):
    httpd = mod.ThreadingHTTPServer(("127.0.0.1", 0), mod.Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd


def _req(url: str, method="GET", body=None, headers=None):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    hdrs = dict(headers or {})
    if data is not None and "Content-Type" not in hdrs:
        hdrs["Content-Type"] = "application/json"
    r = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(r, timeout=5) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


def test_ask_policy_queues_and_executes_approvals(tmp: Path) -> None:
    mod = _load_server(tmp)
    perms = mod.load_permissions()
    perms["tools"]["files_write"] = "ask"
    mod.save_permissions(perms)

    # create_folder in ask mode queues approval instead of creating directory
    target_dir = mod.DOCS_DIR / "PastaAskTest"
    res = mod.execute_os_action("create_folder", "PastaAskTest", source="Chat")
    assert res["kind"] == "approval_needed" and not target_dir.exists(), res
    # Approve executes it
    with mock.patch.object(mod, "launch_desktop_app", return_value=True):
        dec = mod.decide_approval(res["approval_id"], "approve")
    assert dec["ok"] is True and target_dir.is_dir(), dec

    # empty_trash in ask mode queues approval instead of deleting trash
    mod.TRASH_FILES.mkdir(parents=True, exist_ok=True)
    trashed = mod.TRASH_FILES / "keepme.txt"
    trashed.write_text("hi", encoding="utf-8")
    res_t = mod.handle_chat_message("esvazia a lixeira", chat_id="c-trash")
    assert res_t["kind"] == "approval_needed" and trashed.exists(), res_t
    dec_t = mod.decide_approval(res_t["approval_id"], "approve")
    assert dec_t["ok"] is True and not trashed.exists(), dec_t

    # _auto_save_generated_doc skips when files_write != allow
    before_files = set(mod.DOCS_DIR.iterdir())
    assert mod._auto_save_generated_doc("gere um relatório completo", "# Relatório\n\n" + ("Texto " * 300)) == ""
    assert set(mod.DOCS_DIR.iterdir()) == before_files


def test_local_origin_host_and_same_site_strict(tmp: Path) -> None:
    mod = _load_server(tmp)
    httpd = _start_server(mod)
    try:
        base = f"http://127.0.0.1:{httpd.server_port}"
        tok = {"X-Savia-Local": mod.LOCAL_API_TOKEN}
        # Origin on another localhost port -> 403
        c1, _ = _req(f"{base}/api/status", headers={"Origin": "http://localhost:3000"})
        assert c1 == 403, f"expected 403 for localhost:3000 origin, got {c1}"
        # Sec-Fetch-Site: same-site -> 403 on GET and POST
        c2, _ = _req(f"{base}/api/status", headers={"Sec-Fetch-Site": "same-site"})
        assert c2 == 403, f"expected 403 for same-site GET, got {c2}"
        c3, _ = _req(f"{base}/api/chats/new", method="POST", body={}, headers={**tok, "Sec-Fetch-Site": "same-site"})
        assert c3 == 403, f"expected 403 for same-site POST, got {c3}"
        # Wrong port Host header -> 403
        c4, _ = _req(f"{base}/api/status", headers={"Host": "127.0.0.1:9999"})
        assert c4 == 403, f"expected 403 for wrong-port Host, got {c4}"
        # Exact port Host & Origin -> 200
        c5, _ = _req(f"{base}/api/status", headers={"Origin": base, "Sec-Fetch-Site": "same-origin"})
        assert c5 == 200, f"expected 200 for exact origin, got {c5}"
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_fm_list_and_trash_restore_guards(tmp: Path) -> None:
    mod = _load_server(tmp)
    ssh_dir = tmp / ".ssh"
    ssh_dir.mkdir(parents=True, exist_ok=True)
    (ssh_dir / "id_ed25519").write_text("SECRET", encoding="utf-8")
    listed = mod.fm_list(str(ssh_dir))
    assert not any(i["name"] == "id_ed25519" for i in listed["items"]), listed

    # Crafted .trashinfo trying to restore to ~/.bashrc must fall back to ~/Documentos
    mod.TRASH_FILES.mkdir(parents=True, exist_ok=True)
    mod.TRASH_INFO.mkdir(parents=True, exist_ok=True)
    (mod.TRASH_FILES / "evil.sh").write_text("echo pwn", encoding="utf-8")
    (mod.TRASH_INFO / "evil.sh.trashinfo").write_text(
        f"[Trash Info]\nPath={urllib.parse.quote(str(tmp / '.bashrc'))}\n", encoding="utf-8"
    )
    res = mod.fm_trash_restore("evil.sh")
    assert res["ok"] is True
    assert not (tmp / ".bashrc").exists(), "trash restore wrote to ~/.bashrc!"
    assert Path(res["restored_to"]).parent.resolve() == mod.DOCS_DIR.resolve(), res


def test_private_state_files_gemini_header_and_dlp(tmp: Path) -> None:
    mod = _load_server(tmp)
    mod.save_runs([{"id": "r1", "status": "done"}])
    mode = stat.S_IMODE(os.stat(mod.RUNS_PATH).st_mode)
    assert mode == 0o600, f"runs.json should be 0600, got {oct(mode)}"

    mod.save_secrets({"ai_api_key": "sk-test-secret-value-123456", "email_password": "app-password-987654"})
    out = mod.sanitize_output_dlp("hi", f"tok={mod.LOCAL_API_TOKEN} key=sk-test-secret-value-123456")
    assert mod.LOCAL_API_TOKEN not in out and "sk-test-secret-value-123456" not in out, out
    src = SERVER_PY.read_text(encoding="utf-8")
    assert "x-goog-api-key" in src and ":generateContent?key=" not in src


def test_mesh_infer_format_and_short_token_guards(tmp: Path) -> None:
    mod = _load_server(tmp)
    ok_short, reason = mod.check_remote_compute_policy({"share_compute": True, "cluster_token": "short123"})
    assert ok_short is False and reason == "cluster_token_too_short", (ok_short, reason)
    assert mod._validate_ollama_format("json") is True
    assert mod._validate_ollama_format({"type": "object", "properties": {"a": {"type": "string"}}}) is True
    assert mod._validate_ollama_format({"a": "x" * 9000}) is False
    deep = {"a": {"b": {"c": {"d": {"e": {"f": {"g": {"h": 1}}}}}}}}
    assert mod._validate_ollama_format(deep) is False


def test_email_single_recipient_and_loop_guard(tmp: Path) -> None:
    mod = _load_server(tmp)
    cfg = {"email": {"email": "me@example.com", "smtp_host": "smtp.example.com", "smtp_port": 465}}
    secs = {"email_password": "pw"}
    ok1, _ = mod.send_real_email("a@example.com, b@example.com", "hi", "body", cfg, secs)
    assert ok1 is False
    ok2, _ = mod.send_real_email("me@example.com", "hi", "body", cfg, secs)
    assert ok2 is False


def test_orchestrator_path_policy_and_json_fail_closed(tmp: Path) -> None:
    mod = _load_server(tmp)
    orch = mod.savia_orchestrator
    docs = tmp / "Documentos"
    sibling = tmp / "Documentos-privados"
    docs.mkdir(parents=True, exist_ok=True)
    sibling.mkdir(parents=True, exist_ok=True)
    (docs / ".hidden").write_text("secret", encoding="utf-8")
    (sibling / "leak.txt").write_text("secret", encoding="utf-8")
    os.symlink(sibling / "leak.txt", docs / "link.txt")
    hooks = {
        "docs_dir": docs,
        "check_tool_policy": lambda tid: "deny" if tid == "files_read" else "allow",
        "is_sensitive_path": mod._is_sensitive_path,
    }
    assert orch._execute_builtin_tool("savia-core/list_documents", {}, hooks)["ok"] is False
    hooks["check_tool_policy"] = lambda tid: "allow"
    assert orch._execute_builtin_tool("savia-core/read_document", {"filename": ".hidden"}, hooks)["ok"] is False
    assert orch._execute_builtin_tool("savia-core/read_document", {"filename": "link.txt"}, hooks)["ok"] is False
    # Malformed JSON tool args must NOT invoke the tool with {}
    calls = []
    fake_mcp = mock.Mock()
    fake_mcp.call_tool = lambda *a, **k: calls.append(a) or {"ok": True, "text": "done"}
    llm_seq = iter([
        (True, '[AÇÃO: mcp | srv/tool | {bad json]', "fake"),
        (True, "final answer", "fake"),
    ])
    hooks2 = {
        "call_llm": lambda *a, **k: next(llm_seq),
        "savia_mcp": fake_mcp,
        "docs_dir": docs,
        "queue_approval": lambda x: None,
    }
    orch.run_react_mcp_loop([{"role": "user", "content": "hi"}], "", {}, {}, "c-bad", hooks2)
    assert not calls, f"malformed JSON should not have invoked tool: {calls}"


def test_inbox_no_body_spoofing_and_no_other_otp_draft(tmp: Path) -> None:
    mod = _load_server(tmp)
    inb = mod.savia_inbox
    ev = inb.classify_notification("RandomApp", "Maria Silva", "ei abre o whatsapp agora")
    assert ev is not None and ev["channel"] == "other", ev
    res_other = inb.ingest_notification(
        {"app_name": "RandomApp", "summary": "Alert", "body": "Mensagem qualquer"},
        llm_fn=lambda *a: (True, "should not run", "cloud"),
        async_draft=False,
    )
    assert res_other["message"]["draft_status"] == "skipped", res_other
    res_otp = inb.ingest_notification(
        {"app_name": "WhatsApp", "summary": "Banco", "body": "Seu código de verificação OTP é 482913"},
        llm_fn=lambda *a: (True, "should not run", "cloud"),
        async_draft=False,
    )
    assert res_otp["message"]["draft_status"] == "skipped", res_otp
    mode = stat.S_IMODE(os.stat(inb.CONTACTS_PATH).st_mode)
    assert mode == 0o600, f"inbox_contacts.json should be 0600, got {oct(mode)}"


def test_i18n_validation_and_escaping(tmp: Path) -> None:
    mod = _load_server(tmp)
    i18n = mod.savia_i18n
    loc_file = i18n.LOCALE_PATH
    loc_file.parent.mkdir(parents=True, exist_ok=True)
    loc_file.write_text(json.dumps({"locale": "</script><script>alert(1)</script>"}), encoding="utf-8")
    norm, _ = i18n.read_locale()
    assert norm == "en_US.UTF-8", norm
    js = i18n.render_i18n_js("en_US.UTF-8")
    assert "\\u003c" in js or "</script>" not in js


def test_daemons_and_infra_invariants(tmp: Path) -> None:
    theme_src = (INSTALLER_DIR / "savia-theme").read_text(encoding="utf-8")
    assert "sudo" not in theme_src and "/tmp/savia-wall-" not in theme_src
    topbar_src = (INSTALLER_DIR / "savia-topbar").read_text(encoding="utf-8")
    assert "/tmp/aios-test-menu" not in topbar_src and ".rglob(" not in topbar_src
    settings_src = (INSTALLER_DIR / "savia-settings.html").read_text(encoding="utf-8")
    assert "id=\"s-privacy\"" in settings_src and '<span class="pill on">Sandbox</span>' not in settings_src
    shell_src = (INSTALLER_DIR / "savia-shell.html").read_text(encoding="utf-8")
    assert "kind === 'approval_needed'" in shell_src and "decideChatApproval" in shell_src
    entry_src = (REPO_DIR / "os/docker/entrypoint-node.sh").read_text(encoding="utf-8")
    assert "-lt 16" in entry_src and "json.dump" in entry_src
    rel_src = (REPO_DIR / ".github/workflows/release.yml").read_text(encoding="utf-8")
    assert "permissions:\n  contents: read" in rel_src and "INPUT_TAG: ${{ inputs.tag }}" in rel_src
    assert "${{ inputs.tag || github.ref_name }}" not in rel_src


def main() -> int:
    tests = [fn for name, fn in list(globals().items()) if name.startswith("test_") and callable(fn)]
    for fn in tests:
        with tempfile.TemporaryDirectory(prefix="savia-w2-") as td:
            fn(Path(td).resolve())
        print(f"[PASS] {fn.__name__}")
    print(f"ALL {len(tests)} WAVE 2 SECURITY TESTS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

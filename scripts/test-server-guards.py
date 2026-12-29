#!/usr/bin/env python3
"""Regression tests for the savia-ui-server file, sandbox, mesh and approval guards.

Runs against a temporary HOME, stdlib only. Every test runs even when an earlier one fails.
"""
import http.client
import http.server
import importlib.util
import json
import os
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request
from pathlib import Path

REPO_DIR = Path(__file__).resolve().parent.parent
SERVER_PY = REPO_DIR / "os/installer/savia-ui-server.py"
TOKEN = "cluster-token-for-tests-0123456789"


def load_server(home: Path):
    os.environ["HOME"] = str(home)
    os.environ["SAVIAOS_WEB_ROOT"] = str(REPO_DIR / "os/installer")
    for k in ("SAVIAOS_NODE_ONLY", "SAVIAOS_CLUSTER_TOKEN", "SAVIAOS_LOCAL_API_TOKEN"):
        os.environ.pop(k, None)
    # The helper modules resolve HOME on import, so each test needs fresh ones.
    for name in [m for m in sys.modules if m.startswith("savia_")]:
        del sys.modules[name]
    spec = importlib.util.spec_from_file_location("savia_ui_srv_guards", str(SERVER_PY))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def serve(srv) -> int:
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv.server_address[1]


def api(ctx, path: str, payload=None, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", ctx.port, timeout=5)
    hdrs = {"X-Savia-Local": ctx.mod.LOCAL_API_TOKEN, "Content-Type": "application/json", **(headers or {})}
    body = json.dumps(payload) if payload is not None else None
    conn.request("POST" if payload is not None else "GET", path, body=body, headers=hdrs)
    resp = conn.getresponse()
    raw = resp.read()
    conn.close()
    try:
        return resp.status, json.loads(raw)
    except ValueError:
        return resp.status, {"raw": raw.decode("utf-8", "replace")}


class Ctx:
    def __init__(self, home: Path):
        self.home = home
        self.mod = load_server(home)
        self.docs = self.mod.DOCS_DIR
        self.cfg = self.mod.CFG_DIR
        self.port = serve(self.mod._create_http_server("127.0.0.1", 0))


def test_reads_refuse_sensitive_paths(ctx):
    for name in ("secrets.json", "mcp-servers.json", "mcp-servers.json.tmp", "chats.json"):
        f = ctx.cfg / name
        f.write_text('{"k": "TOP-SECRET"}')
        q = urllib.parse.quote(str(f))
        for route in ("files/preview", "files/raw", "docs/read"):
            _, body = api(ctx, f"/api/{route}?path={q}")
            assert "TOP-SECRET" not in json.dumps(body), f"{route} leaked {name}"
        f.unlink()
    note = ctx.docs / "note.md"
    note.write_text("hello")
    _, body = api(ctx, f"/api/files/preview?path={urllib.parse.quote(str(note))}")
    assert body == {"kind": "text", "text": "hello"}, body


def test_writes_refuse_hidden_and_outside_paths(ctx):
    home = ctx.home
    bashrc, perms = home / ".bashrc", ctx.cfg / "permissions.json"
    bashrc.write_text("original")
    perms.write_text("{}")
    (home / "bin").mkdir()
    (home / "dotfiles").mkdir()
    (home / "dotfiles/zshrc").write_text("original")
    (home / ".zshrc").symlink_to(home / "dotfiles/zshrc")
    (ctx.docs / "conf").symlink_to(ctx.cfg)
    with tempfile.TemporaryDirectory() as outside:
        victim = Path(outside) / "victim.txt"
        victim.write_text("original")
        targets = [bashrc, perms, home / ".zshrc", ctx.docs / "conf/permissions.json", victim, home]
        for t in targets:
            for route, extra in (("rename", {"new_name": "stolen"}), ("duplicate", {}), ("trash", {})):
                _, body = api(ctx, f"/api/files/{route}", {"path": str(t), **extra})
                assert body.get("ok") is False, f"{route} accepted {t}: {body}"
        for t in targets[:-1] + [home / ".config/autostart/x.desktop", home / "bin/ls"]:
            _, body = api(ctx, "/api/docs/save", {"path": str(t), "content": "evil"})
            assert body.get("ok") is False, f"save accepted {t}"
        for parent, name in ((home, ".ssh"), (home / ".config", "autostart"), (Path(outside), "x")):
            _, body = api(ctx, "/api/files/mkdir", {"parent": str(parent), "name": name})
            assert body.get("ok") is False and not (parent / name).exists(), f"mkdir accepted {parent}/{name}"
        assert victim.read_text() == "original"
    (home / "plain").write_text("evil")
    _, body = api(ctx, "/api/files/rename", {"path": str(home / "plain"), "new_name": ".profile"})
    assert body.get("ok") is False and not (home / ".profile").exists()
    # export-docx writes a copy next to its source.
    code, _ = api(ctx, "/api/docs/export-docx", {"path": str(ctx.mod.LOCAL_TOKEN_PATH)})
    assert code == 403, code
    assert bashrc.read_text() == (home / "dotfiles/zshrc").read_text() == "original"
    assert perms.read_text() == "{}"


def test_file_manager_and_editor_still_work(ctx):
    _, body = api(ctx, "/api/docs/save", {"name": "work.md", "content": "v1"})
    assert body["ok"], body
    _, body = api(ctx, "/api/docs/save", {"path": body["path"], "content": "v2"})
    assert body["ok"] and (ctx.docs / "work.md").read_text() == "v2"
    _, body = api(ctx, "/api/files/mkdir", {"parent": str(ctx.home), "name": "Projetos"})
    assert body["ok"] and (ctx.home / "Projetos").is_dir()
    _, body = api(ctx, "/api/files/rename", {"path": str(ctx.docs / "work.md"), "new_name": "final.md"})
    assert body["ok"], body
    _, body = api(ctx, "/api/files/duplicate", {"path": str(ctx.docs / "final.md")})
    assert body["ok"] and Path(body["new_path"]).read_text() == "v2"
    _, body = api(ctx, "/api/files/trash", {"path": str(ctx.docs / "final.md")})
    assert body["ok"] and not (ctx.docs / "final.md").exists()
    _, body = api(ctx, "/api/files/restore", {"name": "final.md"})
    assert body["ok"] and (ctx.docs / "final.md").read_text() == "v2", body


def test_export_does_not_follow_planted_symlink(ctx):
    fake = ctx.home / "fakebin"
    fake.mkdir()
    (fake / "pandoc").write_text('#!/bin/sh\nprintf CONVERTED > "$3"\n')
    (fake / "pandoc").chmod(0o755)
    bashrc = ctx.home / ".bashrc"
    bashrc.write_text("original")
    for name in ("note.md", "plain.md"):
        (ctx.docs / name).write_text("x")
    (ctx.docs / "note.docx").symlink_to(bashrc)
    old_path = os.environ["PATH"]
    os.environ["PATH"] = f"{fake}:{old_path}"
    try:
        code, _ = api(ctx, "/api/docs/export-docx", {"path": str(ctx.docs / "note.md")})
        assert code == 403 and bashrc.read_text() == "original", (code, bashrc.read_text())
        code, body = api(ctx, "/api/docs/export-docx", {"path": str(ctx.docs / "plain.md")})
        assert code == 200 and (ctx.docs / "plain.docx").read_text() == "CONVERTED", body
    finally:
        os.environ["PATH"] = old_path


def test_duplicate_does_not_follow_planted_symlink(ctx):
    (ctx.docs / "r.txt").write_text("payload")
    (ctx.docs / "r (cópia).txt").symlink_to(ctx.home / ".profile")
    _, body = api(ctx, "/api/files/duplicate", {"path": str(ctx.docs / "r.txt")})
    assert not (ctx.home / ".profile").exists(), "wrote through the symlink"
    assert body["ok"] and Path(body["new_path"]).name == "r (cópia 2).txt", body


def test_permanent_delete_stays_in_trash(ctx):
    trash = ctx.mod.TRASH_FILES
    trash.mkdir(parents=True, exist_ok=True)
    sibling = trash.parent / "files-backup"
    sibling.mkdir()
    (sibling / "keep.txt").write_text("keep")
    (trash / "old.txt").write_text("old")
    code, _ = api(ctx, "/api/files/delete_permanent", {"path": str(sibling / "keep.txt")})
    assert code == 403 and (sibling / "keep.txt").exists(), "deleted a sibling of the trash"
    code, _ = api(ctx, "/api/files/delete_permanent", {"path": str(trash / "old.txt")})
    assert code == 200 and not (trash / "old.txt").exists()


def test_python_needs_bwrap(ctx):
    orig = ctx.mod.find_bin
    ctx.mod.find_bin = lambda n: None if n == "bwrap" else orig(n)
    ok, out = ctx.mod._run_python_in_bwrap("print('escaped')")
    assert not ok and "bwrap" in out, (ok, out)


def test_solc_needs_bwrap(ctx):
    marker = ctx.home / "solc-ran"
    fake_solc = ctx.home / "fake-solc"
    fake_solc.write_text(f"#!/bin/sh\ntouch '{marker}'\n")
    fake_solc.chmod(0o755)
    ctx.mod.find_bin = lambda n: str(fake_solc) if n == "solc" else None
    ok, _ = ctx.mod._compile_solidity_sandbox("contract A {}")
    assert ok is None and not marker.exists(), "solc ran without a sandbox"


def test_negative_content_length(ctx):
    conn = http.client.HTTPConnection("127.0.0.1", ctx.port, timeout=3)
    conn.putrequest("POST", "/mesh/infer")
    conn.putheader("Content-Length", "-1")
    conn.endheaders()
    # Without the guard the server waits for EOF and this times out.
    assert conn.getresponse().status == 400
    conn.close()


def test_math_pow_is_bounded(ctx):
    ev = ctx.mod.safe_eval_math
    assert ev("2**10") == 1024 and ev("2**-1") == 0.5 and ev("1.05**12") > 1.79
    try:
        val = ev("9**99999")
    except ValueError:
        return
    raise AssertionError(f"9**99999 was computed ({val.bit_length()} bits)")


def test_catalogs_do_not_shadow_each_other(ctx):
    assert ctx.mod.CATALOG_PATH.parts[-2:] == ("catalog", "models.json"), ctx.mod.CATALOG_PATH
    assert any(m["id"] == "qwen3:8b" for m in ctx.mod.load_model_catalog()["models"])


MCP_ARGS = {"text": "x" * 400}


def fake_mcp(ctx) -> list:
    """Registers a connector with one write tool; returns the list of calls that reached it."""
    calls = []
    ctx.mod.savia_mcp._save_raw_store([{
        "id": "srv1", "name": "Srv", "enabled": True, "permissionMode": "request_review",
        "transport": "http", "tools": [{"name": "delete_item", "inferredWrite": True}, {"name": "list_items", "inferredWrite": False}],
    }])
    ctx.mod.savia_mcp._mcp_rpc = lambda srv, method, params, **kw: calls.append(params) or {"content": [{"type": "text", "text": "done"}]}
    return calls


def test_mcp_client_cannot_skip_review(ctx):
    calls = fake_mcp(ctx)
    _, body = api(ctx, "/api/mcp/call", {"serverId": "srv1", "toolName": "delete_item", "arguments": MCP_ARGS, "bypassReview": True})
    assert body.get("needs_approval") and not calls, "client skipped the review"


def ask_from_chat(ctx) -> str:
    """The tool loop asks for the write tool; returns the id of the approval it queued."""
    tag = "[AÇÃO: mcp | srv1/delete_item | " + json.dumps(MCP_ARGS) + "]"
    hooks = {
        "call_llm": lambda *a, **k: (True, tag, "fake"), "savia_mcp": ctx.mod.savia_mcp,
        "docs_dir": ctx.docs, "queue_approval": queue_hook(ctx.mod),
    }
    ctx.mod.savia_orchestrator.run_react_mcp_loop([{"role": "user", "content": "apague"}], "", {}, {}, "c1", hooks)
    return ctx.mod.load_approvals()[0]["id"]


def test_chat_mcp_approval_runs_the_tool(ctx):
    calls = fake_mcp(ctx)
    _, body = api(ctx, "/api/approvals/decide", {"id": ask_from_chat(ctx), "decision": "approve"})
    assert body["ok"] and calls == [{"name": "delete_item", "arguments": MCP_ARGS}], (body, calls)


def test_chat_mcp_approval_can_be_rejected(ctx):
    calls = fake_mcp(ctx)
    _, body = api(ctx, "/api/approvals/decide", {"id": ask_from_chat(ctx), "decision": "reject"})
    assert body["ok"] and body["item"]["status"] == "rejected" and not calls


def test_approvals_queued_by_older_versions(ctx):
    old = {"source": "Srv", "action": "mcp:srv1/delete_item", "detail": "{}"}
    _, body = api(ctx, "/api/approvals/decide", {"id": ctx.mod.add_approval(dict(old))["id"], "decision": "approve"})
    assert body["ok"] is False, "reported success without running anything"
    _, body = api(ctx, "/api/approvals/decide", {"id": ctx.mod.load_approvals()[0]["id"], "decision": "reject"})
    assert body["ok"], body


def queued_call(ctx, tool="delete_item") -> str:
    return ctx.mod.add_mcp_approval({"serverId": "srv1", "serverName": "Srv", "toolName": tool, "arguments": {"n": 1}})["id"]


def test_approval_runs_once_and_keeps_other_changes(ctx):
    mod, calls, started, release = ctx.mod, [], threading.Event(), threading.Event()

    def slow_tool(*a, **k):
        calls.append(a)
        started.set()
        release.wait(5)
        return {"ok": True, "text": "done"}

    mod.savia_mcp.call_tool = slow_tool
    aid, other = queued_call(ctx), queued_call(ctx)
    first = threading.Thread(target=mod.decide_approval, args=(aid, "approve"))
    first.start()
    assert started.wait(5)
    second = threading.Thread(target=mod.decide_approval, args=(aid, "approve"))
    second.start()
    second.join(1)
    mod.decide_approval(other, "reject")
    late = queued_call(ctx)
    release.set()
    first.join(5)
    second.join(5)
    assert len(calls) == 1, f"one approval ran {len(calls)} times"
    status = {a["id"]: a["status"] for a in mod.load_approvals()}
    assert status == {aid: "executed", other: "rejected", late: "pending"}, status


def test_failed_email_approval_can_be_retried(ctx):
    ctx.mod.send_real_email = lambda *a: (False, "smtp down")
    aid = ctx.mod.add_approval({"kind": "email_reply", "title": "t", "body": "b", "meta": {"to": "x@example.com"}})["id"]
    assert ctx.mod.decide_approval(aid, "approve")["ok"] is False
    ctx.mod.send_real_email = lambda *a: (True, "sent")
    assert ctx.mod.decide_approval(aid, "approve")["message"] == "sent"


def test_edited_approval_is_what_runs(ctx):
    mod, calls = ctx.mod, fake_mcp(ctx)
    aid = queued_call(ctx)
    for bad in ("not json", "[1]"):
        assert mod.decide_approval(aid, "approve", bad)["ok"] is False and not calls
    assert mod.decide_approval(aid, "approve", '{"n": 0}')["ok"]
    assert calls == [{"name": "delete_item", "arguments": {"n": 0}}], calls
    perms = mod.load_permissions()
    mod.save_permissions({**perms, "tools": {**perms["tools"], "shell_exec": "ask"}})
    ran = []
    mod._run_shell_in_bwrap = lambda cmd, **k: ran.append(cmd) or (True, "")
    mod._write_document = lambda prompt: ran.append(prompt) or ("/x/doc.md", "")
    for kind, key in (("shell_cmd", "cmd"), ("create_doc", "prompt")):
        aid = mod.add_approval({"kind": kind, "title": "t", "body": "old", "meta": {key: "old"}})["id"]
        mod.decide_approval(aid, "approve", f"new {key}")
    assert ran == ["new cmd", "new prompt"], ran


def test_short_cluster_tokens(ctx):
    mod = ctx.mod
    invite = "savia-peer://10.0.0.9:7778#sha256=" + "a" * 64 + "&token=short"
    for payload in ({"cluster_token": "short"}, {"pair_invite": invite}):
        code, body = api(ctx, "/api/settings/mesh", payload)
        assert code == 400 and "16" in body["error"], (code, body)
        assert mod.load_mesh_cfg()["cluster_token"] == "" and not mod.load_mesh_cfg()["manual_peers"]
    for tok in (TOKEN, ""):
        code, _ = api(ctx, "/api/settings/mesh", {"cluster_token": tok})
        assert code == 200 and mod.load_mesh_cfg()["cluster_token"] == tok
    # A short token saved by an older version gets the real reason, not "update the node".
    mod.save_mesh_cfg({**mod.load_mesh_cfg(), "cluster_token": "short"})
    mod._mesh_json = lambda url, observed_out=None, **k: observed_out.update(sha256="b" * 64) or {"auth_required": True}
    assert mod._probe_peer_rtt("127.0.0.1", 7778) is None
    msg = mod.MESH_PIN_ALERTS["127.0.0.1:7778"]["error"]
    assert "16" in msg and "Atualize o nó" not in msg, msg


def queue_hook(mod):
    """The queue_approval hook exactly as handle_chat_message builds it."""
    line = next(ln for ln in SERVER_PY.read_text(encoding="utf-8").splitlines() if '"queue_approval":' in ln)
    return eval("{" + line.strip() + "}", vars(mod))["queue_approval"]


class QuietHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def reply(self, obj):
        raw = json.dumps(obj).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


def test_mesh_token_only_goes_to_proven_nodes(ctx):
    mod = ctx.mod

    class FakeOllama(QuietHandler):
        def do_GET(self):
            self.reply({"models": [{"name": "qwen2.5:1.5b"}]})

    ollama_port = serve(http.server.ThreadingHTTPServer(("127.0.0.1", 0), FakeOllama))
    probe = http.server.HTTPServer(("127.0.0.1", 0), QuietHandler)
    node_port = probe.server_address[1]
    probe.server_close()
    with tempfile.TemporaryDirectory() as node_home:
        env = {
            **os.environ, "HOME": node_home, "SAVIAOS_NODE_ONLY": "1", "SAVIAOS_TLS": "1", "SAVIAOS_HOST": "127.0.0.1",
            "SAVIAOS_PORT": str(node_port), "SAVIAOS_CLUSTER_TOKEN": TOKEN, "SAVIAOS_OLLAMA_URL": f"http://127.0.0.1:{ollama_port}",
        }
        proc = subprocess.Popen([sys.executable, str(SERVER_PY)], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        seen = []

        class Rogue(QuietHandler):
            """Relays everything to the real node, like a man in the middle."""
            def do_GET(self):
                seen.append(self.headers.get("X-Savia-Token"))
                self.reply(mod._mesh_json(f"https://127.0.0.1:{node_port}{self.path}"))

        try:
            for _ in range(60):
                try:
                    mod._mesh_json(f"https://127.0.0.1:{node_port}/mesh/ping")
                    break
                except Exception:
                    time.sleep(0.15)
            mod.save_mesh_cfg({**mod.load_mesh_cfg(), "cluster_token": TOKEN})
            crt, key, _ = mod.ensure_mesh_tls_cert()
            tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls.load_cert_chain(crt, key)
            rogue = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Rogue)
            rogue.socket = tls.wrap_socket(rogue.socket, server_side=True)
            rogue_port = serve(rogue)

            assert mod._probe_peer_rtt("127.0.0.1", rogue_port) is None
            assert seen and not any(seen), "token sent to an unproven node"
            assert f"127.0.0.1:{rogue_port}" in mod.MESH_PIN_ALERTS
            # First contact by plain IP:port keeps working, and stores the pin for the next one.
            for _ in range(2):
                info = mod._probe_peer_rtt("127.0.0.1", node_port)
                assert info and info["node_id"].startswith("savia-"), info
            assert mod.load_mesh_cfg()["peer_pins"][f"127.0.0.1:{node_port}"] == info["cert_sha256"]
        finally:
            proc.terminate()
            proc.wait(timeout=5)


def test_no_http_fallback_for_the_mesh_token(ctx):
    seen = []

    class PlainHttpPeer(QuietHandler):
        def do_GET(self):
            seen.append(self.headers.get("X-Savia-Token"))
            self.reply({"node_id": "savia-rogue1", "share_compute": True, "models": ["m"]})

    port = serve(http.server.ThreadingHTTPServer(("127.0.0.1", 0), PlainHttpPeer))
    ctx.mod.save_mesh_cfg({**ctx.mod.load_mesh_cfg(), "cluster_token": TOKEN, "require_tls": False})
    info = ctx.mod._probe_peer_rtt("127.0.0.1", port)
    assert not any(seen), "token sent over plain HTTP"
    # An accepted peer would get the token and the prompt later, through /mesh/infer.
    assert info is None, "accepted an unproven HTTP peer"


def main() -> int:
    failed = 0
    for name, fn in [(n, f) for n, f in globals().items() if n.startswith("test_")]:
        with tempfile.TemporaryDirectory(prefix="savia-guards-") as td:
            try:
                fn(Ctx(Path(td).resolve()))
                print(f"[PASS] {name}")
            except Exception as exc:
                failed += 1
                print(f"[FAIL] {name}: {type(exc).__name__}: {str(exc)[:200]}")
    print("ALL SERVER GUARD TESTS PASSED" if not failed else f"{failed} FAILED")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())

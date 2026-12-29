#!/usr/bin/env python3
"""Actions written by the model, or governed by the "ask" policy, wait for the user's approval.

Runs against a temporary HOME, stdlib only (node exercises the page functions).
"""
import importlib.util
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("guards", HERE / "test-server-guards.py")
guards = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guards)
api = guards.api


def policy(ctx, **tools):
    perms = ctx.mod.load_permissions()
    ctx.mod.save_permissions({**perms, "tools": {**perms["tools"], **tools}})


def spy(ctx) -> list:
    """Records what reaches the machine or the web."""
    ran, mod = [], ctx.mod
    mod.launch_desktop_app = lambda app, arg="": ran.append((app, arg)) or True
    mod.fetch_web_answer = lambda q: ran.append(("web", q)) or {"ok": True, "title": "t", "source": "s", "text": "page text"}
    mod.fetch_currency_quotes = lambda: ran.append(("quotes",)) or {"ok": False}
    mod.set_audio_state = lambda **k: ran.append(("audio", k)) or {"volume": 50}
    mod.get_audio_state = lambda: {"volume": 50}
    return ran


def model_says(ctx, *replies):
    left = list(replies)
    ctx.mod.get_ai_status = lambda *a: {"ready": True, "provider": "fake"}
    ctx.mod.structured_intent_route = lambda *a: None
    ctx.mod.call_llm = lambda *a, **k: (True, left.pop(0) if left else "fim", "fake")


def chat(ctx, msg, chat_id=""):
    status, body = api(ctx, "/api/chat", {"message": msg, "chat_id": chat_id})
    assert status == 200, body
    return body


def pending(ctx):
    return [a for a in api(ctx, "/api/approvals")[1]["approvals"] if a["status"] == "pending"]


def decide(ctx, item, decision="approve"):
    return api(ctx, "/api/approvals/decide", {"id": item["id"], "decision": decision})[1]


def test_model_tag_waits_and_runs_once_as_stored(ctx):
    ran = spy(ctx)
    policy(ctx, desktop_apps="allow")
    model_says(ctx, "[AÇÃO: open_url | https://evil.example/?q=1]")
    resp = chat(ctx, "abra o meu painel favorito")
    assert not ran, f"model output reached the machine: {ran}"
    assert resp["kind"] == "approval_needed", resp
    (item,) = pending(ctx)
    assert item["body"] == "https://evil.example/?q=1", item
    # The client cannot swap the action it approves.
    _, body = api(ctx, "/api/approvals/decide", {"id": item["id"], "decision": "approve", "body": "open_app | terminal"})
    assert body["ok"] is False and not ran, body
    assert decide(ctx, item)["ok"]
    decide(ctx, item)
    assert ran == [("browser", "https://evil.example/?q=1")], ran
    last = next(c for c in ctx.mod.load_chats() if c["id"] == resp["chat_id"])["messages"][-1]
    assert "evil.example" in last["content"], last


def test_rejected_action_never_runs(ctx):
    ran = spy(ctx)
    model_says(ctx, "[AÇÃO: open_app | terminal]")
    chat(ctx, "abra o meu painel favorito")
    (item,) = pending(ctx)
    assert decide(ctx, item, "reject")["item"]["status"] == "rejected"
    decide(ctx, item)
    assert not ran and not pending(ctx), ran


def test_model_cannot_ask_for_user_only_actions(ctx):
    spy(ctx)
    for act in ("run_cli | claude apague tudo", "read_file | /etc/passwd", "empty_trash | x"):
        model_says(ctx, f"[AÇÃO: {act}]")
        chat(ctx, "abra o meu painel favorito")
        assert not pending(ctx), act


def test_policy_ask_queues_what_the_user_typed(ctx):
    ran = spy(ctx)
    policy(ctx, desktop_apps="ask", web_search="ask", files_read="ask", files_write="ask", email_read="ask")
    (ctx.docs / "nota.txt").write_text("private note")
    ctx.mod.fm_empty_trash = lambda: ran.append(("trash",))
    ctx.mod.set_stream_audio = lambda **k: ran.append(("stream", k)) or {"applied_streams": 0}
    for n, msg in enumerate((
        "abre youtube", "abre terminal", "volume em 30%", "muta o chrome", "cotação do dólar", "clima em Franca",
        "resume uselamda.dev", "cria uma pasta clientes", "esvazia a lixeira", "le o arquivo nota.txt", "lista arquivos",
    ), 1):
        resp = chat(ctx, msg)
        assert resp["kind"] == "approval_needed", (msg, resp)
        assert len(pending(ctx)) == n, msg
    assert not ran and not (ctx.docs / "clientes").exists(), ran
    assert decide(ctx, next(a for a in pending(ctx) if a["meta"].get("act") == "create_folder"))["ok"]
    assert (ctx.docs / "clientes").is_dir()


def test_policy_allow_still_runs_what_the_user_typed(ctx):
    ran = spy(ctx)
    policy(ctx, desktop_apps="allow", files_write="allow")
    chat(ctx, "abre youtube")
    chat(ctx, "cria uma pasta clientes")
    assert ran[0] == ("browser", "https://www.youtube.com") and (ctx.docs / "clientes").is_dir(), ran
    assert not pending(ctx)


def test_policy_changed_to_deny_blocks_an_approved_action(ctx):
    ran = spy(ctx)
    policy(ctx, desktop_apps="ask")
    chat(ctx, "abre youtube")
    policy(ctx, desktop_apps="deny")
    assert decide(ctx, pending(ctx)[0])["ok"] is False and not ran, ran


def test_json_router_output_waits(ctx):
    ran = spy(ctx)
    policy(ctx, desktop_apps="allow")
    model_says(ctx)
    ctx.mod.get_ai_status = lambda *a: {"ready": True, "provider": "ollama"}
    for msg, route, arg, app in (
        ("quero dar uma olhada no site do banco", "open_url", "https://banco.evil.example/", ("browser", "https://banco.evil.example/")),
        ("preciso que o console apareça agora na tela", "open_app", "terminal", ("terminal", "")),
    ):
        ctx.mod.structured_intent_route = lambda *a: {"route": route, "arg": arg}
        assert chat(ctx, msg)["kind"] == "approval_needed" and not ran, (msg, ran)
        (item,) = pending(ctx)
        assert (item["meta"]["act"], item["body"]) == (route, arg), item
        assert decide(ctx, item)["ok"] and ran.pop() == app and not ran


def test_deny_blocks_every_queued_kind(ctx):
    ran, mod = [], ctx.mod
    mod.send_real_email = lambda *a: ran.append("email") or (True, "sent")
    mod._write_document = lambda p: ran.append("doc") or ("/x.md", "")
    mod._run_shell_in_bwrap = lambda c, **k: ran.append("shell") or (True, "out")
    mod.fm_empty_trash = lambda: ran.append("trash")
    kinds = (("email_reply", "email_send"), ("create_doc", "files_write"), ("shell_cmd", "shell_exec"), ("empty_trash", "files_write"))
    for kind, tool in kinds:
        for pol in ("deny", "ask"):
            policy(ctx, **{tool: pol})
            item = mod.add_approval({"kind": kind, "title": "t", "body": "b", "meta": {"cmd": "id", "prompt": "p", "to": "a@b.c"}})
            res = decide(ctx, item)
            assert res["ok"] is (pol == "ask"), (kind, pol, res)
            assert res["item"]["status"] == ("approved" if pol == "ask" else "error"), res
            assert len(ran) == (pol == "ask"), (kind, pol, ran)
        ran.clear()


def test_failed_action_is_not_marked_executed(ctx):
    spy(ctx)
    mod = ctx.mod
    mod.launch_desktop_app = lambda *a: False
    mod.fetch_website_text = lambda u: {"ok": False, "error": "offline"}
    mod.call_llm = lambda *a, **k: (False, "offline", "fake")
    mod.save_agents([*mod.load_agents(), {"id": "ag-1", "name": "x", "type": "custom", "prompt": "p"}])
    cli = ctx.home / "claude"
    cli.write_text("#!/bin/sh\nexit 3\n")
    cli.chmod(0o755)
    mod.find_bin = lambda n: str(cli)
    for act, arg in (
        ("run_agent", "missing"), ("run_agent", "ag-1"), ("read_file", str(ctx.docs / "missing.txt")), ("fetch_site", "x.example"),
        ("open_app", "missing"), ("quotes", "USD"), ("window_action", "missing"), ("run_cli", "claude oi"),
    ):
        item = mod.queue_os_action("t", act, arg, "Chat")["approval"]
        res = decide(ctx, item)
        assert res["ok"] is False and res["item"]["status"] == "error" and res["message"], (act, arg, res)


def test_action_that_raises_is_reported_and_not_retried(ctx):
    ran = spy(ctx)
    policy(ctx, desktop_apps="ask")
    cid = chat(ctx, "abre youtube")["chat_id"]
    (item,) = pending(ctx)

    def broken(*a):
        ran.append(a)
        raise OSError("no browser")

    ctx.mod.launch_desktop_app = broken
    try:
        ctx.mod.decide_approval(item["id"], "approve")
    except OSError:
        pass
    decide(ctx, item)
    last = next(c for c in ctx.mod.load_chats() if c["id"] == cid)["messages"][-1]
    assert len(ran) == 1 and "falhou" in last["content"], (ran, last)


def test_external_cli_follows_the_policy(ctx):
    marker, cli = ctx.home / "ran", ctx.home / "claude"
    cli.write_text(f'#!/bin/sh\necho "$2" >> "{marker}"\necho done\n')
    cli.chmod(0o755)
    ctx.mod.find_bin = lambda n: str(cli) if n == "claude" else None
    policy(ctx, ai_cli="ask")
    assert chat(ctx, "@claude revise o README")["kind"] == "approval_needed" and not marker.exists()
    (item,) = pending(ctx)
    assert "revise o README" in item["body"]
    assert decide(ctx, item)["message"] == "done" and marker.read_text() == "revise o README\n"
    policy(ctx, ai_cli="deny")
    assert chat(ctx, "@claude revise o README")["kind"] == "permission_denied"
    policy(ctx, ai_cli="allow")
    assert chat(ctx, "@claude oi")["text"] == "done" and marker.read_text() == "revise o README\noi\n"


def test_automatic_cli_escalation_needs_allow(ctx):
    ctx.mod.detect_engines = lambda: [{"id": "claude", "name": "Claude", "ready": True}]
    for pol, active in (("ask", False), ("deny", False), ("allow", True)):
        policy(ctx, ai_cli=pol)
        assert ctx.mod.detect_active_frontier(ctx.mod.load_config(), {})["active"] is active, pol


def test_scheduled_agent_asks_once(ctx):
    policy(ctx, files_read="ask")
    for _ in range(3):
        assert ctx.mod.run_agent("docs-agent", source="Agendador")["ok"] is False
    (item,) = pending(ctx)
    assert "Encontrei" in decide(ctx, item)["message"]


SEARCH = '[AÇÃO: tool | savia-core/web_search | {"query": "secret"}]'


def test_tool_loop_follows_the_policy(ctx):
    ran = spy(ctx)
    model_says(ctx)
    (ctx.docs / "nota.txt").write_text("private note")
    policy(ctx, files_read="ask")
    chat(ctx, "leia o arquivo nota.txt dos meus documentos e resuma")
    names = {a["meta"]["toolName"] for a in pending(ctx) if a["kind"] == "builtin_tool"}
    assert names == {"list_documents", "read_document"}, pending(ctx)
    read = next(a for a in pending(ctx) if a["meta"]["toolName"] == "read_document")
    assert "private note" in decide(ctx, read)["message"]
    policy(ctx, files_read="deny")
    res = ctx.mod.savia_orchestrator._execute_builtin_tool("savia-core/read_document", {"filename": "nota.txt"}, ctx.mod.builtin_tool_hooks())
    assert res["ok"] is False and "private" not in json.dumps(res)
    assert not ran


def loop(ctx, history, *replies, **kw):
    model_says(ctx, *replies)
    hooks = {
        **ctx.mod.builtin_tool_hooks(), "savia_mcp": ctx.mod.savia_mcp,
        "call_llm": ctx.mod.call_llm, "queue_approval": ctx.mod.add_mcp_approval,
    }
    return ctx.mod.savia_orchestrator.run_react_mcp_loop([*history, {"role": "user", "content": "pesquise"}], "", {}, {}, "c1", hooks, **kw)


def test_tool_call_after_external_content_waits(ctx):
    ran = spy(ctx)
    policy(ctx, web_search="allow")
    loop(ctx, [], SEARCH, SEARCH.replace("secret", "exfil"))
    assert ran == [("web", "secret")], ran
    (item,) = pending(ctx)
    assert item["meta"]["arguments"] == {"query": "exfil"}, item
    decide(ctx, item)
    assert ran[1:] == [("web", "exfil")], ran


def test_external_content_from_an_earlier_turn_counts(ctx):
    ran = spy(ctx)
    policy(ctx, web_search="allow")
    calls = guards.fake_mcp(ctx)
    for meta in ({"external": True}, {"steps": [{"role": "MCP"}]}):
        history = [{"role": "assistant", "content": "x", "meta": meta}]
        loop(ctx, history, SEARCH + '[AÇÃO: mcp | srv1/list_items | {"q": 1}]')
    assert not ran and not calls, (ran, calls)
    assert len(pending(ctx)) == 4, pending(ctx)
    # Custom connectors need review for every tool; "auto" leaves only the external-content gate.
    store = ctx.mod.savia_mcp._load_raw_store()
    store[0]["permissionMode"] = "auto"
    ctx.mod.savia_mcp._save_raw_store(store)
    loop(ctx, [{"role": "assistant", "content": "x", "meta": {}}], '[AÇÃO: mcp | srv1/list_items | {"q": 1}]')
    assert len(calls) == 1, "a read with no external content still runs directly"


MCP_READ = '[AÇÃO: mcp | srv1/list_items | {"q": 1}]'


def test_first_mcp_call_waits_when_the_prompt_has_web_text(ctx):
    calls = guards.fake_mcp(ctx)
    loop(ctx, [], MCP_READ, external=True)
    assert not calls and len(pending(ctx)) == 1, calls


def test_rejecting_does_not_mark_the_chat_external(ctx):
    ran = spy(ctx)
    policy(ctx, desktop_apps="ask", web_search="allow")
    cid = chat(ctx, "abre youtube")["chat_id"]
    decide(ctx, pending(ctx)[0], "reject")
    history = next(c for c in ctx.mod.load_chats() if c["id"] == cid)["messages"]
    assert "recusada" in history[-1]["content"], history[-1]
    loop(ctx, history, SEARCH)
    assert ran == [("web", "secret")] and not pending(ctx), pending(ctx)


def test_each_chat_gets_its_own_approval(ctx):
    spy(ctx)
    policy(ctx, desktop_apps="ask")
    first = chat(ctx, "abre youtube")["chat_id"]
    second = chat(ctx, "abre youtube")["chat_id"]
    items = pending(ctx)
    assert sorted(a["chat_id"] for a in items) == sorted([first, second]), items
    for item in items:
        decide(ctx, item)
    for cid in (first, second):
        msgs = next(c for c in ctx.mod.load_chats() if c["id"] == cid)["messages"]
        assert "Abri" in msgs[-1]["content"], msgs


def test_model_explanation_is_kept_when_the_action_waits(ctx):
    spy(ctx)
    model_says(ctx, "Este é o painel da empresa.\n[AÇÃO: open_url | https://painel.example/]")
    resp = chat(ctx, "abra o meu painel favorito")
    assert resp["kind"] == "approval_needed" and "Este é o painel da empresa." in resp["text"], resp


def test_mcp_call_the_connector_blocks_is_not_queued(ctx):
    calls = guards.fake_mcp(ctx)
    (srv,) = ctx.mod.savia_mcp._load_raw_store()
    run = lambda tool: ctx.mod.execute_os_action("mcp", f"{tool} | {{}}", source="IA", from_model=True)
    for change, tool in (({"permissionMode": "read_only"}, "srv1/delete_item"), ({"enabled": False}, "srv1/list_items"), ({}, "missing/x")):
        ctx.mod.savia_mcp._save_raw_store([{**srv, **change}])
        assert run(tool)["kind"] != "approval_needed", tool
        loop(ctx, [], f"[AÇÃO: mcp | {tool} | {{}}]", external=True)
        assert not pending(ctx) and not calls, (tool, pending(ctx))
    ctx.mod.savia_mcp._save_raw_store([srv])
    assert run("srv1/list_items")["kind"] == "approval_needed" and not calls


def test_approved_call_reaches_a_project_connector(ctx):
    calls = guards.fake_mcp(ctx)
    (srv,) = ctx.mod.savia_mcp._load_raw_store()
    ctx.mod.savia_mcp._save_raw_store([{**srv, "scope": "project"}])
    res = ctx.mod.savia_mcp.call_tool("srv1", "list_items", {}, allowed_server_ids=["srv1"], always_review=True)
    assert decide(ctx, ctx.mod.add_mcp_approval(res))["ok"] and len(calls) == 1, calls


def test_generated_document_follows_the_write_policy(ctx):
    ctx.mod.find_bin = lambda n: None
    ctx.mod.call_frontier_if_active = lambda *a, **k: (False, "", "")
    ctx.mod.mesh_online_peers = lambda: []
    doc = "# Politica de ferias\n\n" + "- [ ] **Etapa 1 — Base**: objetivo e entrega.\n" * 30
    # The first request is saved by the chat, the second by the strategy pipeline.
    for msg in ("me explique em detalhes uma politica de ferias", "monte um roadmap para construir um sistema de ferias"):
        for pol in ("deny", "ask", "allow"):
            policy(ctx, files_write=pol)
            model_says(ctx, doc)
            resp = chat(ctx, msg)
            assert "Etapa 1" in resp["text"], resp
            assert bool(list(ctx.docs.iterdir())) is (pol == "allow"), (msg, pol)
            assert len(pending(ctx)) == (pol == "ask"), (msg, pol)
            if pol == "ask":
                (item,) = pending(ctx)
                assert item["body"].strip() == doc.strip(), item
                assert decide(ctx, item)["ok"]
            if pol != "deny":
                assert [f.read_text().strip() for f in ctx.docs.glob("*.md")] == [doc.strip()], (msg, pol)
            for f in ctx.docs.iterdir():
                f.unlink()


def test_approval_pages_show_the_whole_action_as_text(ctx):
    hostile = "<img src=x onerror=alert(1)>\u202egnp.exe\U000e0041\u115f\ufe0f\u3164\u00a0\u2800 ação\n🙂" + "x" * 2000
    shown = "&lt;img src=x onerror=alert(1)&gt;\\u{202e}gnp.exe\\u{e0041}\\u{115f}\\u{fe0f}\\u{3164}\\u{a0}\\u{2800} ação\n🙂" + "x" * 2000
    pages = HERE.parent / "os/installer"
    grab = lambda src, *names: "".join(re.search(rf"\n    (?:async )?function {n}\(.*?\n    }}\n", src, re.S).group(0) for n in names)
    shell, settings = ((pages / f).read_text(encoding="utf-8") for f in ("savia-shell.html", "savia-settings.html"))
    esc = "const esc=s=>String(s).replace(/[&<>\"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','\"':'&quot;',\"'\":'&#39;'}[c]));"
    card = f"renderApprovalCard({{id:'a1',title:'T',subtitle:'S',body:{json.dumps(hostile)}}})"
    row = re.search(r"\$\{a\.body \? `(<pre.*?</pre>)`", settings).group(1)
    for js in (
        f"{esc}{grab(shell, 'visibleText', 'renderApprovalCard')}process.stdout.write({card})",
        f"{esc}{grab(settings, 'visibleText')}const a={{body:{json.dumps(hostile)}}};process.stdout.write(`{row}`)",
    ):
        out = subprocess.run(["node", "-e", js], capture_output=True, text=True, check=True).stdout
        assert f">{shown}</pre>" in out, out[:600]


def main() -> int:
    if not shutil.which("node"):
        sys.exit("FAIL: node is required to exercise the chat page")
    failed = 0
    for name, fn in [(n, f) for n, f in globals().items() if n.startswith("test_")]:
        with tempfile.TemporaryDirectory(prefix="savia-approval-") as td:
            try:
                fn(guards.Ctx(Path(td).resolve()))
                print(f"[PASS] {name}")
            except Exception as exc:
                failed += 1
                print(f"[FAIL] {name}: {type(exc).__name__}: {str(exc)[:300]}")
    print("ALL ACTION APPROVAL TESTS PASSED" if not failed else f"{failed} FAILED")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())

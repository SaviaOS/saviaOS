#!/usr/bin/env python3
"""Root só com senha: nenhum sudoers NOPASSWD, chamadas via pkexec e migração das instalações antigas."""
import importlib.machinery
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

INSTALLER = Path(__file__).resolve().parent.parent / "os/installer"
sys.dont_write_bytecode = True
sys.path.insert(0, str(INSTALLER))


def load(name: str, path: Path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(name, loader))
    loader.exec_module(mod)
    return mod


def test_no_passwordless_root() -> None:
    for f in INSTALLER.rglob("*"):
        if f.is_file():
            txt = f.read_text(encoding="utf-8", errors="ignore")
            assert "ALL=(" not in txt, f"{f.name} cria regra sudoers"
            # A única exceção é o disparo da migração, que usa a regra antiga para removê-la
            assert len(re.findall(r'"sudo", "-n"', txt)) == (f.name == "savia-ui-server.py"), f.name
    for script in (INSTALLER / "install-savia.sh", INSTALLER.parent / "utm/build-utm.sh"):
        assert re.search(r"^  .* polkitd pkexec lxpolkit \\$", script.read_text(encoding="utf-8"), re.M), script.name
    assert re.search(r"^lxpolkit .*&$", (INSTALLER / "labwc/autostart").read_text(encoding="utf-8"), re.M)


def test_store_asks_password(tmp: Path) -> None:
    store = load("savia_store_pw", INSTALLER / "savia_store.py")
    helper = tmp / "savia-app-install"
    helper.touch()
    with mock.patch.object(store, "_INSTALLER_BIN", helper), mock.patch.object(store.os, "geteuid", lambda: 1000), \
            mock.patch.object(store.threading, "Thread") as thread:
        jid = store.start_store_action("install", "apt:htop")["job"]["id"]
        cmd = thread.call_args.kwargs["args"][1]
        assert cmd == ["pkexec", str(helper), "apt-install", "htop"], cmd
    with mock.patch.object(store.subprocess, "Popen") as popen, mock.patch.object(store.subprocess, "run"):
        popen.return_value.stdout = ["Error executing command as another user: Request dismissed"]
        popen.return_value.wait.return_value = 126
        store._run_install_job(jid, cmd)
    assert store.STORE_JOBS[jid]["status"] == "error" and store.STORE_JOBS[jid]["last_line"].startswith("Senha não confirmada")


def test_update_api_asks_password(tmp: Path) -> None:
    updater = tmp / "savia-update"
    updater.touch()
    with mock.patch.dict(os.environ, {"HOME": str(tmp)}):
        os.environ.pop("SAVIAOS_NODE_ONLY", None)
        srv = load("savia_ui_srv_pw", INSTALLER / "savia-ui-server.py")
        httpd = srv.ThreadingHTTPServer(("127.0.0.1", 0), srv.Handler)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()

        def post(path: str, body: dict, rc: int) -> tuple[int, dict, list]:
            req = urllib.request.Request(
                f"http://127.0.0.1:{httpd.server_port}{path}", data=json.dumps(body).encode(),
                headers={"Content-Type": "application/json", "X-Savia-Local": srv.LOCAL_API_TOKEN},
            )
            with mock.patch.object(srv, "Path", lambda *a: updater if a[0] == "/usr/local/bin/savia-update" else Path(*a)), \
                    mock.patch.object(srv.subprocess, "run", return_value=mock.Mock(returncode=rc, stdout="", stderr="x")) as run:
                try:
                    with urllib.request.urlopen(req, timeout=5) as resp:
                        status, raw = resp.status, resp.read()
                except urllib.error.HTTPError as e:
                    status, raw = e.code, e.read()
            return status, json.loads(raw), run.call_args.args[0]

        try:
            status, res, cmd = post("/api/system/update/config", {"auto_update": True}, 126)
            assert cmd == ["pkexec", str(updater), "config", "--auto", "true"], cmd
            assert status == 500 and res["error"].startswith("Senha não confirmada"), (status, res)
            assert not (tmp / ".config/saviaos/updater.json").exists(), "senha recusada não pode salvar a preferência"
            status, res, cmd = post("/api/system/update/apply", {}, 127)
            assert cmd == ["pkexec", str(updater), "apply"] and res["error"].startswith("Senha não confirmada"), (cmd, res)
            # O perfil padrão bloqueia containers antes do pkexec
            srv.check_tool_policy = lambda _tool: "allow"
            for path, svc in (("/api/settings/ssh", "ssh"), ("/api/settings/podman", "podman.socket")):
                assert post(path, {}, 0)[1:] == ({"ok": True, "action": "stop"}, ["pkexec", "systemctl", "stop", svc])
            # systemctl e localectl sem pkexec desistem em 25s; com timeout, a senha digitada depois não vale
            with mock.patch.object(srv.subprocess, "run") as run:
                run.side_effect = [mock.Mock(returncode=3), mock.Mock(returncode=126, stderr="dismissed")]
                req = urllib.request.Request(f"http://127.0.0.1:{httpd.server_port}/api/settings/podman", data=b"{}", headers={"Content-Type": "application/json", "X-Savia-Local": srv.LOCAL_API_TOKEN})
                try:
                    urllib.request.urlopen(req, timeout=5)
                    raise AssertionError("senha recusada não pode responder 200")
                except urllib.error.HTTPError as e:
                    res = json.loads(e.read())
                    assert e.code == 403, e.code
                assert res["ok"] is False and res["error"].startswith("Senha não confirmada"), res
                assert run.call_args.args[0] == ["pkexec", "systemctl", "start", "podman.socket"] and "timeout" not in run.call_args.kwargs
            with mock.patch.object(srv.subprocess, "run"), mock.patch.object(srv.subprocess, "Popen") as popen, \
                    mock.patch.object(srv, "wayland_env", dict), mock.patch.dict(os.environ):
                waited = threading.Event()
                popen.return_value.wait.side_effect = waited.set
                srv._apply_linux_locale_live("pt_BR.UTF-8")
                assert popen.call_args.args[0][:3] == ["pkexec", "localectl", "set-locale"] and waited.wait(5), "localectl fica defunto"
        finally:
            httpd.shutdown()
            httpd.server_close()


def test_update_migrates_old_install(tmp: Path) -> None:
    upd = load("savia_update_pw", INSTALLER / "savia-update")
    rules = [tmp / "saviaos-updater", tmp / "saviaos-store"]
    for rule in rules:
        rule.write_text("%sudo ALL=(root) NOPASSWD: x\n")
    autostart = tmp / "home/savia/.config/labwc/autostart"
    autostart.parent.mkdir(parents=True)
    autostart.write_text("#!/bin/sh\nsavia-dock &")
    (tmp / "etc.json").write_text('{"auto_update": false}')
    real_run, calls = subprocess.run, []
    apt_rc, installed = 100, set()

    def run(cmd, **kw):
        calls.append(cmd)
        if cmd[0] == "apt-get":
            if "install" in cmd and apt_rc == 0:
                installed.update(cmd[-3:])
            return mock.Mock(returncode=apt_rc)
        if cmd[0] != "sh":
            return mock.Mock(returncode=0)
        assert kw.pop("user") == os.getuid() and kw.pop("extra_groups") == [], "o autostart é escrito como o dono"
        kw.pop("group")
        return real_run(cmd, **kw)

    with mock.patch.multiple(upd, LEGACY_SUDOERS=rules, HOMES=tmp / "home", USER_CFG_CANDIDATES=[tmp / "etc.json"]), \
            mock.patch.object(upd.os, "geteuid", lambda: 0), mock.patch.object(upd.shutil, "which", lambda name: name if name in installed else None), \
            mock.patch.object(upd.subprocess, "run", run), mock.patch.object(sys, "argv", ["savia-update", "apply", "--auto"]):
        assert upd.main() == 0
        assert all(rule.exists() for rule in rules), "sem polkit, a regra antiga é o único caminho para tentar de novo"
        apt_rc = 0
        calls.clear()
        assert upd.main() == 0 and upd.main() == 0
    assert not any(rule.exists() for rule in rules), "regras NOPASSWD continuam ativas"
    assert calls[1][-3:] == ["polkitd", "pkexec", "lxpolkit"] and calls[2] == ["systemctl", "reload", "dbus"], calls
    assert autostart.read_text() == "#!/bin/sh\nsavia-dock &\nlxpolkit >/dev/null 2>&1 &\n", autostart.read_text()


def main() -> int:
    test_no_passwordless_root()
    print("[PASS] test_no_passwordless_root")
    for test in (test_store_asks_password, test_update_api_asks_password, test_update_migrates_old_install):
        with tempfile.TemporaryDirectory(prefix="savia-pw-") as td:
            test(Path(td))
        print(f"[PASS] {test.__name__}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

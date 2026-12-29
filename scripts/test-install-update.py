#!/usr/bin/env python3
"""Testes de instalação, OTA e loja: rodam sem root, sem rede e sem desktop."""
import contextlib
import importlib.machinery
import importlib.util
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import urllib.request
from pathlib import Path
from unittest import mock

REPO_DIR = Path(__file__).resolve().parent.parent
sys.dont_write_bytecode = True


def load_updater(tmp: Path):
    loader = importlib.machinery.SourceFileLoader("savia_update", str(REPO_DIR / "os/installer/savia-update"))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader("savia_update", loader))
    loader.exec_module(mod)
    mod.USER_CFG_CANDIDATES = [tmp / "etc.json", tmp / "home.json"]
    mod.STATE_FILE = tmp / "state.json"
    mod.RELEASE_PUBKEY_PATH = tmp / "missing.pub"
    return mod


def run_config(mod, *args: str, uid: int = 0) -> int:
    mod.os.geteuid = lambda: uid
    sys.argv = ["savia-update", "config", *args]
    with contextlib.redirect_stdout(io.StringIO()):
        return mod.main()


def test_updater_config(tmp: Path) -> None:
    mod = load_updater(tmp)
    orig_geteuid = os.geteuid
    try:
        assert run_config(mod, "--channel", "beta") == 0
        assert run_config(mod, "--auto", "true") == 0
        assert mod.load_prefs() == {"auto_update": True, "channel": "beta"}, "--auto não pode resetar o canal"
        assert run_config(mod, "--channel", "nightly") == 2
        assert run_config(mod, "--channel") == 2
        assert run_config(mod, "--channel", "stable", uid=1000) == 1, "sem root o /etc continuaria valendo"
        assert mod.load_prefs()["channel"] == "beta"
    finally:
        os.geteuid = orig_geteuid


def test_updater_reports_signature_policy(tmp: Path) -> None:
    mod = load_updater(tmp)
    mod.http_get_json = lambda url, timeout=15: {} if url == mod.API_LATEST else [{}]
    os.environ.pop("SAVIAOS_ALLOW_UNSIGNED_OTA", None)
    assert mod.check_release()["ed25519_enforced"] is True
    os.environ["SAVIAOS_ALLOW_UNSIGNED_OTA"] = "1"
    try:
        assert mod.check_release()["ed25519_enforced"] is False
    finally:
        del os.environ["SAVIAOS_ALLOW_UNSIGNED_OTA"]


def test_settings_api_keeps_saved_channel(tmp: Path) -> None:
    fake = {"/etc/saviaos-updater.json": tmp / "etc.json", "/etc/saviaos-version": tmp / "version",
            "/usr/local/bin/savia-update": tmp / "savia-update"}
    fake["/usr/local/bin/savia-update"].touch()
    fake["/etc/saviaos-version"].write_text("0.2.0\n")
    home_cfg = tmp / ".config/saviaos/updater.json"
    with mock.patch.dict(os.environ, {"HOME": str(tmp)}):
        os.environ.pop("SAVIAOS_NODE_ONLY", None)
        spec = importlib.util.spec_from_file_location("savia_ui_srv_install_test", REPO_DIR / "os/installer/savia-ui-server.py")
        srv = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(srv)
        httpd = srv.ThreadingHTTPServer(("127.0.0.1", 0), srv.Handler)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()

        def post(body: dict) -> tuple[dict, list]:
            req = urllib.request.Request(
                f"http://127.0.0.1:{httpd.server_port}/api/system/update/config", data=json.dumps(body).encode(),
                headers={"Content-Type": "application/json", "X-Savia-Local": srv.LOCAL_API_TOKEN},
            )
            with mock.patch.object(srv, "Path", lambda *a: fake.get(str(a[0]), Path(*a))), \
                    mock.patch.object(srv.subprocess, "run", return_value=mock.Mock(returncode=0)) as run:
                res = json.load(urllib.request.urlopen(req, timeout=5))
            return res, run.call_args.args[0]

        try:
            fake["/etc/saviaos-updater.json"].write_text('{"auto_update": false, "channel": "beta"}')
            res, cmd = post({"auto_update": True})
            assert res["channel"] == "beta" and "--channel" not in cmd, (res, cmd)
            assert json.loads(home_cfg.read_text()) == {"auto_update": True, "channel": "beta"}
            res, cmd = post({"auto_update": True, "channel": "stable"})
            assert res["channel"] == "stable" and cmd[-2:] == ["--channel", "stable"], (res, cmd)
            # Sem o arquivo em /etc vale o do usuário (gravado acima)
            fake["/etc/saviaos-updater.json"].unlink()
            home_cfg.write_text('{"auto_update": true, "channel": "beta"}')
            assert post({"auto_update": False})[0]["channel"] == "beta"
        finally:
            httpd.shutdown()
            httpd.server_close()


def test_app_install_rejects_apt_syntax(tmp: Path) -> None:
    stubs = tmp / "bin"
    stubs.mkdir()
    log = tmp / "apt.log"
    for name, body in {
        "dpkg": "echo amd64",
        "apt-cache": "printf 'sudo\\ng++\\nsudo-ldap\\n'",
        "apt-get": f'[ "$1" = update ] || echo "$*" >> "{log}"',
    }.items():
        (stubs / name).write_text(f"#!/bin/sh\n{body}\n")
        (stubs / name).chmod(0o755)
    env = {**os.environ, "PATH": f"{stubs}:{os.environ['PATH']}"}

    def run(*args: str) -> int:
        return subprocess.run(
            ["bash", str(REPO_DIR / "os/installer/savia-app-install"), *args], env=env, capture_output=True
        ).returncode

    for action in ("apt-install", "apt-remove"):
        for bad in ("sudo-", "sudo+", "s.do", "-oDPkg::Pre-Invoke::=id", "--purge", "sudo/sid", "sudo:amd64", ""):
            assert run(action, "g++", bad) == 2, f"{action} deveria recusar {bad!r}"
        assert run(action) == 2
    assert not log.exists(), f"apt-get não podia ter rodado: {log.read_text()}"
    assert run("apt-install", "g++") == 0 and run("apt-remove", "sudo-ldap") == 0
    assert log.read_text().splitlines() == ["install -y --no-install-recommends -- g++", "remove -y -- sudo-ldap"]


def test_mesh_token(tmp: Path) -> None:
    placeholder = "troque-por-um-token-aleatorio-forte"
    res = subprocess.run(
        ["bash", str(REPO_DIR / "os/docker/entrypoint-node.sh")],
        env={**os.environ, "SAVIAOS_CLUSTER_TOKEN": placeholder}, capture_output=True, text=True,
    )
    assert res.returncode == 1 and "exemplo público" in res.stderr, res.stderr
    assert "SAVIAOS_CLUSTER_TOKEN=\n" in (REPO_DIR / "os/docker/.env.example").read_text(encoding="utf-8")
    for readme in ("README.md", "README.pt-BR.md", "README.es.md"):
        cmd = next(ln for ln in (REPO_DIR / readme).read_text(encoding="utf-8").splitlines() if "openssl rand" in ln)
        cwd = tmp / readme
        cwd.mkdir()
        (cwd / ".env.example").write_text(f"SAVIAOS_CLUSTER_TOKEN={placeholder}\n")
        subprocess.run(["bash", "-c", cmd], cwd=cwd, check=True)
        first = (cwd / ".env").read_text()
        assert re.fullmatch(r"SAVIAOS_CLUSTER_TOKEN=[0-9a-f]{48}\n", first), readme
        subprocess.run(["bash", "-c", cmd], cwd=cwd, check=True)
        assert (cwd / ".env").read_text() == first, f"{readme}: repetir o comando não pode trocar o token"


def test_default_password_marker() -> None:
    install = (REPO_DIR / "os/installer/install-savia.sh").read_text(encoding="utf-8")
    autostart = (REPO_DIR / "os/installer/labwc/autostart").read_text(encoding="utf-8")
    marker = re.search(r"^  chage -d (\S+) ", install, re.M)
    assert marker and marker[1] != "0" and f"' {marker[1]} '" in autostart
    # O SSH precisa estar fechado antes de o openssh-server ser instalado
    assert install.index("10-savia-default-password.conf") < install.index("apt-get install")


def test_utm_payload() -> None:
    txt = (REPO_DIR / "os/utm/build-utm.sh").read_text(encoding="utf-8")
    assert "${ROOT}" not in txt
    for src in re.findall(r"/work/((?:os/installer|catalog)/[^\s\"]+)", txt):
        assert list(REPO_DIR.glob(src)), f"build-utm.sh copia arquivo inexistente: {src}"
    assert "/work/os/installer/savia_*.py" in txt
    for page in (REPO_DIR / "os/installer").glob("savia-*.html"):
        assert page.name in txt, f"build-utm.sh não copia {page.name}"


def main() -> int:
    for test in (test_updater_config, test_updater_reports_signature_policy, test_settings_api_keeps_saved_channel, test_app_install_rejects_apt_syntax, test_mesh_token):
        with tempfile.TemporaryDirectory(prefix="savia-install-") as td:
            test(Path(td))
        print(f"[PASS] {test.__name__}")
    for test in (test_default_password_marker, test_utm_payload):
        test()
        print(f"[PASS] {test.__name__}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

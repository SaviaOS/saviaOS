#!/usr/bin/env python3
"""Padrões fracos: senha pública, imagem UTM e worker GPU. Roda sem root, sem rede e sem desktop."""
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_DIR = Path(__file__).resolve().parent.parent
sys.dont_write_bytecode = True


def stubs(tmp: Path, **scripts: str) -> Path:
    bin_dir = tmp / "bin"
    bin_dir.mkdir(exist_ok=True)
    for name, body in scripts.items():
        path = bin_dir / name
        path.write_text(f"#!/bin/sh\n{body}\n")
        path.chmod(0o755)
    return bin_dir


def test_password_prompt_reopens(tmp: Path) -> None:
    autostart = (REPO_DIR / "os/installer/labwc/autostart").read_text(encoding="utf-8")
    block = autostart[autostart.index("# 4. "):]
    log = tmp / "foot.log"
    log.touch()
    # A janela é fechada sem trocar a senha na 1ª vez; a marca só some depois da 2ª
    bin_dir = stubs(
        tmp, foot=f'echo x >> "{log}"', sleep="exit 0",
        passwd=f'[ "$(grep -c x "{log}")" -ge 2 ] && echo "u P 2026-01-01" || echo "u P 1970-01-02 0"',
    )
    subprocess.run(["sh", "-c", block + "\nwait"], env={**os.environ, "PATH": f"{bin_dir}:{os.environ['PATH']}"}, check=True, timeout=30)
    assert log.read_text().count("x") == 2, "fechar a janela não pode dispensar a troca da senha"


def test_utm_defaults(tmp: Path) -> None:
    txt = (REPO_DIR / "os/utm/build-utm.sh").read_text(encoding="utf-8")
    assert "NOPASSWD" not in txt, "sudo deve pedir senha"
    assert "chage -d 1970-01-02 saviaos" in txt, "senha pública sem pedido de troca"
    assert "PasswordAuthentication yes" not in txt, "SSH por senha deve ser opt-in"
    assert "resolved ssh " not in txt and '-e SAVIAOS_UTM_SSH="${SAVIAOS_UTM_SSH:-0}"' in txt, "SSH deve ser opt-in"


def run_worker(tmp: Path, tailscale: str, **env: str) -> tuple[str, str, dict]:
    bin_dir = stubs(
        tmp, ollama="exit 0", curl="exit 0", ip="exit 1", ipconfig="echo 192.0.2.10", tailscale=tailscale,
        python3=f'case "$1" in *savia-ui-server.py) echo "BIND=$SAVIAOS_HOST"; exit 0;; esac\nexec "{sys.executable}" "$@"',
    )
    base = {k: v for k, v in os.environ.items() if not k.startswith("SAVIAOS_")}
    res = subprocess.run(
        ["bash", str(REPO_DIR / "scripts/start-gpu-mesh-worker.sh"), "m", "7778"],
        env={**base, "HOME": str(tmp), "PATH": f"{bin_dir}:{os.environ['PATH']}", **env},
        capture_output=True, text=True, timeout=60,
    )
    assert res.returncode == 0, res.stderr
    bind = res.stdout.rsplit("BIND=", 1)[1].strip()
    mesh = tmp / ".config/saviaos/mesh.json"
    return res.stdout + res.stderr, bind, json.loads(mesh.read_text()) if mesh.exists() else {}


def test_worker_bind_token_and_sharing(tmp: Path) -> None:
    out, bind, cfg = run_worker(tmp, "echo 100.64.0.7")
    assert bind == "100.64.0.7", f"escutando em {bind}"
    assert cfg["cluster_token"] not in out, "o token do cluster não pode ser impresso"
    assert cfg["share_compute"] is False, "compartilhamento não pode ser persistido sem opt-in"
    assert run_worker(tmp, "exit 1")[1] == "127.0.0.1", "sem VPN, só loopback"
    assert run_worker(tmp, "exit 1", SAVIAOS_HOST="192.0.2.10")[1] == "192.0.2.10"
    out, _, cfg = run_worker(tmp, "exit 1", SAVIAOS_PERSIST_SHARE="1")
    assert cfg["share_compute"] is True and cfg["cluster_token"] not in out


def test_node_only_shares_without_persisted_flag(tmp: Path) -> None:
    os.environ["HOME"] = str(tmp)
    sys.path.insert(0, str(REPO_DIR / "os/installer"))
    spec = importlib.util.spec_from_file_location("savia_ui_server", REPO_DIR / "os/installer/savia-ui-server.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    cfg = {"share_compute": False, "cluster_token": "t" * 48}
    os.environ.pop("SAVIAOS_NODE_ONLY", None)
    assert mod.check_remote_compute_policy(cfg) == (False, "compute_sharing_disabled")
    os.environ["SAVIAOS_NODE_ONLY"] = "1"
    assert mod.check_remote_compute_policy(cfg) == (True, "ok"), "nó dedicado recusou compute"


def main() -> int:
    failed = 0
    for test in (test_password_prompt_reopens, test_utm_defaults, test_worker_bind_token_and_sharing, test_node_only_shares_without_persisted_flag):
        with tempfile.TemporaryDirectory(prefix="savia-exposure-") as td:
            try:
                test(Path(td))
                print(f"[PASS] {test.__name__}")
            except Exception as exc:
                failed += 1
                print(f"[FAIL] {test.__name__}: {str(exc)[:200]}")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Local API auth: token survives restarts, OAuth callback accepts cross-site, other local users are refused.

The cross-user check needs Linux and root (it starts the server as one user and calls it as another):
  docker run --rm -v "$PWD:/repo:ro" python:3.13-slim python3 /repo/scripts/test-local-api-auth.py
"""
import contextlib
import http.client
import importlib.util
import json
import multiprocessing
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

SERVER_PY = Path(__file__).resolve().parent.parent / "os/installer/savia-ui-server.py"
IS_LINUX = sys.platform.startswith("linux")
SERVER_UID, OTHER_UID = 12001, 12002
CROSS_SITE = {"Sec-Fetch-Site": "cross-site"}


def request(port, path, method="GET", body=None, headers=None):
    """(status, body); status 0 means the server closed the connection without answering."""
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.request(method, path, body, headers or {})
        res = conn.getresponse()
        return res.status, res.read().decode("utf-8", "replace")
    except (http.client.RemoteDisconnected, ConnectionResetError, BrokenPipeError):
        return 0, ""
    finally:
        conn.close()


def as_user(uid, port, path):
    code = (
        "import http.client,sys\n"
        "c=http.client.HTTPConnection('127.0.0.1',int(sys.argv[1]),timeout=5)\n"
        "try:\n c.request('GET',sys.argv[2]); r=c.getresponse(); print(r.status, r.read().decode())\n"
        "except (http.client.RemoteDisconnected,ConnectionResetError,BrokenPipeError): print('0')\n"
    )
    out = subprocess.run([sys.executable, "-c", code, str(port), path], user=uid, group=uid, extra_groups=[],
                         cwd="/", capture_output=True, text=True, check=True).stdout
    return int(out.split()[0]), out


@contextlib.contextmanager
def server(home, uid=None):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    env = {k: v for k, v in os.environ.items() if not k.startswith("SAVIA")}
    env.update(HOME=str(home), SAVIAOS_WEB_ROOT=str(SERVER_PY.parent), SAVIAOS_PORT=str(port),
               SAVIAOS_OLLAMA_URL="http://127.0.0.1:9", PYTHONDONTWRITEBYTECODE="1")
    who = {} if uid is None else {"user": uid, "group": uid, "extra_groups": []}
    proc = subprocess.Popen([sys.executable, str(SERVER_PY)], env=env, cwd="/",
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, **who)
    try:
        for _ in range(100):
            with socket.socket() as s:
                if s.connect_ex(("127.0.0.1", port)) == 0:
                    break
            assert proc.poll() is None, "server exited"
            time.sleep(0.1)
        else:
            raise AssertionError("server did not start")
        yield port
    finally:
        proc.terminate()
        proc.wait(timeout=10)


def load_module(home):
    os.environ["HOME"] = str(home)
    os.environ.pop("SAVIAOS_LOCAL_API_TOKEN", None)
    spec = importlib.util.spec_from_file_location("savia_ui_auth_test", str(SERVER_PY))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_token_survives_restart(home):
    tok_file = home / ".config/saviaos/local_token"
    with server(home):
        first = tok_file.read_text().strip()
    with server(home) as port:
        assert tok_file.read_text().strip() == first, "token changed on restart"
        hdrs = {"Content-Type": "application/json", "X-Savia-Local": first}
        code, _ = request(port, "/api/settings/mesh", "POST", json.dumps({"share_compute": False}), hdrs)
        assert code == 200, f"open page lost write access after restart: {code}"


def test_untrusted_token_file_is_replaced(mod):
    path, good = mod.LOCAL_TOKEN_PATH, "a" * 64
    path.write_text(good)
    path.chmod(0o600)
    assert mod.ensure_local_api_token() == good, "valid file must be reused"
    for label, content, mode in (("empty", "", 0o600), ("malformed", "abc", 0o600), ("readable", good, 0o644)):
        path.write_text(content)
        path.chmod(mode)
        tok = mod.ensure_local_api_token()
        assert len(tok) == 64 and tok != good, f"{label} token file was trusted"
        assert path.read_text().strip() == tok and path.stat().st_mode & 0o777 == 0o600, label
    target = path.with_name("planted")
    target.write_text(good)
    target.chmod(0o600)
    path.unlink()
    path.symlink_to(target)
    assert mod.ensure_local_api_token() != good and not path.is_symlink(), "symlinked token was trusted"


def _start(mod, barrier, out):
    barrier.wait()
    out.put(mod.ensure_local_api_token())


def test_concurrent_starts_agree(mod):
    ctx = multiprocessing.get_context("fork")
    for _ in range(15):
        mod.LOCAL_TOKEN_PATH.unlink(missing_ok=True)
        barrier, out = ctx.Barrier(8), ctx.Queue()
        procs = [ctx.Process(target=_start, args=(mod, barrier, out)) for _ in range(8)]
        for p in procs:
            p.start()
        toks = {out.get(timeout=20) for _ in procs}
        for p in procs:
            p.join()
        assert toks == {mod.LOCAL_TOKEN_PATH.read_text().strip()}, f"{len(toks)} different tokens"


def test_oauth_callback_cross_site(home):
    with server(home) as port:
        cb = "/api/mcp/oauth/callback"
        code, body = request(port, f"{cb}?code=x&state=forged", headers=CROSS_SITE)
        assert code == 400 and "Sessão OAuth expirada ou inválida" in body, f"callback blocked or state unchecked: {code}"
        code, body = request(port, f"{cb}?error=%3Cscript%3Ex", headers=CROSS_SITE)
        assert code == 400 and "<script>x" not in body, "provider error must be escaped"
        for path in ("/api/status", f"{cb}/", f"{cb}/../../../status"):
            assert request(port, path, headers=CROSS_SITE)[0] == 403, f"{path} must stay blocked"
        assert request(port, cb, headers={**CROSS_SITE, "Host": "evil.example"})[0] == 403


def test_peer_lookup(mod):
    """Every loopback family resolves to our own UID, and any other UID or an unknown socket is refused."""
    for family, bind, connect in ((socket.AF_INET, "127.0.0.1", "127.0.0.1"), (socket.AF_INET6, "::1", "::1"),
                                  (socket.AF_INET6, "::", "127.0.0.1")):
        try:
            srv = socket.socket(family)
            if bind == "::":
                srv.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            srv.bind((bind, 0))
        except OSError as exc:
            assert family == socket.AF_INET6, exc
            print(f"[NOT RUN] peer lookup on {bind}: {exc}")
            continue
        srv.listen()
        with srv, socket.create_connection((connect, srv.getsockname()[1])) as cli:
            conn, peer = srv.accept()
            with conn:
                local = conn.getsockname()
                assert mod._peer_is_same_user(peer, local), f"own socket refused on {bind}"
                real = os.geteuid
                os.geteuid = lambda: real() + 1
                try:
                    assert not mod._peer_is_same_user(peer, local), f"other UID accepted on {bind}"
                finally:
                    os.geteuid = real
                cli.close()
                assert not mod._peer_is_same_user(peer, local), "closed client must fail closed"


def test_other_user_refused(home):
    os.chown(home, SERVER_UID, SERVER_UID)
    with server(home, SERVER_UID) as port:
        token = (home / ".config/saviaos/local_token").read_text().strip()
        for path in ("/", "/api/status", "/api/chats"):
            code, body = as_user(SERVER_UID, port, path)
            assert code == 200, f"owner refused on {path}: {code}"
            if path == "/":
                assert token in body
            code, body = as_user(OTHER_UID, port, path)
            assert code == 0 and token not in body, f"other user got {path}: {code}"


def main():
    old_umask = os.umask(0o022)
    failed = []

    def run(test, *args):
        try:
            test(*args)
            print(f"[PASS] {test.__name__}")
        except Exception as exc:
            failed.append(test.__name__)
            print(f"[FAIL] {test.__name__}: {type(exc).__name__}: {exc}")

    with tempfile.TemporaryDirectory(prefix="savia-auth-") as td:
        homes = [Path(td, n) for n in ("restart", "oauth", "users", "module")]
        os.chmod(td, 0o755)
        for h in homes:
            h.mkdir()
        run(test_token_survives_restart, homes[0])
        run(test_oauth_callback_cross_site, homes[1])
        mod = load_module(homes[3])
        run(test_untrusted_token_file_is_replaced, mod)
        run(test_concurrent_starts_agree, mod)
        if IS_LINUX:
            run(test_peer_lookup, mod)
        else:
            print("[NOT RUN] test_peer_lookup: needs Linux")
        if IS_LINUX and os.geteuid() == 0:
            run(test_other_user_refused, homes[2])
        else:
            print("[NOT RUN] test_other_user_refused: needs Linux and root")
    os.umask(old_umask)
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())

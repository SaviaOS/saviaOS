#!/usr/bin/env python3
"""SaviaOS Native Mini App Store Engine (zero nginx, zero npx/Node).

Provides:
- Curated standard catalog of 25 everyday Linux apps (ARM64 + x86_64 aware)
- Native `apt-cache search` for any standard Debian package
- Background 1-click install / remove job tracker via `/usr/local/bin/savia-app-install`
- Real original desktop icon resolution + focus-to-front app launching via `savia_apps`
"""
from __future__ import annotations

import os
import platform
import re
import shutil
import subprocess
import threading
import time
import urllib.parse
import uuid
from pathlib import Path
from typing import Any

import savia_apps

_PKG_RE = re.compile(r"^[a-z0-9][a-z0-9+.-]{0,62}[a-z0-9+.]$")
_INSTALLER_BIN = Path("/usr/local/bin/savia-app-install")

_JOBS_LOCK = threading.Lock()
STORE_JOBS: dict[str, dict[str, Any]] = {}


def system_arch() -> str:
    try:
        out = subprocess.check_output(["dpkg", "--print-architecture"], text=True, timeout=1.5, stderr=subprocess.DEVNULL).strip()
        if out:
            return out
    except Exception:
        pass
    m = platform.machine().lower()
    if m in ("aarch64", "arm64"):
        return "arm64"
    return "amd64"


# Curated standard everyday apps — 100% native (APT or official vendor .deb), zero nginx/npx!
CATALOG: list[dict[str, Any]] = [
    # --- Internet & Comunicação ---
    {
        "id": "firefox", "name": "Firefox", "category": "internet", "featured": True,
        "desc": "Navegador rápido, privado e open-source da Mozilla.",
        "install_kind": "apt", "packages": ["firefox-esr"], "bin": "firefox-esr",
        "app_id": "firefox-esr", "icon_hint": "firefox-esr", "accent": "#FF7139", "glyph": "FF",
    },
    {
        "id": "telegram", "name": "Telegram Desktop", "category": "internet", "featured": True,
        "desc": "Mensageiro leve, sincronizado na nuvem e com suporte Wayland nativo.",
        "install_kind": "apt", "packages": ["telegram-desktop"], "bin": "telegram-desktop",
        "app_id": "org.telegram.desktop", "icon_hint": "telegram", "accent": "#2AABEE", "glyph": "TG",
    },
    {
        "id": "thunderbird", "name": "Thunderbird", "category": "internet", "featured": False,
        "desc": "Cliente completo de e-mail, calendário e contatos.",
        "install_kind": "apt", "packages": ["thunderbird"], "bin": "thunderbird",
        "app_id": "thunderbird", "icon_hint": "thunderbird", "accent": "#0A84FF", "glyph": "TB",
    },
    {
        "id": "transmission", "name": "Transmission", "category": "internet", "featured": False,
        "desc": "Cliente BitTorrent minimalista e muito leve.",
        "install_kind": "apt", "packages": ["transmission-gtk"], "bin": "transmission-gtk",
        "app_id": "transmission-gtk", "icon_hint": "transmission", "accent": "#D70022", "glyph": "TR",
    },
    {
        "id": "filezilla", "name": "FileZilla", "category": "internet", "featured": False,
        "desc": "Cliente FTP, FTPS e SFTP gráfico clássico.",
        "install_kind": "apt", "packages": ["filezilla"], "bin": "filezilla",
        "app_id": "filezilla", "icon_hint": "filezilla", "accent": "#BF0000", "glyph": "FZ",
    },

    # --- Desenvolvimento ---
    {
        "id": "vscode", "name": "Visual Studio Code", "category": "dev", "featured": True,
        "desc": "Editor de código oficial da Microsoft (.deb nativo ARM64 e x86_64).",
        "install_kind": "script", "script_cmd": "install-vscode", "packages": ["code"], "bin": "code",
        "app_id": "code", "icon_hint": "vscode", "accent": "#007ACC", "glyph": "VS",
    },
    {
        "id": "sqlitebrowser", "name": "DB Browser for SQLite", "category": "dev", "featured": False,
        "desc": "Interface visual para criar, consultar e editar bancos SQLite.",
        "install_kind": "apt", "packages": ["sqlitebrowser"], "bin": "sqlitebrowser",
        "app_id": "sqlitebrowser", "icon_hint": "sqlitebrowser", "accent": "#3B82F6", "glyph": "DB",
    },
    {
        "id": "neovim", "name": "Neovim", "category": "dev", "featured": False,
        "desc": "Editor moderno extensível em Lua para terminal.",
        "install_kind": "apt", "packages": ["neovim"], "bin": "nvim", "terminal": True,
        "app_id": "nvim", "icon_hint": "nvim", "accent": "#57A143", "glyph": "NV",
    },
    {
        "id": "git-cli", "name": "Git + GitHub CLI (gh)", "category": "dev", "featured": False,
        "desc": "Controle de versão Git e CLI oficial do GitHub.",
        "install_kind": "apt", "packages": ["git", "gh"], "bin": "gh", "terminal": True,
        "app_id": "gh", "icon_hint": "git", "accent": "#F05032", "glyph": "GH",
    },
    {
        "id": "podman", "name": "Podman Containers", "category": "dev", "featured": False,
        "desc": "Containers compatíveis com Docker sem daemon root.",
        "install_kind": "apt", "packages": ["podman"], "bin": "podman", "terminal": True,
        "app_id": "podman", "icon_hint": "utilities-terminal", "accent": "#892CA0", "glyph": "PM",
    },

    # --- Produtividade & Notas ---
    {
        "id": "obsidian", "name": "Obsidian", "category": "productivity", "featured": True,
        "desc": "Base de conhecimento local em Markdown com grafo de notas (.deb oficial).",
        "install_kind": "script", "script_cmd": "install-obsidian", "packages": ["obsidian"], "bin": "obsidian",
        "app_id": "obsidian", "icon_hint": "obsidian", "accent": "#7C3AED", "glyph": "OB",
    },
    {
        "id": "libreoffice", "name": "LibreOffice", "category": "productivity", "featured": True,
        "desc": "Suíte completa de escritório (Writer, Calc e Impress) compatível com DOCX/XLSX.",
        "install_kind": "apt", "packages": ["libreoffice"], "bin": "libreoffice",
        "app_id": "libreoffice-startcenter", "icon_hint": "libreoffice-startcenter", "accent": "#18A303", "glyph": "LO",
    },
    {
        "id": "keepassxc", "name": "KeePassXC", "category": "productivity", "featured": True,
        "desc": "Cofre de senhas local criptografado (zero nuvem obrigatória).",
        "install_kind": "apt", "packages": ["keepassxc"], "bin": "keepassxc",
        "app_id": "org.keepassxc.KeePassXC", "icon_hint": "keepassxc", "accent": "#6CAC4D", "glyph": "KP",
    },
    {
        "id": "calculator", "name": "Calculadora", "category": "productivity", "featured": False,
        "desc": "Calculadora científica, financeira e programador nativa.",
        "install_kind": "apt", "packages": ["gnome-calculator"], "bin": "gnome-calculator",
        "app_id": "org.gnome.Calculator", "icon_hint": "org.gnome.Calculator", "accent": "#0EA5E9", "glyph": "+=",
    },
    {
        "id": "evince", "name": "Evince Leitor PDF", "category": "productivity", "featured": False,
        "desc": "Visualizador rápido e leve para arquivos PDF e documentos.",
        "install_kind": "apt", "packages": ["evince"], "bin": "evince",
        "app_id": "org.gnome.Evince", "icon_hint": "org.gnome.Evince", "accent": "#E11D48", "glyph": "PDF",
    },

    # --- Mídia & Design ---
    {
        "id": "vlc", "name": "VLC Media Player", "category": "media", "featured": True,
        "desc": "Reprodutor universal que abre praticamente qualquer vídeo ou áudio.",
        "install_kind": "apt", "packages": ["vlc"], "bin": "vlc",
        "app_id": "vlc", "icon_hint": "vlc", "accent": "#FF8800", "glyph": "VLC",
    },
    {
        "id": "gimp", "name": "GIMP", "category": "media", "featured": True,
        "desc": "Editor profissional de imagens e retoque fotográfico open-source.",
        "install_kind": "apt", "packages": ["gimp"], "bin": "gimp",
        "app_id": "gimp", "icon_hint": "gimp", "accent": "#5C5543", "glyph": "GP",
    },
    {
        "id": "inkscape", "name": "Inkscape", "category": "media", "featured": False,
        "desc": "Editor de ilustração vetorial SVG profissional.",
        "install_kind": "apt", "packages": ["inkscape"], "bin": "inkscape",
        "app_id": "org.inkscape.Inkscape", "icon_hint": "org.inkscape.Inkscape", "accent": "#18181B", "glyph": "IK",
    },
    {
        "id": "krita", "name": "Krita", "category": "media", "featured": False,
        "desc": "Pintura digital e ilustração profissional.",
        "install_kind": "apt", "packages": ["krita"], "bin": "krita",
        "app_id": "org.kde.krita", "icon_hint": "krita", "accent": "#3B82F6", "glyph": "KR",
    },
    {
        "id": "obs", "name": "OBS Studio", "category": "media", "featured": True,
        "desc": "Gravação de tela e streaming profissional com suporte Wayland.",
        "install_kind": "apt", "packages": ["obs-studio"], "bin": "obs",
        "app_id": "com.obsproject.Studio", "icon_hint": "com.obsproject.Studio", "accent": "#302E31", "glyph": "OBS",
    },
    {
        "id": "audacity", "name": "Audacity", "category": "media", "featured": False,
        "desc": "Gravador e editor multipista de áudio.",
        "install_kind": "apt", "packages": ["audacity"], "bin": "audacity",
        "app_id": "audacity", "icon_hint": "audacity", "accent": "#0056B3", "glyph": "AU",
    },
    {
        "id": "blender", "name": "Blender 3D", "category": "media", "featured": False,
        "desc": "Modelagem 3D, animação, escultura e renderização.",
        "install_kind": "apt", "packages": ["blender"], "bin": "blender",
        "app_id": "blender", "icon_hint": "blender", "accent": "#EA7600", "glyph": "3D",
    },

    # --- Sistema & Rede ---
    {
        "id": "tailscale", "name": "Tailscale VPN Mesh", "category": "system", "featured": True,
        "desc": "Rede privada WireGuard zero-config para conectar seus peers SaviaOS de qualquer lugar.",
        "install_kind": "script", "script_cmd": "install-tailscale", "packages": ["tailscale"], "bin": "tailscale", "terminal": True,
        "app_id": "tailscale", "icon_hint": "network-vpn", "accent": "#4F46E5", "glyph": "TS",
    },
    {
        "id": "flameshot", "name": "Flameshot Captura", "category": "system", "featured": False,
        "desc": "Captura de tela com setas, texto e anotações rápidas.",
        "install_kind": "apt", "packages": ["flameshot"], "bin": "flameshot",
        "app_id": "org.flameshot.Flameshot", "icon_hint": "org.flameshot.Flameshot", "accent": "#A855F7", "glyph": "FS",
    },
    {
        "id": "gparted", "name": "GParted Discos", "category": "system", "featured": False,
        "desc": "Gerenciador gráfico de partições e discos.",
        "install_kind": "apt", "packages": ["gparted"], "bin": "gparted",
        "app_id": "gparted", "icon_hint": "gparted", "accent": "#E55935", "glyph": "HD",
    },
    {
        "id": "btop", "name": "btop Monitor", "category": "system", "featured": False,
        "desc": "Monitor visual de CPU, RAM, disco e rede no terminal.",
        "install_kind": "apt", "packages": ["btop"], "bin": "btop", "terminal": True,
        "app_id": "btop", "icon_hint": "btop", "accent": "#10B981", "glyph": "BT",
    },
]

CATALOG_BY_ID = {a["id"]: a for a in CATALOG}


def _dpkg_installed_set() -> set[str]:
    try:
        out = subprocess.check_output(
            ["dpkg-query", "-W", "-f=${Status}\t${Package}\n"],
            text=True, timeout=3.0, stderr=subprocess.DEVNULL,
        )
        res: set[str] = set()
        for ln in out.splitlines():
            if ln.startswith("install ok installed\t"):
                res.add(ln.split("\t", 1)[1].strip())
        return res
    except Exception:
        return set()


def _is_app_installed(app: dict[str, Any], dpkg_set: set[str]) -> bool:
    for pkg in app.get("packages") or []:
        if pkg in dpkg_set:
            return True
    b = app.get("bin") or ""
    if b and shutil.which(b):
        return True
    return False


def get_catalog_view() -> dict[str, Any]:
    dpkg_set = _dpkg_installed_set()
    arch = system_arch()
    items = []
    with _JOBS_LOCK:
        active_by_target = {j["target_id"]: dict(j) for j in STORE_JOBS.values() if j["status"] == "running"}
    for app in CATALOG:
        installed = _is_app_installed(app, dpkg_set)
        icon_url = ""
        # Always resolve original/system brand icon (hicolor / flatpak / pixmaps / Papirus) even before install!
        for cand_ic in (app.get("icon_hint"), app.get("app_id"), app.get("id"), app.get("bin")):
            if not cand_ic:
                continue
            resolved = savia_apps.resolve_original_icon_path(str(cand_ic))
            if resolved:
                icon_url = f"/api/apps/icon?name={urllib.parse.quote(str(cand_ic))}"
                break
        items.append({
            **app,
            "installed": installed,
            "icon_url": icon_url,
            "job": active_by_target.get(app["id"]),
        })
    return {
        "ok": True,
        "arch": arch,
        "total": len(items),
        "installed_count": sum(1 for i in items if i["installed"]),
        "items": items,
        "jobs": list_jobs(),
    }


def get_installed_desktop_apps() -> dict[str, Any]:
    entries = savia_apps.scan_desktop_entries(force=True)
    out = []
    for e in entries:
        ic_key = e.get("icon") or e.get("wm_class") or e.get("id") or ""
        resolved = savia_apps.resolve_original_icon_path(ic_key)
        out.append({
            "id": e["id"],
            "name": e["name"],
            "comment": e.get("comment") or "",
            "bin": e.get("bin") or "",
            "exec": e.get("exec") or [],
            "wm_class": e.get("wm_class") or e["id"],
            "terminal": bool(e.get("terminal")),
            "icon_url": f"/api/apps/icon?name={urllib.parse.quote(ic_key)}" if resolved else "",
        })
    return {"ok": True, "count": len(out), "items": out}


def search_apt_packages(query: str, limit: int = 24) -> dict[str, Any]:
    q = re.sub(r"[^a-zA-Z0-9.+_-]", " ", (query or "").strip())
    if len(q) < 2:
        return {"ok": True, "query": q, "items": []}
    dpkg_set = _dpkg_installed_set()
    try:
        out = subprocess.check_output(
            ["apt-cache", "search", "--", q],
            text=True, timeout=6.0, stderr=subprocess.DEVNULL,
        )
    except Exception as exc:
        return {"ok": False, "error": f"Falha na busca APT: {exc}", "items": []}
    items = []
    for line in out.splitlines():
        if " - " not in line:
            continue
        pkg, desc = line.split(" - ", 1)
        pkg = pkg.strip()
        if not _PKG_RE.match(pkg):
            continue
        # Filter out low-level dev/doc/lib noise unless explicitly searched
        if any(pkg.endswith(suf) for suf in ("-dev", "-dbg", "-dbgsym", "-doc", "-common", "-data")) and "-dev" not in q:
            continue
        if pkg.startswith("lib") and not q.lower().startswith("lib"):
            continue
        items.append({
            "id": f"apt:{pkg}",
            "pkg": pkg,
            "name": pkg,
            "desc": desc.strip(),
            "installed": pkg in dpkg_set,
        })
        if len(items) >= limit:
            break
    return {"ok": True, "query": q, "items": items}


def list_jobs() -> list[dict[str, Any]]:
    with _JOBS_LOCK:
        rows = sorted(STORE_JOBS.values(), key=lambda x: x["started_at"], reverse=True)[:12]
        return [dict(r) for r in rows]


def pkexec_error(returncode: int) -> str:
    """Mensagem para os códigos que o próprio pkexec devolve sem rodar o comando; vazio nos demais."""
    if returncode in (126, 127):
        return "Senha não confirmada. Se a janela de senha não abriu, saia da sessão e entre de novo."
    return ""


def _run_install_job(job_id: str, cmd: list[str]) -> None:
    try:
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
        )
        lines: list[str] = []
        pct = 12
        assert proc.stdout is not None
        for raw in proc.stdout:
            ln = raw.rstrip()
            if not ln:
                continue
            lines.append(ln)
            low = ln.lower()
            if "atualizando" in low or "hit:" in low or "get:" in low:
                pct = max(pct, 28)
            elif "baixando" in low or "fetched" in low or "reading database" in low:
                pct = max(pct, 52)
            elif "unpacking" in low or "desempacotando" in low:
                pct = max(pct, 74)
            elif "setting up" in low or "configurando" in low or "processing triggers" in low:
                pct = max(pct, 88)
            elif "[savia-store] done" in low:
                pct = 100
            with _JOBS_LOCK:
                if job_id in STORE_JOBS:
                    STORE_JOBS[job_id]["pct"] = pct
                    STORE_JOBS[job_id]["last_line"] = ln[-140:]
                    STORE_JOBS[job_id]["log"] = "\n".join(lines[-40:])
        rc = proc.wait()
        savia_apps.invalidate_caches()
        # Gently signal dock to refresh icons/running state (scoped to current UID)
        subprocess.run(
            ["pkill", "-USR2", "-u", str(os.getuid()), "-f", r"^([^ ]*/)?python3(\.[0-9]+)? /usr/local/bin/(savia|aios)-dock($| )"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        with _JOBS_LOCK:
            if job_id in STORE_JOBS:
                STORE_JOBS[job_id]["status"] = "done" if rc == 0 else "error"
                STORE_JOBS[job_id]["pct"] = 100 if rc == 0 else pct
                STORE_JOBS[job_id]["returncode"] = rc
                if cmd[0] == "pkexec" and pkexec_error(rc):
                    STORE_JOBS[job_id]["last_line"] = pkexec_error(rc)
                STORE_JOBS[job_id]["finished_at"] = time.time()
    except Exception as exc:
        with _JOBS_LOCK:
            if job_id in STORE_JOBS:
                STORE_JOBS[job_id]["status"] = "error"
                STORE_JOBS[job_id]["last_line"] = str(exc)
                STORE_JOBS[job_id]["finished_at"] = time.time()


def start_store_action(action: str, target_id: str) -> dict[str, Any]:
    """Starts an asynchronous install or remove job using /usr/local/bin/savia-app-install."""
    if not _INSTALLER_BIN.is_file():
        return {"ok": False, "error": "Helper /usr/local/bin/savia-app-install não instalado neste sistema."}

    prefix = ["pkexec", str(_INSTALLER_BIN)] if (hasattr(os, "geteuid") and os.geteuid() != 0) else [str(_INSTALLER_BIN)]
    title = target_id

    if target_id.startswith("apt:"):
        pkg = target_id.split(":", 1)[1].strip()
        if not _PKG_RE.match(pkg):
            return {"ok": False, "error": "Nome de pacote APT inválido."}
        cmd = prefix + (["apt-install", pkg] if action == "install" else ["apt-remove", pkg])
        title = pkg
    else:
        app = CATALOG_BY_ID.get(target_id)
        if not app:
            return {"ok": False, "error": f"App não encontrado no catálogo: {target_id}"}
        title = app["name"]
        if action == "install":
            if app["install_kind"] == "script":
                cmd = prefix + [app["script_cmd"]]
            else:
                cmd = prefix + ["apt-install"] + list(app["packages"])
        elif action == "remove":
            cmd = prefix + ["apt-remove"] + list(app["packages"])
        else:
            return {"ok": False, "error": f"Ação inválida: {action}"}

    with _JOBS_LOCK:
        for j in STORE_JOBS.values():
            if j["status"] == "running":
                return {"ok": False, "error": f"Já existe uma instalação em andamento ({j['title']}). Aguarde terminar."}
        jid = uuid.uuid4().hex[:10]
        job = {
            "id": jid,
            "action": action,
            "target_id": target_id,
            "title": title,
            "status": "running",
            "pct": 8,
            "last_line": f"Iniciando {action} de {title}...",
            "log": "",
            "started_at": time.time(),
            "finished_at": None,
            "returncode": None,
        }
        STORE_JOBS[jid] = job

    th = threading.Thread(target=_run_install_job, args=(jid, cmd), daemon=True)
    th.start()
    return {"ok": True, "job": dict(job)}


def launch_store_app(app_id: str = "", desktop_id: str = "") -> dict[str, Any]:
    """Launches a catalog or installed desktop app and automatically brings its window to the front."""
    if app_id and app_id in CATALOG_BY_ID:
        app = CATALOG_BY_ID[app_id]
        # Prefer system-owned .desktop entries over user-writable ~/.local/share/applications
        home_apps = str((Path.home() / ".local/share/applications").resolve())
        cand_ids = {str(x).lower() for x in (app.get("app_id"), app.get("bin")) if x}
        entry = None
        for e in savia_apps.scan_desktop_entries():
            df = str(Path(e.get("desktop_file", "")).resolve())
            if df.startswith(home_apps + "/"):
                continue
            if {e["id"].lower(), e["bin"].lower(), e["wm_class"].lower()} & cand_ids:
                entry = e
                break
        if entry is None:
            entry = savia_apps.find_desktop_for_app_id(app.get("app_id") or app.get("bin") or "")
        if entry and entry.get("exec"):
            cmd = (["foot", "-e"] + entry["exec"]) if entry.get("terminal") else entry["exec"]
            return savia_apps.focus_or_launch(cmd, app_id=app.get("app_id", ""), wm_class=entry.get("wm_class", ""))
        b = app.get("bin") or ""
        if b and shutil.which(b):
            cmd = ["foot", "-e", b] if app.get("terminal") else [b]
            return savia_apps.focus_or_launch(cmd, app_id=app.get("app_id", ""))
        return {"ok": False, "error": f"{app['name']} ainda não está instalado."}

    if desktop_id:
        for e in savia_apps.scan_desktop_entries():
            if e["id"] == desktop_id:
                cmd = (["foot", "-e"] + e["exec"]) if e.get("terminal") else e["exec"]
                return savia_apps.focus_or_launch(cmd, app_id=e["id"], wm_class=e.get("wm_class", ""))
        return {"ok": False, "error": f"Aplicativo não encontrado: {desktop_id}"}

    return {"ok": False, "error": "Informe app_id ou desktop_id."}

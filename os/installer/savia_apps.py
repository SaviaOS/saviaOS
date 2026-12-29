#!/usr/bin/env python3
"""SaviaOS Desktop Apps, Original Icon Resolver & Focus-to-Front Helper (Wayland / labwc).

100% Python stdlib — shared by savia-dock, savia-launchpad, savia-hud, savia-store and savia-ui-server.
"""
from __future__ import annotations

import configparser
import os
import re
import shlex
import stat
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

ICON_DIR = Path("/usr/local/share/saviaos/icons")

_ALLOWED_ICON_EXTS = {".svg", ".png", ".xpm"}
_MAX_ICON_BYTES = 2 * 1024 * 1024
_MAX_ICON_CACHE = 512

DESKTOP_DIRS = [
    Path.home() / ".local/share/applications",
    Path("/usr/local/share/applications"),
    Path("/usr/share/applications"),
    Path.home() / ".local/share/flatpak/exports/share/applications",
    Path("/var/lib/flatpak/exports/share/applications"),
    Path("/var/lib/snapd/desktop/applications"),
]

# Search original vendor icon dirs FIRST (hicolor / flatpak / pixmaps), then themed fallbacks.
ICON_ROOTS = [
    Path.home() / ".local/share/icons/hicolor",
    Path.home() / ".local/share/flatpak/exports/share/icons/hicolor",
    Path("/var/lib/flatpak/exports/share/icons/hicolor"),
    Path("/usr/local/share/icons/hicolor"),
    Path("/usr/share/icons/hicolor"),
    Path("/usr/share/pixmaps"),
    Path("/usr/share/icons/Papirus"),
    Path("/usr/share/icons/Adwaita"),
]

ICON_SIZE_SUBDIRS = [
    "scalable/apps",
    "512x512/apps",
    "256x256/apps",
    "128x128/apps",
    "96x96/apps",
    "64x64/apps",
    "48x48/apps",
    "32x32/apps",
    "scalable/categories",
    "128x128/categories",
    "64x64/categories",
    "48x48/categories",
    "apps/scalable",
    "64x64/places",
]

BUILTIN_SAVIA_ICONS = {
    "org.aios.hud": "savia.svg",
    "org.saviaos.hud": "savia.svg",
    "org.aios.settings": "settings.svg",
    "org.saviaos.settings": "settings.svg",
    "org.aios.files": "files.svg",
    "org.saviaos.files": "files.svg",
    "org.aios.docs": "savia-docs.svg",
    "org.saviaos.docs": "savia-docs.svg",
    "org.aios.tasks": "tasks.svg",
    "org.saviaos.tasks": "tasks.svg",
    "org.aios.inbox": "chat.svg",
    "org.saviaos.inbox": "chat.svg",
    "org.aios.store": "store.svg",
    "org.saviaos.store": "store.svg",
    "foot": "terminal.svg",
    "pcmanfm": "files.svg",
    "ai.storyteller.artcraft-launcher": "artcraft.svg",
}

_DESKTOP_CACHE: dict[str, Any] = {"ts": 0.0, "entries": []}
_ICON_CACHE: dict[str, str] = {}
_CACHE_LOCK = threading.Lock()


def invalidate_caches() -> None:
    with _CACHE_LOCK:
        _DESKTOP_CACHE["ts"] = 0.0
        _ICON_CACHE.clear()


def wayland_env(base: dict[str, str] | None = None) -> dict[str, str]:
    env = dict(base if base is not None else os.environ)
    uid = os.getuid() if hasattr(os, "getuid") else 1000
    rt = env.get("XDG_RUNTIME_DIR") or f"/run/user/{uid}"
    env["XDG_RUNTIME_DIR"] = rt
    if not env.get("WAYLAND_DISPLAY"):
        rt_p = Path(rt)
        if rt_p.is_dir():
            for cand in sorted(rt_p.glob("wayland-*")):
                if not cand.name.endswith(".lock"):
                    env["WAYLAND_DISPLAY"] = cand.name
                    break
        env.setdefault("WAYLAND_DISPLAY", "wayland-0")
    env.setdefault("MOZ_ENABLE_WAYLAND", "1")
    return env


def wlr_list(env: dict[str, str] | None = None) -> list[tuple[str, str]]:
    try:
        out = subprocess.check_output(
            ["wlrctl", "toplevel", "list"],
            env=wayland_env(env),
            text=True,
            timeout=1.5,
            stderr=subprocess.DEVNULL,
        )
        items: list[tuple[str, str]] = []
        for line in out.splitlines():
            if ":" in line:
                aid, title = line.split(":", 1)
                items.append((aid.strip(), title.strip()))
        return items
    except Exception:
        return []


def focus_window(app_id: str, title: str = "", env: dict[str, str] | None = None) -> bool:
    """Unminimizes AND focuses a Wayland toplevel window on labwc so it always rises to the front."""
    if not app_id:
        return False
    wenv = wayland_env(env)
    sel = [f"app_id:{app_id}"]
    if title:
        sel.append(f"title:{title}")
    try:
        # Unminimize first (ignoring non-zero if already unminimized)
        subprocess.run(
            ["wlrctl", "toplevel", "unminimize", *sel],
            env=wenv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=1.5,
        )
        res = subprocess.run(
            ["wlrctl", "toplevel", "focus", *sel],
            env=wenv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=1.5,
        )
        if res.returncode != 0 and title:
            subprocess.run(
                ["wlrctl", "toplevel", "unminimize", f"app_id:{app_id}"],
                env=wenv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=1.5,
            )
            res = subprocess.run(
                ["wlrctl", "toplevel", "focus", f"app_id:{app_id}"],
                env=wenv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=1.5,
            )
        return res.returncode == 0
    except Exception:
        return False


def _matches_running(app_id: str, hints: set[str]) -> bool:
    a = (app_id or "").strip().lower()
    if not a:
        return False
    if a in hints:
        return True
    short = a.rsplit(".", 1)[-1]
    if short in hints:
        return True
    for h in hints:
        if h and (a == h or a.endswith("." + h) or h.endswith("." + a)):
            return True
    return False


def _watch_and_focus_new_window(
    before: list[tuple[str, str]],
    hints: set[str],
    env: dict[str, str],
) -> None:
    """Background watcher that brings a newly spawned app window straight to the front."""
    before_set = set(before)
    for delay in (0.25, 0.35, 0.5, 0.7, 1.0, 1.4):
        time.sleep(delay)
        after = wlr_list(env)
        # 1. Brand-new toplevel appeared
        for aid, title in reversed(after):
            if (aid, title) not in before_set:
                focus_window(aid, title, env=env)
                return
        # 2. Or matching hint is now present (e.g. single-instance app reused existing window)
        if hints:
            for aid, title in after:
                if _matches_running(aid, hints):
                    focus_window(aid, title, env=env)
                    return


def focus_or_launch(
    cmd: list[str],
    *,
    app_id: str = "",
    wm_class: str = "",
    env: dict[str, str] | None = None,
    force_new: bool = False,
) -> dict[str, Any]:
    """Focuses an already-open window matching the app, or launches it and brings the new window to the front."""
    wenv = wayland_env(env)
    wenv.setdefault("LIBGL_ALWAYS_SOFTWARE", "1")
    hints: set[str] = set()
    for cand in (app_id, wm_class):
        if cand:
            hints.add(cand.strip().lower())
    if cmd:
        exe = Path(cmd[0]).name.lower()
        if exe and exe not in ("env", "sh", "bash", "python3", "flatpak", "savia-hud", "aios-hud"):
            hints.add(exe)

    running = wlr_list(wenv)
    if not force_new and hints:
        for aid, title in running:
            if _matches_running(aid, hints):
                focus_window(aid, title, env=wenv)
                return {"ok": True, "action": "focused", "app_id": aid, "title": title}

    subprocess.Popen(
        cmd,
        env=wenv,
        start_new_session=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    th = threading.Thread(target=_watch_and_focus_new_window, args=(running, hints, wenv), daemon=True)
    th.start()
    return {"ok": True, "action": "launched", "cmd": cmd}


# -------------------- Desktop Entries & Original Icon Resolution --------------------

def scan_desktop_entries(force: bool = False) -> list[dict[str, Any]]:
    now = time.time()
    with _CACHE_LOCK:
        if not force and _DESKTOP_CACHE["entries"] and (now - _DESKTOP_CACHE["ts"] < 6.0):
            return list(_DESKTOP_CACHE["entries"])

    entries: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for d in DESKTOP_DIRS:
        if not d.is_dir():
            continue
        for f in sorted(d.glob("*.desktop")):
            stem = f.stem
            if stem.lower() in seen_ids:
                continue
            cp = configparser.ConfigParser(interpolation=None)
            try:
                cp.read(f, encoding="utf-8")
                if "Desktop Entry" not in cp:
                    continue
                e = cp["Desktop Entry"]
                if e.get("Type", "").strip() != "Application":
                    continue
                if e.get("Hidden", "").lower() == "true" or e.get("NoDisplay", "").lower() == "true":
                    continue
                name = (e.get("Name[pt_BR]") or e.get("Name[pt]") or e.get("Name") or "").strip()
                cmd_raw = (e.get("Exec") or "").strip()
                if not name or not cmd_raw:
                    continue
                _FC_RE = re.compile(r"(?<!%)%[fFuUdDnNickvm]")
                parts = []
                for p in shlex.split(cmd_raw):
                    if _FC_RE.fullmatch(p):
                        continue
                    cleaned = _FC_RE.sub("", p).replace("%%", "%")
                    if cleaned and not cleaned.endswith("="):
                        parts.append(cleaned)
                if not parts:
                    continue
                icon = (e.get("Icon") or "").strip()
                wm_class = (e.get("StartupWMClass") or "").strip()
                comment = (e.get("Comment[pt_BR]") or e.get("Comment[pt]") or e.get("Comment") or "").strip()
                cats = [c.strip() for c in (e.get("Categories") or "").split(";") if c.strip()]
                bin_name = Path(parts[0]).name if parts else ""
                seen_ids.add(stem.lower())
                entries.append({
                    "id": stem,
                    "desktop_file": str(f),
                    "name": name,
                    "comment": comment,
                    "exec": parts,
                    "bin": bin_name,
                    "icon": icon,
                    "wm_class": wm_class,
                    "categories": cats,
                    "terminal": e.get("Terminal", "").lower() == "true",
                })
            except Exception:
                continue

    with _CACHE_LOCK:
        _DESKTOP_CACHE["ts"] = now
        _DESKTOP_CACHE["entries"] = entries
    return list(entries)


def find_desktop_for_app_id(app_id: str) -> dict[str, Any] | None:
    aid = (app_id or "").strip().lower()
    if not aid:
        return None
    short = aid.rsplit(".", 1)[-1]
    entries = scan_desktop_entries()
    # Pass 1: exact id or StartupWMClass
    for e in entries:
        if e["id"].lower() == aid or e["wm_class"].lower() == aid:
            return e
    # Pass 2: binary match or suffix match (e.g., firefox-esr vs firefox, code vs code)
    for e in entries:
        if (
            e["bin"].lower() == aid
            or e["id"].lower() == short
            or e["wm_class"].lower() == short
            or e["bin"].lower() == short
            or e["id"].lower().endswith("." + aid)
            or aid.endswith("." + e["id"].lower())
        ):
            return e
    return None


def _allowed_icon_prefixes() -> tuple[Path, ...]:
    cands = [
        ICON_DIR,
        *ICON_ROOTS,
        Path("/usr/share"),
        Path("/usr/local/share"),
        Path("/var/lib/flatpak"),
        Path.home() / ".local/share/icons",
        Path.home() / ".local/share/flatpak",
        Path("/opt"),
    ]
    out: list[Path] = []
    for c in cands:
        try:
            rp = c.resolve()
            if rp not in out:
                out.append(rp)
        except OSError:
            continue
    return tuple(out)


def _is_safe_icon_file(p: Path) -> str:
    try:
        rp = p.resolve()
        if rp.suffix.lower() not in _ALLOWED_ICON_EXTS:
            return ""
        prefixes = _allowed_icon_prefixes()
        if not any(rp.is_relative_to(root) for root in prefixes):
            return ""
        st = rp.stat()
        if not stat.S_ISREG(st.st_mode) or st.st_size > _MAX_ICON_BYTES:
            return ""
        return str(rp)
    except OSError:
        return ""


def _search_icon_file_on_disk(icon_name: str) -> str:
    if not icon_name or "\x00" in icon_name:
        return ""
    # 1. Absolute path (original vendor icon directly referenced by .desktop, strictly under allowed icon roots)
    if os.path.isabs(icon_name):
        safe = _is_safe_icon_file(Path(icon_name))
        if safe:
            return safe
        for ext in (".svg", ".png", ".xpm"):
            safe = _is_safe_icon_file(Path(icon_name + ext))
            if safe:
                return safe
        return ""

    # Reject path separators or traversal in relative icon names
    if "/" in icon_name or "\\" in icon_name or ".." in icon_name:
        return ""

    # Clean potential extension for searching
    stem = Path(icon_name).stem if icon_name.endswith((".png", ".svg", ".xpm")) else icon_name
    names_to_try = [stem]
    if stem.lower() != stem:
        names_to_try.append(stem.lower())

    # 2. Search icon roots (hicolor / flatpak / pixmaps first -> preserves original app icon!)
    for root in ICON_ROOTS:
        if not root.is_dir():
            continue
        if root.name == "pixmaps":
            for nm in names_to_try:
                for ext in (".svg", ".png", ".xpm"):
                    safe = _is_safe_icon_file(root / f"{nm}{ext}")
                    if safe:
                        return safe
            continue
        for sub in ICON_SIZE_SUBDIRS:
            d = root / sub
            if not d.is_dir():
                continue
            for nm in names_to_try:
                for ext in (".svg", ".png", ".xpm"):
                    safe = _is_safe_icon_file(d / f"{nm}{ext}")
                    if safe:
                        return safe
    return ""


def resolve_original_icon_path(icon_or_app_id: str) -> str:
    """Resolves the highest-quality original icon file path (SVG/PNG) for any app_id or icon name."""
    key = (icon_or_app_id or "").strip()
    if not key or "\x00" in key:
        return ""
    with _CACHE_LOCK:
        cached = _ICON_CACHE.get(key)
        if cached is not None:
            return cached

    resolved = ""
    # 1. SaviaOS native apps keep their signature squircle SVG
    builtin_svg = BUILTIN_SAVIA_ICONS.get(key) or BUILTIN_SAVIA_ICONS.get(key.lower())
    if builtin_svg:
        resolved = _is_safe_icon_file(ICON_DIR / builtin_svg)

    # 2. Direct file/icon name search on disk
    if not resolved:
        resolved = _search_icon_file_on_disk(key)

    # 3. Lookup via .desktop entry for Wayland app_id / WMClass (e.g. firefox-esr, org.telegram.desktop, code)
    if not resolved:
        entry = find_desktop_for_app_id(key)
        if entry and entry.get("icon"):
            resolved = _search_icon_file_on_disk(entry["icon"])

    # 4. Also check Chromium/Chrome fallback if no system icon was found
    if not resolved and key.lower() in ("chromium", "chromium-browser", "google-chrome"):
        resolved = _is_safe_icon_file(ICON_DIR / "browser.svg")

    with _CACHE_LOCK:
        if len(_ICON_CACHE) >= _MAX_ICON_CACHE:
            _ICON_CACHE.pop(next(iter(_ICON_CACHE)), None)
        _ICON_CACHE[key] = resolved
    return resolved

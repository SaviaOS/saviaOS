<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/SaviaOS/.github/main/assets/savia-banner-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/SaviaOS/.github/main/assets/savia-banner-light.svg" />
    <img alt="Savia" src="https://raw.githubusercontent.com/SaviaOS/.github/main/assets/savia-banner-light.svg" width="100%" />
  </picture>
</p>

<p align="center">
  <strong>English</strong> · <a href="README.pt-BR.md">Português (Brasil)</a> · <a href="README.es.md">Español</a>
</p>

<p align="center">
  <strong>Savia</strong> — a clean, welcoming, AI-first Linux distribution built on <strong>Debian 13 (Trixie)</strong>.
</p>

<p align="center">
  <a href="https://github.com/SaviaOS/saviaOS/releases/latest"><img alt="Latest Release" src="https://img.shields.io/github/v/release/SaviaOS/saviaOS?color=E55935&label=SaviaOS&style=flat-square" /></a>
  <a href="https://github.com/SaviaOS/saviaOS/actions/workflows/release.yml"><img alt="Release Pipeline" src="https://img.shields.io/github/actions/workflow/status/SaviaOS/saviaOS/release.yml?label=Release%20CI&style=flat-square" /></a>
</p>

---

## Download Image (Official Releases)

Always download the latest release directly from [**GitHub Releases (`latest`)**](https://github.com/SaviaOS/saviaOS/releases/latest):

| Architecture | Where to use | Release Files |
| :--- | :--- | :--- |
| **Intel / AMD (`x86_64`)** | Intel / AMD PCs and laptops (UEFI and Legacy BIOS), VirtualBox, VMware, Proxmox | `saviaos-vX.Y.Z-intel-x86_64.iso` + `saviaos-update-vX.Y.Z-amd64.tar.gz` |
| **ARM64 (`aarch64`)** | Apple Silicon Macs (UTM / QEMU), ARM64 VMs and hardware (UEFI) | `saviaos-vX.Y.Z-arm64.iso` + `saviaos-update-vX.Y.Z-arm64.tar.gz` |

> Dedicated **Intel / x86_64** release is also available at [`v0.1.0-intel`](https://github.com/SaviaOS/saviaOS/releases/tag/v0.1.0-intel).
> Want to join the P2P Mesh or chat from **macOS or Windows** without installing Linux? Use [**Savia Companion**](https://github.com/SaviaOS/savia-companion).

Verify file integrity with `SHA256SUMS.txt` included in the release:

```bash
sha256sum -c --ignore-missing SHA256SUMS.txt
```

---

## Versioning & Automatic Updates (OTA)

**SaviaOS** uses **SemVer** (`VERSION` + `Cargo.toml` + `vX.Y.Z` tags on GitHub) with an automated pipeline in [`.github/workflows/release.yml`](.github/workflows/release.yml), categorized release notes in [`.github/release.yml`](.github/release.yml), and the native updater [`savia-update`](os/installer/savia-update):

- **Publish a new version with 1 command (automatically triggers CI + OTA + ISOs):**
  ```bash
  bash scripts/release.sh 0.1.2
  ```
  GitHub Actions runs tests, builds lightweight **OTA packages (`~3 MB`, `amd64` and `arm64`)**, builds full **ISOs (`intel-x86_64` and `arm64`)**, generates `SHA256SUMS.txt`, and publishes the Release automatically with changelog.
- **On an installed OS (OTA updates):**
  - Background root auto-updates are **off by default (opt-in)** (`auto_update: false`); apply on demand via **Settings → System** or terminal — with mandatory **Ed25519** (`SHA256SUMS.txt.sig` verified offline against `/etc/saviaos-release.pub`, fail-closed) and **SHA-256** verification, backups in `/var/lib/saviaos/backups/`, and instant rollback:
    ```bash
    savia-update status        # show current version and last check
    savia-update check         # check latest Release on GitHub
    sudo savia-update apply    # download, verify Ed25519 + SHA-256, and update
    sudo savia-update rollback # instantly revert to the previous version
    ```

---

## Beta Status (`v0.2.0`) · Real Architecture & Non-VPS P2P Security

Technical transparency for early adopters and auditors:

- **Strict Desktop vs P2P Mesh Isolation:** the desktop UI and local APIs bind strictly to **`127.0.0.1:7777`** (`systemd --user`, `UMask=0077`). The P2P Mesh plane (`savia-mesh-v2`) is **off by default (opt-in)** and listens on a dedicated **TLS 1.3 port (`:7778` dual-stack IPv6/IPv4)** with mandatory `cluster_token` (fail-closed), `node_id`-based SHA-256 pinning (DHCP-safe), zero unauthenticated inventory leaks on `/mesh/ping`, battery-aware pause, and a desktop concurrency semaphore to prevent OOM.
- **Default Host Hardening:** the ISO installs and enables **UFW (`deny incoming`)**, keeps `ssh` disabled at boot, and only allows `:7778` / `:50052` on VPN overlay interfaces (`tailscale0` / `wg0`). LAN UDP discovery is `OFF` by default and requires **HMAC-SHA256** signed beacons.
- **P2P Across NAT / CGNAT (No VPS Required):** connect your machines with **Tailscale** or **WireGuard** and pair with the `savia-peer://...` invite plus the cluster token (via **Settings → AI Engines** or `bash scripts/start-gpu-mesh-worker.sh` on a GPU Mac/PC). The script listens on the Tailscale/`wg0` address (only `127.0.0.1` without one; set `SAVIAOS_HOST` to choose), never prints the cluster token (read `cluster_token` in `~/.config/saviaos/mesh.json`) and turns desktop sharing on only with `SAVIAOS_PERSIST_SHARE=1`.
- **Current Stack & Honest Security Scope:**
  - Official `x86_64` and `ARM64` release ISOs are built via [`os/installer/build-iso.sh`](os/installer/build-iso.sh) (`xorriso` + `cpio` remastering Debian 13 netinst); `os/mkosi.conf` is kept only as an experimental optional profile.
  - The local desktop bridge (`127.0.0.1:7777`) enforces a local `X-Savia-Local` token (`~/.config/saviaos/local_token`, `0600`), strict `Host` validation, `Content-Type: application/json`, and blocks `Origin: null` and cross-site requests.
  - Approved `shell_exec`, Python, and `solc` commands run inside Bubblewrap (`bwrap --unshare-all`, no network, no access to `~/.config/saviaos`, writable scope restricted to `/tmp` and `~/Documentos`), plus the Rust destructive-command blocklist (`src/sandbox.rs`).
  - Model downloads use the **Ollama OCI registry (SHA-256 verified)** and optional HTTP webseed (`aria2c`); BitTorrent/magnet P2P distribution only activates when verified magnet links and SHA-256 hashes are published in `catalog/models.json`.
  - The automated VM preseed (`preseed-auto.cfg`) creates the public `savia` / `savia` account: the desktop asks for a new password at every login until you change it, and SSH password login is turned off (`openssh-server` is installed but disabled on every ISO install); use the default interactive PC preseed (`preseed-pc.cfg`) on physical hardware.

---

## How to Install

### On a Real PC or Laptop (`saviaos-vX.Y.Z-intel-x86_64.iso`)
1. Flash the ISO to a USB drive (4 GB+) using **BalenaEtcher**, **Rufus** (DD/ISO mode), **Ventoy**, or `dd`:
   ```bash
   sudo dd if=saviaos-vX.Y.Z-intel-x86_64.iso of=/dev/sdX bs=4M status=progress oflag=sync
   ```
2. Boot from the USB drive (UEFI or Legacy BIOS; disable *Secure Boot* in BIOS if needed).
3. In the GRUB menu (UEFI), select **`Instalar SaviaOS X.Y.Z (PC / Notebook - Escolher Disco e Wi-Fi)`**:
   - Lets you choose **Wi-Fi/Ethernet**, create your **user/password**, and safely pick the **disk/partition** (never wipes disks without confirmation).
   - If the screen flickers or turns black on older or NVIDIA GPUs, use **`Modo Seguro Video nomodeset`**.
   - **Legacy BIOS** shows no menu: the PC installer above starts by itself after a few seconds. For the other modes, hold `Shift` at boot and type `savia-safe` (nomodeset) or `savia-auto` (automatic, wipes the disk) at the `boot:` prompt.
4. Once finished and rebooted, the machine boots straight into the **Savia** Wayland desktop.

> **Installation requirement:** an active internet connection (Wi-Fi or Ethernet), since the installer fetches up-to-date Debian 13 packages + `non-free-firmware` (Intel/AMD microcode, `iwlwifi`, SOF audio, Vulkan/VA-API) + the Wayland desktop stack.

### In a VM (UTM on Apple Silicon Mac, VirtualBox, QEMU)
- Select `saviaos-vX.Y.Z-arm64.iso` (Apple Silicon Mac) or `saviaos-vX.Y.Z-intel-x86_64.iso` (x86_64).
- In GRUB, you can pick **`Instalar SaviaOS X.Y.Z (Automatico - VM / Disco Dedicado)`** for a 100% unattended installation (default account: `savia` / password `savia`; the desktop asks you to change it at first login).

---

## What's Inside Savia 0.1

- **Clean Debian 13 Minimal base:** zero Snap, **PipeWire** audio, **Bubblewrap** and **Podman** isolation, **Flatpak (Flathub)** support, and **NetworkManager** + real hardware firmware.
- **Wayland desktop (`labwc`) with Terracota identity:** native top bar, Dock, grid Launchpad, live **Dark / Light** theme switching, and custom wallpapers (*Terracota Dusk* and *Alabaster Dawn*).
- **Savia Chat & Hybrid Brain:** editorial Markdown formatting with syntax highlighting, local **Ollama** + **Mesh** for remote nodes (with cluster token and RTT-based routing) + native slots for external official CLIs (`@antigravity`, `@codex`, `@claude`).
- **Documents & Productivity:** **Savia Docs** (local Markdown reader/editor, editable `.csv` spreadsheets, code viewer, and `.docx` preview/export via `pandoc`), **Evince** (PDF), and dedicated Web Apps for **Google Docs** and **Google Sheets**.

---

## Build Your Own ISOs from Source

On macOS it requires Docker. On Linux it runs natively, without Docker, on Debian/Ubuntu (run it as root if `xorriso`, `cpio` or `cargo` are missing, so it can install them with `apt`):

```bash
# Builds saviaos-vX.Y.Z-intel-x86_64.iso and saviaos-vX.Y.Z-arm64.iso + SHA256SUMS.txt
bash os/installer/build-iso.sh all

# Or individually:
bash os/installer/build-iso.sh amd64
bash os/installer/build-iso.sh arm64
```

To spin up only a **Mesh node in Docker** on a VPS:

```bash
cd os/docker
[ -f .env ] || (umask 077; echo "SAVIAOS_CLUSTER_TOKEN=$(openssl rand -hex 24)" > .env)
docker compose up -d --build
```

---

## Documentation

| Document | English | Português (Brasil) | Español |
| :--- | :--- | :--- | :--- |
| **Technical Architecture (RFC-001)** | [`docs/RFC-001-architecture.md`](docs/RFC-001-architecture.md) | [`docs/pt-BR/RFC-001-architecture.md`](docs/pt-BR/RFC-001-architecture.md) | [`docs/es/RFC-001-architecture.md`](docs/es/RFC-001-architecture.md) |
| **Project Overview** | [`docs/OVERVIEW.md`](docs/OVERVIEW.md) | [`docs/pt-BR/OVERVIEW.md`](docs/pt-BR/OVERVIEW.md) | [`docs/es/OVERVIEW.md`](docs/es/OVERVIEW.md) |
| **Terracota Brand Identity** | [`SaviaOS/.github/BRAND.md`](https://github.com/SaviaOS/.github/blob/main/BRAND.md) | [`BRAND.pt-BR.md`](https://github.com/SaviaOS/.github/blob/main/BRAND.pt-BR.md) | [`BRAND.es.md`](https://github.com/SaviaOS/.github/blob/main/BRAND.es.md) |

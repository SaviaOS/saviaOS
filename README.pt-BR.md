<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/SaviaOS/.github/main/assets/savia-banner-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/SaviaOS/.github/main/assets/savia-banner-light.svg" />
    <img alt="Savia" src="https://raw.githubusercontent.com/SaviaOS/.github/main/assets/savia-banner-light.svg" width="100%" />
  </picture>
</p>

<p align="center">
  <a href="README.md">English</a> · <strong>Português (Brasil)</strong> · <a href="README.es.md">Español</a>
</p>

<p align="center">
  <strong>Savia</strong> — distribuição Linux limpa, acolhedora e AI-first construída sobre <strong>Debian 13 (Trixie)</strong>.
</p>

<p align="center">
  <a href="https://github.com/SaviaOS/saviaOS/releases/latest"><img alt="Última Release" src="https://img.shields.io/github/v/release/SaviaOS/saviaOS?color=E55935&label=SaviaOS&style=flat-square" /></a>
  <a href="https://github.com/SaviaOS/saviaOS/actions/workflows/release.yml"><img alt="Pipeline de Release" src="https://img.shields.io/github/actions/workflow/status/SaviaOS/saviaOS/release.yml?label=Release%20CI&style=flat-square" /></a>
</p>

---

## Download da Imagem (Releases Oficiais)

Baixe sempre a versão mais recente diretamente em [**GitHub Releases (`latest`)**](https://github.com/SaviaOS/saviaOS/releases/latest):

| Arquitetura | Onde usar | Arquivos na Release |
| :--- | :--- | :--- |
| **Intel / AMD (`x86_64`)** | PCs e notebooks Intel / AMD (UEFI e BIOS Legacy), VirtualBox, VMware, Proxmox | `saviaos-vX.Y.Z-intel-x86_64.iso` + `saviaos-update-vX.Y.Z-amd64.tar.gz` |
| **ARM64 (`aarch64`)** | Mac Apple Silicon (UTM / QEMU), VMs e máquinas ARM64 (UEFI) | `saviaos-vX.Y.Z-arm64.iso` + `saviaos-update-vX.Y.Z-arm64.tar.gz` |

> Release dedicada **Intel / x86_64** também disponível em [`v0.1.0-intel`](https://github.com/SaviaOS/saviaOS/releases/tag/v0.1.0-intel).
> Quer compartilhar GPU/CPU ou usar o Chat direto do **macOS ou Windows** sem instalar Linux? Use o [**Savia Companion**](https://github.com/SaviaOS/savia-companion).

Verifique a integridade com o `SHA256SUMS.txt` disponível na release:

```bash
sha256sum -c --ignore-missing SHA256SUMS.txt
```

---

## Versionamento & Atualizações Automáticas (OTA)

A **SaviaOS** usa **SemVer** (`VERSION` + `Cargo.toml` + tags `vX.Y.Z` no GitHub) com pipeline automático em [`.github/workflows/release.yml`](.github/workflows/release.yml), notas categorizadas em [`.github/release.yml`](.github/release.yml) e atualizador nativo [`savia-update`](os/installer/savia-update):

- **Publicar uma nova versão com 1 comando (dispara CI + OTA + ISOs automaticamente):**
  ```bash
  bash scripts/release.sh 0.1.2
  ```
  O GitHub Actions roda os testes, gera os pacotes leves **OTA (`~3 MB`, `amd64` e `arm64`)**, gera as **ISOs completas (`intel-x86_64` e `arm64`)**, calcula `SHA256SUMS.txt` e publica a Release automaticamente com changelog.
- **No sistema operacional instalado (atualizações OTA):**
  - Atualizações automáticas em background nascem **desligadas por padrão (opt-in)** por segurança (`auto_update: false`), aplicando sob demanda via **Ajustes → Sistema** ou terminal — com verificação obrigatória de **Ed25519** (`SHA256SUMS.txt.sig` validado offline contra `/etc/saviaos-release.pub`, fail-closed) + **SHA-256**, backup em `/var/lib/saviaos/backups/` e rollback instantâneo:
    ```bash
    savia-update status        # mostra versão atual e último check
    savia-update check         # consulta última Release no GitHub
    sudo savia-update apply    # baixa, valida Ed25519 + SHA-256 e atualiza
    sudo savia-update rollback # volta instantaneamente para a versão anterior
    ```

---

## Status Beta (`v0.2.0`) · Arquitetura Real & Segurança P2P Fora de VPS

Para transparência técnica com quem testa ou audita o código:

- **Isolamento Desktop vs Mesh P2P:** a interface e APIs locais escutam exclusivamente em **`127.0.0.1:7777`** (`systemd --user`, `UMask=0077`). O plano Mesh P2P (`savia-mesh-v2`) nasce **desligado (opt-in)** e sobe em uma porta dedicada **TLS 1.3 (`:7778` dual-stack IPv6/IPv4)** com `cluster_token` obrigatório (*fail-closed*), pinning SHA-256 por `node_id` (resiste a DHCP), zero vazamento em `/mesh/ping` sem token, pausa automática na bateria e semáforo de concorrência para proteger a RAM do desktop.
- **Firewall e rede de fábrica:** a ISO instala e ativa **UFW (`deny incoming`)**, desativa `ssh` no boot e libera `:7778` e `:50052` apenas sobre túneis overlay (`tailscale0` / `wg0`). Descoberta LAN UDP nasce `OFF` e só aceita beacons assinados com **HMAC-SHA256**.
- **P2P fora da LAN / CGNAT (sem pagar VPS):** instale **Tailscale** ou **WireGuard** nos seus dispositivos e use o convite `savia-peer://...` junto com o token do cluster (em **Ajustes → Motores de IA** ou `bash scripts/start-gpu-mesh-worker.sh` no Mac/PC com GPU). O script escuta no endereço Tailscale/`wg0` (sem VPN, só `127.0.0.1`; `SAVIAOS_HOST` escolhe outro), não imprime o token do cluster (leia `cluster_token` em `~/.config/saviaos/mesh.json`) e só liga o compartilhamento do desktop com `SAVIAOS_PERSIST_SHARE=1`.
- **Stack atual & Escopo Real de Segurança:**
  - As ISOs oficiais `x86_64` e `ARM64` são geradas por [`os/installer/build-iso.sh`](os/installer/build-iso.sh) (`xorriso` + `cpio` remasterizando o Debian 13 netinst); `os/mkosi.conf` fica apenas como perfil experimental opcional.
  - A bridge local (`127.0.0.1:7777`) exige token local `X-Savia-Local` (`~/.config/saviaos/local_token`, `0600`), valida `Host` e `Content-Type: application/json`, e bloqueia `Origin: null` e requisições cross-site.
  - Comandos `shell_exec` aprovados, cálculos Python e `solc` rodam isolados em Bubblewrap (`bwrap --unshare-all`, sem rede, sem acesso a `~/.config/saviaos`, escrita restrita a `/tmp` e `~/Documentos`), além da trava destrutiva em Rust (`src/sandbox.rs`).
  - O download de modelos usa hoje o **registry OCI do Ollama (com SHA-256)** e webseed HTTP (`aria2c`); distribuição BitTorrent/magnet P2P só ativa quando houver links magnet + SHA-256 publicados em `catalog/models.json`.
  - O preseed automático de VM (`preseed-auto.cfg`) cria a conta pública `savia` / `savia`: o desktop pede uma senha nova a cada login até você trocar, e o login por senha via SSH fica desligado (o `openssh-server` é instalado, mas desativado, em toda instalação pela ISO); em PCs físicos use o modo interativo padrão (`preseed-pc.cfg`).

---

## Como instalar

### Em um PC ou Notebook real (`saviaos-vX.Y.Z-intel-x86_64.iso`)
1. Grave a ISO em um pendrive (4 GB+) usando **BalenaEtcher**, **Rufus** (modo DD/ISO), **Ventoy** ou `dd`:
   ```bash
   sudo dd if=saviaos-vX.Y.Z-intel-x86_64.iso of=/dev/sdX bs=4M status=progress oflag=sync
   ```
2. Dê boot pelo pendrive (UEFI ou Legacy BIOS; se necessário, desative *Secure Boot* no BIOS).
3. No menu GRUB (UEFI), selecione **`Instalar SaviaOS X.Y.Z (PC / Notebook - Escolher Disco e Wi-Fi)`**:
   - Permite escolher rede **Wi-Fi/Ethernet**, criar seu **usuário/senha** e escolher o **disco/partição** com segurança (não apaga discos sem confirmação).
   - Se a tela piscar/ficar preta em alguma GPU antiga ou NVIDIA, use **`Modo Seguro Video nomodeset`**.
   - **Legacy BIOS** não mostra menu: o instalador para PC acima inicia sozinho após alguns segundos. Para os outros modos, segure `Shift` no boot e digite `savia-safe` (nomodeset) ou `savia-auto` (automático, apaga o disco) no prompt `boot:`.
4. Ao concluir e reiniciar, a máquina entra direto no desktop Wayland da **Savia**.

> **Requisito durante a instalação:** conexão com a internet (Wi-Fi ou cabo), pois o instalador baixa os pacotes atualizados do Debian 13 + firmware `non-free-firmware` (microcode Intel/AMD, `iwlwifi`, áudio SOF, Vulkan/VA-API) + ambiente Wayland.

### Em VM (UTM no Mac Apple Silicon, VirtualBox, QEMU)
- Selecione `saviaos-vX.Y.Z-arm64.iso` (Mac Apple Silicon) ou `saviaos-vX.Y.Z-intel-x86_64.iso` (x86_64).
- No GRUB, você pode usar **`Instalar SaviaOS X.Y.Z (Automatico - VM / Disco Dedicado)`** para instalação 100% desassistida (conta padrão: `savia` / senha `savia`; o desktop pede a troca no primeiro login).

---

## O que vem na Savia 0.1

- **Base limpa Debian 13 Minimal:** zero Snap, áudio **PipeWire**, isolamento com **Bubblewrap** e **Podman**, suporte a **Flatpak (Flathub)** e **NetworkManager** + firmware de hardware real.
- **Desktop Wayland (`labwc`) com identidade Terracota:** barra superior nativa, Dock, Launchpad em grid, alternância de tema **Escuro / Claro** ao vivo e papéis de parede exclusivos (*Terracota Dusk* e *Alabaster Dawn*).
- **Chat da Savia & Cérebro Híbrido:** formatação Markdown editorial com syntax highlighting, **Ollama** local + **Mesh** para nós remotos (com token de cluster e seleção por RTT) + integração para CLIs externos (`@antigravity`, `@codex`, `@claude`).
- **Documentos & Produtividade:** **Savia Docs** (leitor/editor local de Markdown, planilhas `.csv` editáveis, código e preview/exportação `.docx` via `pandoc`), **Evince** (PDF) e Web Apps dedicados do **Google Documentos** e **Google Planilhas**.

---

## Compilar suas próprias ISOs a partir do código

No macOS requer Docker. No Linux roda nativamente, sem Docker, em Debian/Ubuntu (execute como root se faltar `xorriso`, `cpio` ou `cargo`, para que ele os instale via `apt`):

```bash
# Gera saviaos-vX.Y.Z-intel-x86_64.iso e saviaos-vX.Y.Z-arm64.iso + SHA256SUMS.txt
bash os/installer/build-iso.sh all

# Ou individualmente:
bash os/installer/build-iso.sh amd64
bash os/installer/build-iso.sh arm64
```

Para subir apenas um **nó Mesh em Docker** em uma VPS:

```bash
cd os/docker
[ -f .env ] || (umask 077; echo "SAVIAOS_CLUSTER_TOKEN=$(openssl rand -hex 24)" > .env)
docker compose up -d --build
```

---

## Documentação

| Documento | Português (Brasil) | English | Español |
| :--- | :--- | :--- | :--- |
| **Arquitetura técnica (RFC-001)** | [`docs/pt-BR/RFC-001-architecture.md`](docs/pt-BR/RFC-001-architecture.md) | [`docs/RFC-001-architecture.md`](docs/RFC-001-architecture.md) | [`docs/es/RFC-001-architecture.md`](docs/es/RFC-001-architecture.md) |
| **Visão geral dos componentes** | [`docs/pt-BR/OVERVIEW.md`](docs/pt-BR/OVERVIEW.md) | [`docs/OVERVIEW.md`](docs/OVERVIEW.md) | [`docs/es/OVERVIEW.md`](docs/es/OVERVIEW.md) |
| **Identidade visual Terracota** | [`BRAND.pt-BR.md`](https://github.com/SaviaOS/.github/blob/main/BRAND.pt-BR.md) | [`SaviaOS/.github/BRAND.md`](https://github.com/SaviaOS/.github/blob/main/BRAND.md) | [`BRAND.es.md`](https://github.com/SaviaOS/.github/blob/main/BRAND.es.md) |

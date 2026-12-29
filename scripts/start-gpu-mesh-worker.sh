#!/usr/bin/env bash
# SaviaOS GPU Mesh Worker — compartilha a GPU do seu Mac (Apple Silicon Metal) ou PC Linux (NVIDIA/AMD)
# como nó forte TLS 1.3 autenticado na malha SaviaOS (sem VPS, via LAN ou Tailscale/WireGuard!).
#
# Uso:
#   bash scripts/start-gpu-mesh-worker.sh [modelo] [porta]
# Exemplo (Mac Apple Silicon 16–32 GB):
#   bash scripts/start-gpu-mesh-worker.sh qwen2.5:14b-instruct-q4_K_S 7778
# Escuta no IP do Tailscale/wg0 (sem VPN: só 127.0.0.1). SAVIAOS_HOST=<ip> escolhe o endereço.
# SAVIAOS_PERSIST_SHARE=1 grava share_compute no mesh.json (o desktop passa a compartilhar também).
set -euo pipefail

MODEL="${1:-qwen2.5:14b-instruct-q4_K_S}"
PORT="${2:-7778}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
CFG_DIR="${HOME}/.config/saviaos"
mkdir -p "$CFG_DIR"
chmod 700 "$CFG_DIR"

if ! command -v ollama >/dev/null 2>&1; then
  echo "Erro: instale o Ollama primeiro (https://ollama.com/download)." >&2
  exit 1
fi

if ! curl -fsS http://127.0.0.1:11434/api/tags >/dev/null 2>&1; then
  echo "==> Iniciando Ollama local com aceleração GPU + Flash Attention + KV Cache q8_0..."
  LOG_DIR="${XDG_CACHE_HOME:-$HOME/.cache}/saviaos"
  mkdir -p "$LOG_DIR" && chmod 700 "$LOG_DIR"
  OLLAMA_FLASH_ATTENTION=1 OLLAMA_KV_CACHE_TYPE=q8_0 ollama serve >"${LOG_DIR}/gpu-ollama.log" 2>&1 &
  sleep 2
fi

echo "==> Garantindo modelo ${MODEL}..."
ollama pull "$MODEL"

CERT="${CFG_DIR}/mesh-tls.crt"
KEY="${CFG_DIR}/mesh-tls.key"
if [[ ! -f "$CERT" || ! -f "$KEY" ]]; then
  echo "==> Gerando certificado TLS 1.3 (ECDSA P-256) para nó SaviaOS Mesh..."
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
    -keyout "$KEY" -out "$CERT" -days 825 -nodes \
    -subj "/CN=saviaos-gpu-worker" 2>/dev/null
  chmod 600 "$KEY"
fi

# Garante cluster_token forte persistido com chmod 600 (nunca fail-open!)
MESH_JSON="${CFG_DIR}/mesh.json"
TOKEN="${SAVIAOS_CLUSTER_TOKEN:-}"
if [[ -z "$TOKEN" && -f "$MESH_JSON" ]]; then
  TOKEN="$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print((d.get("cluster_token") or "").strip())' "$MESH_JSON" 2>/dev/null || true)"
fi
PERSIST_SHARE="${SAVIAOS_PERSIST_SHARE:-0}"
GENERATED=0
if [[ -z "$TOKEN" ]]; then
  TOKEN="$(openssl rand -hex 24)"
  GENERATED=1
fi
if [[ "$GENERATED" == "1" || "$PERSIST_SHARE" == "1" ]]; then
  SAVIA_TOKEN="$TOKEN" python3 - "$MESH_JSON" "$MODEL" "$PERSIST_SHARE" <<'PY'
import json, os, sys
from pathlib import Path
p = Path(sys.argv[1])
cur = json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}
cur["cluster_token"] = os.environ["SAVIA_TOKEN"]
cur["model"] = sys.argv[2]
if sys.argv[3] == "1":
    cur["share_compute"] = True
else:
    cur.setdefault("share_compute", False)
fd = os.open(str(p), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
os.fchmod(fd, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as fh:
    fh.write(json.dumps(cur, indent=2))
PY
fi

PIN="$(openssl x509 -in "$CERT" -noout -fingerprint -sha256 | cut -d= -f2 | tr -d ':' | tr 'A-F' 'a-f')"
TS_IP="$(tailscale ip -4 2>/dev/null | head -n1 || true)"
LAN_IP="$(ipconfig getifaddr en0 2>/dev/null || hostname -I 2>/dev/null | awk '{print $1}' || echo '127.0.0.1')"
HOST="${SAVIAOS_HOST:-$TS_IP}"
if [[ -z "$HOST" ]]; then
  HOST="$(ip -4 -o addr show wg0 2>/dev/null | awk '{sub(/\/.*/, "", $4); print $4; exit}' || true)"
fi
if [[ -z "$HOST" ]]; then
  HOST="127.0.0.1"
  echo "Aviso: sem Tailscale/wg0; escutando só em 127.0.0.1. Para aceitar a LAN: SAVIAOS_HOST=${LAN_IP}" >&2
fi
case "$HOST" in
  ::|0.0.0.0) PREF_HOST="${TS_IP:-$LAN_IP}" ;;
  *:*) PREF_HOST="[${HOST}]" ;;
  *) PREF_HOST="$HOST" ;;
esac
INVITE_URI="savia-peer://${PREF_HOST}:${PORT}#sha256=${PIN}"

echo "=================================================================="
echo " SaviaOS GPU Mesh Worker PRONTO (TLS 1.3 + Token Obrigatório)"
echo " Escutando em    : ${HOST} porta ${PORT}"
echo " Modelo ativo    : ${MODEL}"
echo " SHA-256 Pin     : ${PIN}"
echo " Convite (cole em Ajustes -> Motores de IA -> Parear):"
echo " ${INVITE_URI}"
echo " Token do cluster (não é impresso): SAVIAOS_CLUSTER_TOKEN ou cluster_token em ${MESH_JSON}"
echo " Cole o convite e, no campo Token, cole o cluster_token deste arquivo."
echo "=================================================================="

export SAVIAOS_NODE_ONLY=1
export SAVIAOS_TLS=1
export SAVIAOS_TLS_CERT="$CERT"
export SAVIAOS_TLS_KEY="$KEY"
export SAVIAOS_TLS_SHA256="$PIN"
export SAVIAOS_CLUSTER_TOKEN="$TOKEN"
export SAVIAOS_ZERO_LOG=1
export SAVIAOS_MODEL="$MODEL"
export SAVIAOS_HOST="$HOST"
export SAVIAOS_PORT="$PORT"

exec python3 "${REPO_DIR}/os/installer/savia-ui-server.py"

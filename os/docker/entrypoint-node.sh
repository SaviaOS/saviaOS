#!/usr/bin/env bash
set -euo pipefail

# Valor de exemplo publicado em versões antigas do .env.example: qualquer um conhece
if [ "${SAVIAOS_CLUSTER_TOKEN:-}" = "troque-por-um-token-aleatorio-forte" ]; then
  echo "ERRO: SAVIAOS_CLUSTER_TOKEN ainda é o exemplo público. Gere outro: openssl rand -hex 24" >&2
  exit 1
fi
if [ -z "${SAVIAOS_CLUSTER_TOKEN:-}" ] || [ "${#SAVIAOS_CLUSTER_TOKEN}" -lt 16 ]; then
  echo "ERRO: SAVIAOS_CLUSTER_TOKEN ausente ou menor que 16 caracteres. Gere com: openssl rand -hex 24" >&2
  exit 1
fi

mkdir -p /root/.config/saviaos
chmod 700 /root/.config/saviaos
python3 - <<'PY'
import json, os
from pathlib import Path
p = Path("/root/.config/saviaos/mesh.json")
cfg = {
    "share_compute": True,
    "model": os.environ.get("SAVIAOS_MODEL", "qwen2.5:14b"),
    "manual_peers": [],
    "cluster_token": os.environ.get("SAVIAOS_CLUSTER_TOKEN", ""),
}
fd = os.open(str(p), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as fh:
    json.dump(cfg, fh, indent=2)
PY

# TLS 1.3 (HTTPS) nativo com certificado ECDSA P-256 + fingerprint SHA-256 para pinning
if [ "${SAVIAOS_TLS:-1}" = "1" ]; then
  CERT_PATH="/root/.config/saviaos/mesh-tls.crt"
  KEY_PATH="/root/.config/saviaos/mesh-tls.key"
  if [ ! -f "$CERT_PATH" ] || [ ! -f "$KEY_PATH" ]; then
    SAN_EXT="DNS:aios-vps,DNS:localhost,IP:127.0.0.1"
    if [ -n "${SAVIAOS_TLS_SAN_IP:-}" ]; then
      SAN_EXT="${SAN_EXT},IP:${SAVIAOS_TLS_SAN_IP}"
    fi
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
      -keyout "$KEY_PATH" -out "$CERT_PATH" -days 825 -nodes \
      -subj "/CN=saviaos-mesh-node" \
      -addext "subjectAltName=${SAN_EXT}" >/dev/null 2>&1
    chmod 600 "$KEY_PATH"
    chmod 644 "$CERT_PATH"
  fi
  CERT_FP=$(openssl x509 -in "$CERT_PATH" -outform DER | sha256sum | awk '{print $1}')
  export SAVIAOS_TLS=1
  export SAVIAOS_TLS_CERT="$CERT_PATH"
  export SAVIAOS_TLS_KEY="$KEY_PATH"
  export SAVIAOS_TLS_SHA256="$CERT_FP"
  echo "==> AIOS Mesh TLS 1.3 ATIVO · SHA-256 pin: ${CERT_FP}"
fi

echo "==> Iniciando Ollama local no nó AIOS Mesh..."
if [ "${SAVIAOS_ZERO_LOG:-1}" = "1" ]; then
  ollama serve >/dev/null 2>&1 &
else
  ollama serve >/tmp/ollama.log 2>&1 &
fi
for _ in $(seq 1 30); do
  curl -fsS http://127.0.0.1:11434/api/tags >/dev/null 2>&1 && break
  sleep 0.5
done

echo "==> Garantindo modelo padrão: ${SAVIAOS_MODEL:-qwen2.5:14b}..."
ollama pull "${SAVIAOS_MODEL:-qwen2.5:14b}"

echo "==> AIOS Mesh Node ativo na porta 7777 (TLS: $( [ "${SAVIAOS_TLS:-1}" = "1" ] && echo HTTPS || echo HTTP ) · token: $( [ -n "${SAVIAOS_CLUSTER_TOKEN:-}" ] && echo ATIVO || echo ABERTO ))"
exec python3 /usr/local/share/saviaos/savia-ui-server.py

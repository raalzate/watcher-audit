#!/bin/bash
# Instala el agente de auditoría como LaunchDaemon (visible en `launchctl print system/com.watcher.audit-agent`).
# Uso: sudo PYTHON=/ruta/python3.11+ ./install.sh https://repositorio:8443 TOKEN_DE_ENROLAMIENTO [ca.pem]
# Sin clonar el repo (baja la última release; WATCHER_VERSION=0.2.0 fija una versión):
#   curl -fsSL https://github.com/raalzate/watcher-audit/releases/latest/download/install-macos.sh | sudo bash -s -- URL TOKEN [ca.pem]
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "ejecute con sudo" >&2; exit 1; }

# Fuera de una copia del repo (p. ej. curl | bash): bajar la release, verificar su SHA-256 y seguir con la copia.
SELF_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" 2>/dev/null && pwd || pwd)"
if [ ! -f "$SELF_DIR/../../pyproject.toml" ]; then
  GH=raalzate/watcher-audit; VER="${WATCHER_VERSION:-latest}"
  if [ "$VER" = latest ]; then BASE="https://github.com/$GH/releases/latest/download"
  else BASE="https://github.com/$GH/releases/download/v${VER#v}"; fi
  TMP="$(mktemp -d)"
  echo "==> Descargando Watcher ($VER) de github.com/$GH"
  curl -fsSL "$BASE/watcher.tar.gz" -o "$TMP/watcher.tar.gz"
  curl -fsSL "$BASE/SHA256SUMS" -o "$TMP/SHA256SUMS"
  (cd "$TMP" && grep ' \*\?watcher\.tar\.gz$' SHA256SUMS | shasum -a 256 -c -) \
    || { echo "el SHA-256 de watcher.tar.gz no coincide: descarga corrupta o alterada" >&2; exit 1; }
  tar -xzf "$TMP/watcher.tar.gz" -C "$TMP"
  for a in "$@"; do case "$a" in *.pem) [ -f "$a" ] || { echo "no existe $a" >&2; exit 1; };; esac; done
  # Rutas relativas (ca.pem) siguen valiendo: el script interno se ejecuta desde este mismo directorio.
  exec bash "$TMP/watcher/deploy/macos/install.sh" "$@"
fi
SERVER="${1:?URL del repositorio}"; TOKEN="${2:?token de enrolamiento}"; CA="${3:-}"
PYTHON="${PYTHON:-python3}"
"$PYTHON" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' \
  || { echo "se requiere Python >= 3.11 (indique PYTHON=/ruta/python3)" >&2; exit 1; }
REPO="$(cd "$SELF_DIR/../.." && pwd)"
APP=/Library/Watcher; HOME_DIR="/Library/Application Support/Watcher"; LABEL=com.watcher.audit-agent

mkdir -p "$APP" "$HOME_DIR" /Library/Logs/Watcher
chmod 700 "$HOME_DIR"                       # credenciales y cola local: solo root
"$PYTHON" -m venv "$APP/venv"
"$APP/venv/bin/pip" install --quiet "$REPO"
[ -f "$HOME_DIR/config.toml" ] || sed "s|https://audit.example.com:8443|$SERVER|" "$REPO/deploy/config.example.toml" > "$HOME_DIR/config.toml"
if [ -n "$CA" ]; then
  cp "$CA" "$HOME_DIR/ca.pem"
  sed -i '' "s|^ca_file = .*|ca_file = \"$HOME_DIR/ca.pem\"|" "$HOME_DIR/config.toml"
fi
[ -f "$HOME_DIR/credentials.json" ] || "$APP/venv/bin/watcher-agent" enroll --server "$SERVER" --token "$TOKEN" ${CA:+--ca-file "$CA"}

install -m 644 -o root -g wheel "$REPO/deploy/macos/$LABEL.plist" /Library/LaunchDaemons/
launchctl bootout system/$LABEL 2>/dev/null || true
launchctl bootstrap system /Library/LaunchDaemons/$LABEL.plist
sleep 3
"$APP/venv/bin/watcher-agent" status || true
cat <<MSG

Pendiente (manual, lo exige macOS): conceda "Acceso total al disco" a
  $APP/venv/bin/python3
en Ajustes del Sistema > Privacidad y seguridad. Sin ello el daemon no puede leer
Documentos, Escritorio ni Descargas y el agente quedará en estado DEGRADED.
MSG

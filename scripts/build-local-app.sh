#!/usr/bin/env bash
set -euo pipefail

# Credential-free local macOS .app builder (no tests, no DMG)
# Usage: ./scripts/build-local-app.sh [--release] [--local-only]

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

PROFILE="debug"
LOCAL_ONLY=0
for arg in "$@"; do
    case "${arg}" in
        --release) PROFILE="release" ;;
        --local-only) LOCAL_ONLY=1 ;;
        *)
            echo "Unknown argument: ${arg}" >&2
            echo "Usage: ./scripts/build-local-app.sh [--release] [--local-only]" >&2
            exit 2
            ;;
    esac
done

if [[ "${LOCAL_ONLY}" -eq 1 ]]; then
    unset SHELLUMI_GOOGLE_OAUTH_CLIENT_ID SHELLUMI_GOOGLE_OAUTH_CLIENT_SECRET || true
    echo "==> Google OAuth: disabled (--local-only build)"
else
    OAUTH_CONFIG="${SHELLUMI_GOOGLE_OAUTH_CONFIG:-${HOME}/.config/shellumi/google-oauth.json}"
    if [[ -f "${OAUTH_CONFIG}" ]]; then
        eval "$(python3 - "${OAUTH_CONFIG}" <<'PY'
import json, shlex, sys
path = sys.argv[1]
with open(path, "r", encoding="utf-8") as f:
    data = json.load(f)
inst = data.get("installed") or {}
cid = (inst.get("client_id") or "").strip()
csec = (inst.get("client_secret") or "").strip()
if not cid.endswith(".apps.googleusercontent.com") or not csec:
    sys.stderr.write(f"Invalid desktop Google OAuth config in {path}\n")
    sys.exit(1)
print(f"export SHELLUMI_GOOGLE_OAUTH_CLIENT_ID={shlex.quote(cid)}")
print(f"export SHELLUMI_GOOGLE_OAUTH_CLIENT_SECRET={shlex.quote(csec)}")
PY
)"
        echo "==> Google OAuth: configured (from ${OAUTH_CONFIG})"
    elif [[ -n "${SHELLUMI_GOOGLE_OAUTH_CLIENT_ID:-}" ]]; then
        echo "==> Google OAuth: configured (from environment)"
    else
        echo "==> Google OAuth: not configured (building local-only; create ~/.config/shellumi/google-oauth.json to enable)"
    fi
fi

GIT_SHA="$(git rev-parse --short=12 HEAD 2>/dev/null || echo "unknown")"
if [[ -n "$(git status --porcelain 2>/dev/null)" ]]; then
    GIT_SHA="${GIT_SHA}-dirty"
fi
echo "==> Git commit: ${GIT_SHA}"

BIN_PATH="target/${PROFILE}/shellumi-app"
APP_BUNDLE="dist/Shellumi.app"

echo "==> Building shellumi-app (${PROFILE}, no tests)..."
if [[ "${PROFILE}" == "release" ]]; then
    cargo build -p shellumi-app --release
else
    cargo build -p shellumi-app
fi

echo "==> Assembling ${APP_BUNDLE}..."
rm -rf "${APP_BUNDLE}"
mkdir -p "${APP_BUNDLE}/Contents/MacOS"
mkdir -p "${APP_BUNDLE}/Contents/Resources"

cp "${BIN_PATH}" "${APP_BUNDLE}/Contents/MacOS/shellumi-app"
chmod +x "${APP_BUNDLE}/Contents/MacOS/shellumi-app"

cp packaging/macos/Info.plist "${APP_BUNDLE}/Contents/Info.plist"

for asset in AppIcon.icns AppIcon.png logo.png logo.svg; do
    if [[ -f "resources/${asset}" ]]; then
        cp "resources/${asset}" "${APP_BUNDLE}/Contents/Resources/${asset}"
    fi
done

if [[ -d "resources/icon_pack/icons" ]]; then
    mkdir -p "${APP_BUNDLE}/Contents/Resources/icon_pack"
    cp -r resources/icon_pack/icons "${APP_BUNDLE}/Contents/Resources/icon_pack/"
fi

if [[ -d "resources/file_icons" ]]; then
    mkdir -p "${APP_BUNDLE}/Contents/Resources/file_icons"
    cp -r resources/file_icons/* "${APP_BUNDLE}/Contents/Resources/file_icons/"
fi

echo "==> Done: ${APP_BUNDLE}"

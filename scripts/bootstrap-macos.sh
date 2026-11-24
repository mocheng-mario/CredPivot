#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

if ! command -v cargo >/dev/null; then
  echo "需要 Rust toolchain: https://rustup.rs" >&2
  exit 1
fi
if ! command -v flutter >/dev/null; then
  echo "需要 Flutter SDK: https://docs.flutter.dev/get-started/install/macos" >&2
  exit 1
fi

APP_DIR="$ROOT/apps/macos"
if [[ ! -f "$APP_DIR/macos/Runner.xcodeproj/project.pbxproj" ]]; then
  (cd "$APP_DIR" && flutter create . --platforms=macos --org com.credpivot)
fi
make macos-build-debug

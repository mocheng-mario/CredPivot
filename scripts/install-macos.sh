#!/usr/bin/env bash
# 只替换应用包；保险库、钥匙串、浏览器配置由 App 原有逻辑管理。
set -euo pipefail
SOURCE="${1:?用法: install-macos.sh app-path [install-directory]}"
INSTALL_DIR="${2:-/Applications}"
[[ -d "$SOURCE/Contents" ]] || { echo "App 构建产物不存在" >&2; exit 1; }
BUNDLE_ID="$(/usr/bin/plutil -extract CFBundleIdentifier raw -o - "$SOURCE/Contents/Info.plist")"
EXECUTABLE="$(/usr/bin/plutil -extract CFBundleExecutable raw -o - "$SOURCE/Contents/Info.plist")"
case "$BUNDLE_ID:$EXECUTABLE" in
  com.credpivot.macos:credpivot_macos) APP_NAME="CredPivot" ;;
  "com.credpivot.macos.debug:CredPivot Debug") APP_NAME="CredPivot Debug" ;;
  *) echo "不是 CredPivot App" >&2; exit 1 ;;
esac
codesign --verify --deep --strict "$SOURCE"

require_stopped() {
  if pgrep -x "$EXECUTABLE" >/dev/null; then
    echo "$APP_NAME 仍在运行，请先用 Cmd+Q 完全退出，再执行安装。" >&2
    exit 1
  fi
}

quit_debug_app() {
  if ! /usr/bin/swift - "$BUNDLE_ID" <<'SWIFT'
import AppKit

let bundleID = CommandLine.arguments[1]
let runningApps = NSRunningApplication.runningApplications(withBundleIdentifier: bundleID)
for app in runningApps where !app.isTerminated {
    _ = app.terminate()
}

// 正常退出是异步的，等待 App 完成 Agent 和剪贴板清理。
let deadline = ProcessInfo.processInfo.systemUptime + 10
while NSRunningApplication.runningApplications(withBundleIdentifier: bundleID)
    .contains(where: { !$0.isTerminated }) {
    if ProcessInfo.processInfo.systemUptime >= deadline {
        exit(1)
    }
    RunLoop.current.run(until: Date(timeIntervalSinceNow: 0.1))
}
SWIFT
  then
    echo "未能确认 $APP_NAME 已退出。请先退出 Debug App，再执行安装。" >&2
    exit 1
  fi
}

if [[ "$BUNDLE_ID" != com.credpivot.macos.debug ]]; then
  require_stopped
fi
mkdir -p "$INSTALL_DIR"
INSTALL_DIR="$(cd "$INSTALL_DIR" && pwd -P)"
TARGET="$INSTALL_DIR/$APP_NAME.app"
[[ -w "$INSTALL_DIR" ]] || {
  echo '安装目录不可写，可设置 MACOS_INSTALL_DIR="$HOME/Applications"。' >&2
  exit 1
}
[[ ! -L "$TARGET" ]] || { echo "目标是符号链接，已停止安装: $TARGET" >&2; exit 1; }
if [[ -e "$TARGET" ]]; then
  [[ "$(/usr/bin/plutil -extract CFBundleIdentifier raw -o - "$TARGET/Contents/Info.plist")" == "$BUNDLE_ID" ]] || {
    echo "目标不是同一应用，已停止安装: $TARGET" >&2
    exit 1
  }
fi

# 同一目录暂存，复制或校验失败时不改动旧包；避免两个安装进程互相覆盖。
LOCK="$INSTALL_DIR/.credpivot-install.lock"
mkdir "$LOCK" 2>/dev/null || { echo "安装目录已被占用: $LOCK；若无其他安装进程，请移除遗留锁目录后重试。" >&2; exit 1; }
STAGING=""
cleanup() {
  local result=$?
  trap - EXIT
  if [[ -n "$STAGING" && -e "$STAGING/previous.app" && ! -e "$TARGET" ]]; then
    if ! mv "$STAGING/previous.app" "$TARGET"; then
      echo "恢复旧版本失败，旧包保留在: $STAGING/previous.app" >&2
      rmdir "$LOCK"
      exit 1
    fi
  fi
  if [[ -n "$STAGING" ]]; then rm -rf "$STAGING"; fi
  rmdir "$LOCK"
  exit "$result"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
STAGING="$(mktemp -d "$INSTALL_DIR/.credpivot-install.XXXXXXXX")"
ditto "$SOURCE" "$STAGING/$APP_NAME.app"
codesign --verify --deep --strict "$STAGING/$APP_NAME.app"
if [[ "$BUNDLE_ID" == com.credpivot.macos.debug ]]; then
  quit_debug_app
else
  require_stopped
fi
if [[ -e "$TARGET" ]]; then
  mv "$TARGET" "$STAGING/previous.app"
fi
mv "$STAGING/$APP_NAME.app" "$TARGET"
printf '已安装到: %s\n启动命令: open "%s"\n' "$TARGET" "$TARGET"

#!/usr/bin/env bash
# 本地源码门禁，不调用构建/安装/发布目标。只使用已有工具与离线依赖。
set -euo pipefail
cd "$(dirname "$0")/.."
cargo="${CARGO:-cargo}"
javac="${JAVA_HOME:+$JAVA_HOME/bin/}javac"
java="${JAVA_HOME:+$JAVA_HOME/bin/}java"
export CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0 MISE_AUTO_INSTALL=false MISE_OFFLINE=true
unset CREDPIVOT_TEST_REHEARSAL_CHILD CREDPIVOT_TEST_FFI_REHEARSAL_HOME
umask 077
stage="创建测试临时目录"
tmp=""
finish() {
  local rc=$?
  trap - EXIT
  if (( rc != 0 )); then printf 'FAIL: %s\n' "$stage" >&2; fi
  if [[ -n "$tmp" ]] && ! rm -rf -- "$tmp"; then
    printf 'FAIL: 清理测试临时目录 %s\n' "$tmp" >&2
    rc=1
  fi
  if (( rc == 0 )); then printf '\n本地发布门禁通过；签名产物及真机检查请另行完成。\n'; fi
  exit "$rc"
}
trap finish EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP
tmp="$(mktemp -d "${TMPDIR:-/tmp}/credpivot-release-check.XXXXXXXX")"
export CREDPIVOT_VAULT_DIR="$tmp/synthetic-vault" TMPDIR="$tmp"
step() {
  stage=$1; shift
  printf '\n==> %s\n' "$stage"
  "$@"
  printf 'PASS: %s\n' "$stage"
}
tools_ready() {
  [[ "$(uname -s)" == Darwin ]] || { echo "请在 macOS 上运行本地发布门禁。" >&2; return 1; }
  local tool
  for tool in "$cargo" "$javac" "$java" node; do
    command -v "$tool" >/dev/null || { printf '缺少已安装的工具：%s\n' "$tool" >&2; return 1; }
  done
}
lockfile() {
  # --no-deps 会跳过解析；保留完整的、按发布平台过滤的依赖图。
  "$cargo" metadata --offline --locked --format-version 1 --manifest-path "$1" --filter-platform "$2" >/dev/null
}
cli_version() {
  local expected actual
  source scripts/cli-release-version.sh
  bash tests/cli_release_version.sh
  expected="$(cli_workspace_version Cargo.toml)"
  actual="$("$cargo" run --offline --locked --quiet -p credpivot-cli -- --version)"
  cli_check_version "$expected" "$actual"
}
rust_tests() {
  # Cargo 的过滤器一个用例都没选中也可能返回 0，不能记作 PASS。
  "$cargo" test --offline --locked "$@" | tee "$tmp/test.log"
  grep -Eq '^test result: ok\. [1-9][0-9]* passed;' "$tmp/test.log" ||
    { echo "未执行到预期的 Rust 测试" >&2; return 1; }
}
android_streams() {
  local src=apps/macos/android/app/src/main/java/com/credpivot/android name
  "$javac" -d "$tmp" "$src"/{BoundedDocumentInput,RehearsalStreamState,LookupDeadline,DocumentExport}.java \
    tests/android/{BoundedDocumentInputTest,RehearsalSlowInputTest,LookupDeadlineTest,DocumentExportTest}.java
  for name in BoundedDocumentInputTest RehearsalSlowInputTest LookupDeadlineTest DocumentExportTest; do
    "$java" -XX:-UsePerfData "-Djava.io.tmpdir=$tmp" -cp "$tmp" "com.credpivot.android.$name"
  done
}
step "主机工具" tools_ready
step "根 Cargo.lock / macOS Apple Silicon" lockfile Cargo.toml aarch64-apple-darwin
for abi in aarch64-linux-android x86_64-linux-android; do
  step "Android Cargo.lock / $abi" lockfile apps/macos/android/rust/Cargo.toml "$abi"
done
step "CLI 发布版本规则及 Debug CLI --version" cli_version
step "macOS AskPass 副本匹配" rust_tests -p credpivot-agent --lib askpass_distribution_copy_matches_current_bundle
step "IPC 权限矩阵与 SSH 连接边界" rust_tests -p credpivot-agent --lib connection_tests
step "同步备份票据与会话一致性" rust_tests -p credpivot-agent --lib sync_backup_stage
step "同步空闲检测与只读行为" rust_tests -p credpivot-agent --lib sync_idle
step "运行中代码签名一致性" rust_tests -p credpivot-agent --lib current_test_process_matches_its_signed_code_identity
step "OVB 导出和双凭据恢复" rust_tests -p credpivot-core --test ovb_export_import_e2e
step "OVB 隔离演练、取消和清理" rust_tests -p credpivot-agent --lib rehearsal
step "演练期间的实际锁库" rust_tests -p credpivot-ffi --lib lock_reaches_the_vault_while_a_rehearsal_owns_a_worker
step "候选密码确认与过期修订冲突" rust_tests -p credpivot-core --test m2_features
step "加密和恢复码安全回归" rust_tests -p credpivot-core --lib
step "敏感 Debug 脱敏" rust_tests -p credpivot-core --lib sensitive_debug_tests
step "FFI 异常边界、JSON 和协议脱敏" rust_tests -p credpivot-ffi --lib security_tests
step "插件 Native 连接和 Android 安全对话框源码顺序" node --experimental-vm-modules --test tests/chrome_native_connection.test.mjs tests/android_secure_dialogs.test.mjs
step "Android 文档边界、慢读写取消和查询时限" android_streams

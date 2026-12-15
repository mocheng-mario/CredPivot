#!/usr/bin/env python3
"""Run focused macOS IPC regressions without touching real vaults or integrations."""
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile


def main():
    if sys.platform != "darwin":
        print("此验证脚本仅适用于 macOS。", file=sys.stderr)
        return 2
    cargo = shutil.which("cargo")
    if not cargo or not shutil.which("rustc"):
        print("请在 cargo 和 rustc 均可用的终端运行此脚本。", file=sys.stderr)
        return 2
    root = Path(__file__).resolve().parent.parent
    target = root / "target"
    target.mkdir(exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="ipc-hardening-", dir=target))
    home = work / "home"
    home.mkdir()
    original_home = Path.home()
    env = os.environ.copy()
    env.setdefault("CARGO_HOME", str(original_home / ".cargo"))
    env.setdefault("RUSTUP_HOME", str(original_home / ".rustup"))
    env["HOME"] = str(home)
    env["CARGO_TERM_COLOR"] = "never"
    env.setdefault("MACOSX_DEPLOYMENT_TARGET", "15.0")
    # Do not inherit development bypasses or real-vault overrides into regressions.
    for name in list(env):
        if name.startswith("CREDPIVOT_"):
            del env[name]
    launcher = root / "scripts" / "run-test-command.py"
    arch = "aarch64" if platform.machine() == "arm64" else "x86_64"
    commands = [
        ("workspace-lock", [cargo, "metadata", "--offline", "--format-version", "1",
                            "--filter-platform", arch + "-apple-darwin"]),
        ("android-lock", [cargo, "metadata", "--offline", "--format-version", "1",
                          "--filter-platform", "aarch64-linux-android", "--manifest-path",
                          str(root / "apps/macos/android/rust/Cargo.toml")]),
    ]
    # These are build-identity variants of local unit tests, not running App builds.
    for variant, features in [("release-identity", []),
                              ("debug-identity", ["--features", "credpivot-agent/macos-debug"])]:
        commands.append((variant + "-compile", [cargo, "check", "--offline", "--locked",
                         "-p", "credpivot-agent", "-p", "credpivot-native-host",
                         "-p", "credpivot-askpass", "-p", "credpivot-ffi"] + features))
        for test in ["trusted_ipc::tests", "git_child::tests", "client::transport_tests",
                     "ipc::connection_tests", "ssh_agent::connection_tests", "ssh_broker::tests"]:
            commands.append((variant + "-" + test.replace("::", "-"),
                [cargo, "test", "--offline", "--locked", "-p", "credpivot-agent", "--lib"]
                + features + [test, "--", "--nocapture"]))
        commands.append((variant + "-native-host", [cargo, "test", "--offline", "--locked",
                         "-p", "credpivot-native-host"] + features + ["--", "--nocapture"]))
    print("隔离 HOME 和完整日志：" + str(work), flush=True)
    print("将离线更新两份 Cargo.lock；不注册浏览器、不修改 Git 配置、不启动 App。", flush=True)
    for label, command in commands:
        log = work / (label + ".log")
        print("运行：" + label, flush=True)
        with log.open("wb") as output:
            result = subprocess.run([sys.executable, str(launcher), "--cwd", str(root)] + command,
                                    env=env, stdout=output, stderr=subprocess.STDOUT)
        if result.returncode != 0:
            print("未通过：" + label + "，退出码 " + str(result.returncode), file=sys.stderr)
            print("请提供此日志：" + str(log), file=sys.stderr)
            print("后续检查尚未运行；不能把本次运行算作通过。", file=sys.stderr)
            return result.returncode if result.returncode > 0 else 1
        print("通过：" + label, flush=True)
    print("以上局部验证通过；真实 Release 浏览器/Git 链路仍需另行验收。")
    return 0


if __name__ == "__main__":
    sys.exit(main())

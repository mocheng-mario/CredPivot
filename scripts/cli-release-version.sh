#!/usr/bin/env bash
# No dependency resolution or build is needed to verify a prebuilt CLI.
cli_workspace_version() {
  awk '/^\[/ { active = ($0 == "[workspace.package]") }
    active && /^version[[:space:]]*=/ {
      if (match($0, /"[^"]+"/)) print substr($0, RSTART + 1, RLENGTH - 2)
      exit
    }' "$1"
}
cli_check_version() {
  if [[ -z "$1" || "$2" != "credpivot-cli $1" ]]; then
    printf 'CLI 版本不一致：期望 credpivot-cli %s，实际 %s\n' "$1" "$2" >&2
    return 1
  fi
  printf '%s\n' "$2"
}

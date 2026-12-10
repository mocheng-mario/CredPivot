#!/usr/bin/env bash
set -eu
root="$(cd "$(dirname "$0")/.." && pwd)"
source "$root/scripts/cli-release-version.sh"
version="$(cli_workspace_version "$root/Cargo.toml")"
[[ -n "$version" ]]
cli_check_version "$version" "credpivot-cli $version" >/dev/null
if cli_check_version "$version" 'credpivot-cli 999.0.0-other' >/dev/null 2>&1; then exit 1; fi

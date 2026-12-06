#!/usr/bin/env bash
set -euo pipefail

repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
server="$repo_root/tests/mcp_server.py"

# Prefer prebuilt release/debug artifacts when MCPFS_PREBUILT_ONLY=1; otherwise
# enforce offline Cargo resolution unless MCPFS_ALLOW_CARGO_ONLINE=1 is set.
build_demo_binary() {
    local target_root="${CARGO_TARGET_DIR:-$repo_root/target}"
    if [[ "${MCPFS_PREBUILT_ONLY:-0}" == "1" ]]; then
        for candidate in "$target_root/release/$1" "$target_root/debug/$1"; do
            if [[ -x "$candidate" ]]; then
                printf '%s\n' "$candidate"
                return 0
            fi
        done
        printf 'missing prebuilt executable for %s under %s\n' "$1" "$target_root" >&2
        return 1
    fi
    local cargo_flags=(--manifest-path "$repo_root/Cargo.toml" --locked)
    if [[ "${MCPFS_ALLOW_CARGO_ONLINE:-0}" != "1" ]]; then
        export CARGO_NET_OFFLINE="${CARGO_NET_OFFLINE:-true}"
        export CARGO_HTTP_CHECK_REVOKE="${CARGO_HTTP_CHECK_REVOKE:-false}"
        export RUSTUP_OFFLINE="${RUSTUP_OFFLINE:-1}"
        export NO_PROXY="${NO_PROXY:-*}"
        export no_proxy="${no_proxy:-*}"
        cargo_flags+=(--offline)
    fi
    cargo build "${cargo_flags[@]}" -p "$1" --bin "$1" \
        --message-format=json-render-diagnostics | python3 -c '
import json, sys

for line in sys.stdin:
    artifact = json.loads(line)
    if artifact.get("executable") and artifact["target"]["name"] == sys.argv[1]:
        print(artifact["executable"])
' "$1"
}

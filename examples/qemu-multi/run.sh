#!/usr/bin/env bash
set -euo pipefail

# shellcheck source=examples/qemu.sh
source "$(dirname -- "$0")/../qemu.sh"

start_backend() {
    exec "$backend" --guest-helper /usr/local/bin/mcpfs --uid 0 --gid 0 --offline "$1" \
        --server alpha stdio:// --command python3 "$server" --fixture-name alpha \
        --server beta stdio:// --command python3 "$server" --fixture-name beta
}

run_qemu_demo "$(dirname -- "$0")/guest.sh"

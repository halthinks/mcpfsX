#!/usr/bin/env bash
set -euo pipefail

# shellcheck source=examples/fuse.sh
source "$(dirname -- "$0")/../fuse.sh"

mount_demo() {
    exec "$driver" mount --offline "$1" \
        --server alpha stdio:// --command python3 "$server" --fixture-name alpha \
        --server beta stdio:// --command python3 "$server" --fixture-name beta
}

show_demo() {
    local mount=$1
    ls "$mount"
    ls "$mount/alpha/tools" "$mount/beta/tools"
    "$mount/search" --tools 'return the arguments'
    "$mount/tools/alpha:do_stuff" --foo 7
    "$mount/tools/beta:do_stuff" --foo 8
    "$mount/tools/beta_only" --foo 9
}

run_fuse_demo

#!/usr/bin/env bash
set -euo pipefail

# shellcheck source=examples/fuse.sh
source "$(dirname -- "$0")/../fuse.sh"

mount_demo() {
    exec "$driver" mount --offline stdio:// "$1" -- python3 "$server"
}

show_demo() {
    local mount=$1
    ls "$mount"
    "$mount/search" --tools 'return the arguments'
    dd if="$mount/resources/foo/a/b/c" status=none
    cat "$mount/skills/org/demo/SKILL.md"
    "$mount/tools/do_stuff" --foo 7
}

run_fuse_demo

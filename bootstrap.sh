#!/bin/sh
set -eu
cd "$(dirname "$0")"
rev=5803524438263d8d76024bfbcf373c4b27eaf4f1
dir=target/tern
if [ ! -d "$dir/.git" ]; then
    git init -q "$dir"
    git -C "$dir" config core.autocrlf false
    git -C "$dir" remote add origin https://github.com/stencil-hq/tern.git
fi
if ! git -C "$dir" rev-parse --verify HEAD >/dev/null 2>&1; then
    git -C "$dir" fetch --depth 1 origin "$rev"
    git -C "$dir" checkout -q --detach "$rev"
fi
if [ "$(git -C "$dir" rev-parse HEAD)" != "$rev" ]; then
    echo "Expected Tern $rev in $dir. Move the existing checkout aside and rerun bootstrap.sh." >&2
    exit 1
fi
patch="$PWD/tern-pty.patch"
if ! git -C "$dir" apply --reverse --check "$patch" >/dev/null 2>&1; then
    git -C "$dir" apply "$patch"
fi

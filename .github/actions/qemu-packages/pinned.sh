#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 George Kottler <mail@kottlerg.com>

# .github/actions/qemu-packages/pinned.sh

# The packages action.yml pins by SHA-256, read from standard input as one
# `<file name> <sha256> <url>...` line per package; blank lines are skipped.
#
#   pinned.sh check <dir>   fail unless <dir> holds every package with its
#                           pinned hash
#   pinned.sh fetch <dir>   keep each package <dir> holds with its pinned
#                           hash, fetch the others from their URLs in turn,
#                           the first whose file matches the pin serving, and
#                           fail when none does

set -eu

mode=$1
dir=$2

matches() {
    [ -f "$dir/$1" ] && echo "$2  $dir/$1" | sha256sum -c -
}

fetch() {
    name=$1 sha256=$2
    shift 2
    for url in "$@"; do
        if curl -fsSL --connect-timeout 30 --retry 2 --max-time 300 -o "$dir/$name" "$url" &&
            matches "$name" "$sha256"; then
            return 0
        fi
        echo "::warning::no package matching the pin from $url"
        rm -f "$dir/$name"
    done
    echo "::error::no source served $name with the pinned SHA-256"
    return 1
}

mkdir -p "$dir"
while read -r name sha256 urls; do
    if [ -z "$name" ] || matches "$name" "$sha256"; then
        continue
    fi
    case "$mode" in
    check)
        echo "$name is absent from $dir or does not match its pinned SHA-256"
        exit 1 ;;
    fetch)
        # Split into one argument per URL.
        fetch "$name" "$sha256" $urls ;;
    *)
        echo "usage: pinned.sh check|fetch <dir>" >&2
        exit 2 ;;
    esac
done

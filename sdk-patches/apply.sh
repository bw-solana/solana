#!/usr/bin/env bash
set -euo pipefail

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

while read -r name version checksum; do
    if [[ -e "$root/vendor/$name" ]]; then
        printf 'Local source already exists at %s\n' "$root/vendor/$name" >&2
        exit 1
    fi
    archive="$work/$name.crate"
    curl --fail --silent --show-error --location \
        "https://static.crates.io/crates/$name/$name-$version.crate" -o "$archive"
    printf '%s  %s\n' "$checksum" "$archive" | sha256sum --check --status
    mkdir "$work/$name"
    tar -xf "$archive" -C "$work/$name" --strip-components=1
    patch --batch --forward -d "$work/$name" -p1 < "$root/sdk-patches/$name.patch"
done <<'CRATES'
agave-transaction-view 10.1.0 22fa8b40a3761cd849cfe800c59f6413cbb22dcaf506bf3495f6f67acd3a125f
solana-message 6.0.0 e850dc12128011de32eaee7628faf59d94d6366ffa25a986714d8449eed65ac5
solana-svm-transaction 8.0.0 bd7d666492c0930df25d2def2be8e84a5fcd7a65b5ec36f4247f6add6b71ef8b
solana-transaction 6.0.0 374eb9cc515ba9928405a6e409dc3c7b2d88030f2ed1bd3226bc9b86b9357369
CRATES

mkdir -p "$root/vendor"
for name in agave-transaction-view solana-message solana-svm-transaction solana-transaction; do
    mv -T --no-clobber -- "$work/$name" "$root/vendor/$name"
done

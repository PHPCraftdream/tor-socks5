#!/bin/bash
# require-reviewed-toolchain.sh <rust-target> — verify pinned musl rustc identity.
# Constants duplicated from native_material.py; drift is caught by the
# offline wiring test in test_source_companion.py.
set -u

RUST_MUSL_RELEASE="1.100.0"
RUST_MUSL_COMMIT="0ef1bc386059596dada8fb65b50425aab2ea637a"
MUSL_TARGETS="x86_64-unknown-linux-musl aarch64-unknown-linux-musl"

if [ "$#" -ne 1 ]; then
    printf 'usage: require-reviewed-toolchain.sh <rust-target>\n' >&2
    exit 2
fi

target=$1
case " $MUSL_TARGETS " in
    *" $target "*) ;;
    *) exit 0 ;;
esac

if ! version="$(rustc -vV 2>/dev/null)"; then
    printf 'require-reviewed-toolchain: FAIL: rustc -vV failed\n' >&2
    exit 1
fi
release=$(printf '%s\n' "$version" | sed -n 's/^release: //p')
commit=$(printf '%s\n' "$version" | sed -n 's/^commit-hash: //p')

if [ "$release" != "$RUST_MUSL_RELEASE" ] || [ "$commit" != "$RUST_MUSL_COMMIT" ]; then
    printf 'require-reviewed-toolchain: FAIL: %s needs rustc %s at commit %s; selected rustc is release %s commit %s\n' \
        "$target" "$RUST_MUSL_RELEASE" "$RUST_MUSL_COMMIT" \
        "${release:-<none>}" "${commit:-<none>}" >&2
    exit 1
fi

printf 'require-reviewed-toolchain: OK: rustc %s at %s for %s\n' \
    "$release" "$commit" "$target"

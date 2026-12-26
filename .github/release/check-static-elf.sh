#!/bin/bash
# check-static-elf.sh <binary> — fail-closed musl ELF staticness guard.
set -u

if [ "$#" -ne 1 ]; then
    printf 'usage: check-static-elf.sh <binary>\n' >&2
    exit 2
fi

bin=$1
fail() {
    printf 'check-static-elf: FAIL: %s: %s\n' "$bin" "$1" >&2
    exit 1
}

# grep exit 1 (no match) is the only accepted non-error status; 0 and >=2 fail.
reject() { # reject <pattern> <text> <label>
    status=0
    grep -Eq -- "$1" <<<"$2" || status=$?
    if [ "$status" -eq 0 ]; then
        fail "$3 present"
    elif [ "$status" -ge 2 ]; then
        fail "grep error checking $3"
    fi
}

file_out=$(file "$bin") || fail "file query failed"
grep -Eq 'statically linked|static-pie linked' <<<"$file_out" \
    || fail "not statically linked per file(1)"

headers=$(readelf -l "$bin") || fail "readelf -l failed"
reject 'INTERP' "$headers" "PT_INTERP"

dynamic=$(readelf -d "$bin") || fail "readelf -d failed"
reject 'NEEDED' "$dynamic" "NEEDED entry"

printf 'check-static-elf: OK: %s is static (no INTERP, no NEEDED)\n' "$bin"

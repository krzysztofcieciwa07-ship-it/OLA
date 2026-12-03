#!/bin/sh
set -eu

target="${1:?usage: apply_cpython_expat_cve_2026_137992.sh PATH_TO_XMLPARSE_C}"
[ -f "$target" ] || { echo "Expat source file not found: $target" >&2; exit 2; }

matches="$(grep -c '^  if (value || isId) {$' "$target" || true)"
[ "$matches" = "1" ] || {
    echo "Expected exactly one vulnerable defineAttribute guard; found $matches" >&2
    exit 3
}

temporary="${target}.cve137992.tmp"
awk '
    $0 == "  if (value || isId) {" {
        count++
        if (count != 1) {
            print "Multiple vulnerable guards found" > "/dev/stderr"
            exit 4
        }
        print "  NAMED *const nameFound"
        print "      = lookup(parser, &(type->defaultAttForName), attId->name, 0);"
        print "  if (nameFound)"
        print "    return 1;"
        print "  if (isId && ! type->idAtt && ! attId->xmlns)"
        print "    type->idAtt = attId;"
        skipping = 1
        next
    }
    skipping && $0 == "  }" {
        skipping = 0
        next
    }
    !skipping { print }
    END {
        if (count != 1 || skipping) {
            print "Expat CVE patch did not replace exactly one complete block" > "/dev/stderr"
            exit 5
        }
    }
' "$target" > "$temporary"

mv "$temporary" "$target"
function_block="$(sed -n '/^defineAttribute(/,/^}/p' "$target")"
printf '%s\n' "$function_block" | grep -Fq 'NAMED *const nameFound'
if printf '%s\n' "$function_block" | grep -Fq 'if (value || isId)'; then
    echo "Vulnerable defineAttribute guard remains after patch" >&2
    exit 6
fi
printf '%s\n' "CPYTHON_EXPAT_CVE_2026_137992_PATCH=APPLIED"

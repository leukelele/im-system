#!/usr/bin/env bash
# rebuilds docs/how-it-works.pdf from docs/how-it-works.md.
#
#   usage: scripts/build_docs.sh [in.md [out.pdf]]
#
# needs python3, groff-base (troff + tbl; the -ms macros are not needed) and
# ghostscript's ps2pdf; no latex or pandoc.
# markdown -> troff + tbl (scripts/md2ms.py) -> postscript -> pdf.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
in="${1:-$root/docs/how-it-works.md}"
out="${2:-${in%.md}.pdf}"

for tool in python3 groff ps2pdf; do
    command -v "$tool" >/dev/null || { echo "missing $tool" >&2; exit 1; }
done

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

python3 "$root/scripts/md2ms.py" "$in" > "$tmp/doc.tr"
groff -t -Tps "$tmp/doc.tr" > "$tmp/doc.ps"
ps2pdf -dPDFSETTINGS=/prepress "$tmp/doc.ps" "$out"
echo "wrote $out"

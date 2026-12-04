#!/usr/bin/env bash
# generates one 2048-bit rsa key pair per user name, for login and chat
# signatures.
#
#   usage: scripts/gen_keys.sh [-o out_dir] name [name ...]
#   e.g.   scripts/gen_keys.sh alice bob carol
#
# writes <out_dir>/<name>.pem (private, mode 600) and <out_dir>/<name>.pub.pem
# (public). out_dir defaults to keys/. the server needs every *.pub.pem;
# each client needs its own .pem plus everyone's .pub.pem.
set -euo pipefail

out_dir="keys"
if [[ "${1:-}" == "-o" ]]; then
    out_dir="$2"
    shift 2
fi

if [[ $# -eq 0 ]]; then
    echo "usage: $0 [-o out_dir] name [name ...]" >&2
    exit 1
fi

mkdir -p "$out_dir"

for name in "$@"; do
    priv="$out_dir/$name.pem"
    pub="$out_dir/$name.pub.pem"

    # keep existing keys, since other machines may already hold the public half
    if [[ -e "$priv" ]]; then
        echo "skip $name: $priv already exists"
        continue
    fi

    # umask so the private key is never readable by others, even briefly
    (umask 077 && openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$priv" 2>/dev/null)
    openssl pkey -in "$priv" -pubout -out "$pub"
    echo "made $priv and $pub"
done

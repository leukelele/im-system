# im-system: secure instant messaging with moving-target defense

CS 6349 programming project. One server, many command-line clients. Users
log in with RSA signatures, find each other through the server, then chat
directly over a channel they key themselves with Diffie-Hellman. Every
protected message is encrypted with an HMAC-SHA256 keystream, tagged with
HMAC-SHA256, and numbered for freshness. No TLS, no AES, no CSPRNG.

How it all works, and where each part lives in the code:
[docs/how-it-works.pdf](docs/how-it-works.pdf) (source:
`docs/how-it-works.md`, rebuild with `scripts/build_docs.sh`).

## Requirements

- Linux or macOS, a C++17 compiler, CMake 3.10+
- OpenSSL 1.1+ headers and libcrypto (`libssl-dev` on Debian/Ubuntu)
- `openssl` command-line tool (only for making keys)

No network access is needed to build. Unit tests are off by default because
they download GoogleTest; turn them on with `-DIM_BUILD_TESTS=ON`.

## Build

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
```

This gives `build/im_server`, `build/im_client`, and the two demo tools
`build/im_mitm` and `build/im_flood`. `scripts/demo.sh build` does the same.

## Keys

```bash
scripts/gen_keys.sh alice bob carol
```

Writes `keys/<name>.pem` (private) and `keys/<name>.pub.pem` (public). The
server reads every `*.pub.pem` in its key folder; each client reads its own
`.pem` and the partners' `.pub.pem` from the same folder.

## Run

```bash
build/im_server 5000 keys
```

```bash
build/im_client alice 127.0.0.1 5000 keys/alice.pem 6001,6002,6003
```

The fifth argument is the list of ports the client may listen on for chat
partners; the first free one is used and the rest are kept for moving a
chat. An optional sixth argument makes an active chat also move on a schedule,
every that many seconds; by default (0) it moves only on request (`move`)
or on a risk trigger. Client commands: `list`, `chat <user>`, `accept`, `decline`, `end`,
`move`, `quit`. While a chat is active, any other line is sent as a message.

## Demo

- `scripts/demo.sh selftest` runs the whole graded scenario unattended
  (server, three clients, two on-path attackers, a flood) and prints the
  log line that proves each property. Logs go to `demo-logs/`.
- [docs/DEMO.md](docs/DEMO.md) is the same scenario by hand, one terminal
  per program, with what to type and what to point at.

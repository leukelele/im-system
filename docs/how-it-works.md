# How im-system works

CS 6349 Network Security, Fall 2026 programming project

This guide explains how the secure IM system built for the course project
[1] works and where each part lives in the code. It names files and
functions rather than line numbers, so it stays correct as the code
changes. Rebuild this PDF with `scripts/build_docs.sh`.

## Architecture

Two programs share one library, `im_common`:

| Part | Files | Role |
|------|-------|------|
| Server | `src/server/main.cpp` | logs users in, keeps the user table, sets up chats; never sees chat traffic or chat keys |
| Client | `src/client/main.cpp` | logs in, asks for chats, then talks directly to the partner |
| Sockets | `include/net/socket_util.hpp` | `TcpStream`, `TcpAccepter`, `TcpConnector` (POSIX TCP) |
| Framing | `include/net/message.hpp` | `send_msg()` / `recv_msg()`, the `MsgType` list |
| Fields | `include/net/codec.hpp` | `put_*` / `get_*` big-endian field packing |
| Crypto | `include/crypto/crypto.hpp` | RSA sign/verify, `DhKey`, `hmac_sha256()`, `random_bytes()` |
| Protection | `include/net/channel.hpp` | `derive_keys()`, `seal_record()`, `open_record()`, `Channel` |
| Handshakes | `include/net/handshake.hpp` | `login_client/server()`, `direct_initiate/respond()`, `recv_checked()` |
| Moving | `include/net/mover.hpp` | `move_chat()`, `accept_move()`, `pick_move_port()` |
| Risk | `include/net/risk.hpp` | `RiskMonitor`: per-port sliding window that decides when to move |
| Demo tools | `src/tools/mitm.cpp`, `src/tools/flood.cpp` | on-path attacker and endpoint flooder |

The server runs one thread per client (`Server::handle_client()`) plus a
timer thread for invite timeouts (`Server::sweep_invites()`). A client runs a
command thread, a server reader (`Client::read_server()`), a listener for
partners (`Client::listen_loop()`), one thread per partner connection
that does the handshake and then reads the chat (`Client::read_chat()`), a
move scheduler (`Client::schedule_loop()`), and a worker per move
(`Client::move_worker()`).

### Trust and credentials

Each user has a 2048-bit RSA key pair made by `scripts/gen_keys.sh`. The
server holds every user's public key; each client holds its own private key
and the other users' public keys. The server is not authenticated (the spec
allows this). Clients and server are assumed not compromised.

### Building blocks

Only the primitives the spec allows, from OpenSSL's libcrypto
(`src/crypto/crypto.cpp`); libssl/TLS is never linked.

- RSA signatures: `rsa_sign()` / `rsa_verify()`, SHA-256 digest
  (EVP_DigestSign/Verify, PKCS#1 v1.5 [5]).
- Diffie-Hellman: `DhKey`, the 2048-bit MODP group from RFC 3526 [2], a
  256-bit secret exponent. `dh_value_ok()` rejects 0, 1, p-1 and values
  >= p.
- Keyed hash: `hmac_sha256()` (HMAC [3] over SHA-256 [4]).
- Randomness: `random_bytes()` from one `std::mt19937_64` seeded from the
  clock and process id. The spec forbids a CSPRNG, so nonces, session ids
  and DH exponents all come from this standard PRNG.

## Wire format

Every message is one frame (`send_msg()` / `recv_msg()` in
`src/net/message.cpp`):

```
[ length (4 B, big-endian) | type (1 B) | body (length B) ]
```

`recv_msg()` rejects a length over 64 KiB before allocating and rejects an
unknown type. Fields inside a body use `codec.hpp`: fixed-size fields
(16-byte nonces and session ids, 256-byte DH values) or a 1-byte length
before a name (`put_str()`); every parser ends with `at_end()` so trailing
bytes are an error.

## Login (LOGIN1-3)

`login_client()` and `login_server()` in `src/net/handshake.cpp`:

```
client -> server  LOGIN1  name, g^c, nonce_c
server -> client  LOGIN2  g^s, nonce_s
client -> server  LOGIN3  Sign_client("auth" | name | g^c | g^s | nonce_c | nonce_s)
```

The server checks, cheapest first: name syntax (`name_ok()`), DH value,
that a public key exists for the name, that the name is not already logged
in, and finally the signature. The transcript (`auth_transcript()`)
contains the server's fresh `g^s` and `nonce_s`, so a recorded LOGIN3 is
useless in a later login. No password is used. Both sides then derive the
login channel keys from `g^cs` and the nonces and wipe the DH secret
(`finish_keys()`). Every handshake read has a 10-second timeout
(`HANDSHAKE_TIMEOUT_SEC`), so a silent peer can't hold a thread.

## Discovery and chat setup

After login every message is a protected record (below). Server handlers are
`Server::on_list()`, `on_request()`, `on_accept()`, `on_decline()`,
`on_end()`, `on_disconnect()`.

```
A -> S  LIST                       S -> A  USERS     available names
A -> S  REQUEST  bob               S -> B  INVITE    alice, session id
B -> S  ACCEPT   session id, port  (or DECLINE -> S -> A CHAT_FAILED)
S -> A  READY    session id, bob, B's IP, port
S -> B  READY    session id, alice
```

The server keeps a state per user (`UserState`: AVAILABLE, PENDING,
IN_CHAT) and drops any message that doesn't fit it (`[state] dropped ...`).
`USERS` lists only available users. The session id is 16 random bytes
(`Server::new_session_id()`). An invite left unanswered for 30 s is
cancelled for both sides by `sweep_invites()`. The client keeps its own state
(`ChatState` in `src/client/main.cpp`) and likewise drops out-of-state
messages.

## Direct handshake (DIRECT1-3)

`direct_initiate()` (A) and `direct_respond()` (B), over a new TCP
connection from A to B; the server is not involved:

```
A -> B  DIRECT1  session id, alice, g^a, nonce_a
B -> A  DIRECT2  g^b, nonce_b, Sign_B(T)
A -> B  DIRECT3  Sign_A(T)
T = "chat" | session id | alice | bob | g^a | g^b | nonce_a | nonce_b
```

B first checks DIRECT1 against its pending invite (session id and name, via
`invite_matches` in `Client::handle_incoming()`) and drops anything else
before doing crypto work. Each side verifies the other's signature with the
public key of the user the server named, so each knows the peer is the
intended user. `T` (`chat_transcript()`) binds the keys to this session id
and both fresh DH values. The keys come from DH, never from RSA transport;
the server never learns them. B waits at most 20 s for A to arrive
(`Client::wait_for_arrival()`).

## Keys and protected records

`derive_keys()` in `src/net/channel.cpp`:

```
main      = HMAC(g^xy, nonce_init | nonce_resp [| session id])
enc       = HMAC(main, "enc")
integrity = HMAC(main, "integrity")
moving    = HMAC(main, "moving")
```

`main` and the DH secret are wiped right away. A record
(`seal_record()` / `open_record()`) rides in a normal frame:

```
frame type = record type (clear, but covered by the tag)
frame body = [ seq (8 B) | ciphertext | tag (32 B) ]
keystream block i = HMAC(enc, dir | seq | i)
ciphertext        = plaintext XOR keystream
tag               = HMAC(integrity, dir | type | seq | ciphertext)
```

- **Confidentiality:** a keystream built from HMAC in counter mode; no
  RSA/AES/DES/ChaCha20. `dir` (who sent it) and `seq` make every block
  unique per key.
- **Integrity:** the tag covers direction, type, seq and ciphertext, and is
  checked first, with a constant-time compare (`mac_equal()`). Separate keys
  for encryption and integrity.
- **Freshness:** `Channel` keeps a send and a receive counter per direction;
  `open_record()` accepts only the exact next seq. Replays, reordering and
  drops are rejected (`EPROTO`). Because of `dir`, a record can't be
  reflected back to its sender.

`recv_checked()` (`handshake.cpp`) wraps `Channel::recv()`, logs each
accepted or rejected record, and keeps reading past rejected ones, so an
attack is dropped without killing the connection or changing protocol
state.

## Termination (END)

`end` on either client calls `Client::finish_chat()`: `END` (session id) to
the partner over the chat channel and to the server over the login channel.
The server frees each user on its own END (`Server::on_end()`). If a client
disconnects, `Server::on_disconnect()` sends END to its partner (or
CHAT_FAILED during setup). When a chat reader exits, it calls
`Channel::wipe_keys()`; `SessionKeys` also wipes itself when destroyed.

## Moving a chat (MOVE, RESUME1-2)

`move_chat()` (the mover) and `accept_move()` (the peer) in
`src/net/mover.cpp`. Either client can move. With `k` = the chat's moving
key and `n` = moves so far (`Channel::move_count()`, equal at both ends):

```
1. mover picks a port from its list, starting at HMAC(k, "port" | n) mod size
2. mover -> peer (old connection, protected)  MOVE     port
3. peer connects to the new port             RESUME1  n1, HMAC(k, "resume1" | n | port | n1)
4. mover checks it, replies                  RESUME2  n2, HMAC(k, "resume2" | n | port | n1 | n2)
5. both switch the Channel to the new socket (Channel::switch_stream());
   the old connection is half-closed and drained, then closed
```

Keys and seq numbers carry on, so confidentiality, integrity and freshness
hold during and after the move, and records in flight on the old connection
are neither lost nor reordered. `n` stops a RESUME from one move being
replayed in a later one; `n1` inside the RESUME2 tag makes it an answer to
this exact RESUME1. A connection to the new port that doesn't open with a
valid RESUME1 is dropped (`[mtd] dropped a connection on port ...`). If a
port is busy or no valid RESUME1 arrives within 5 s (`MOVE_TIMEOUT_MS`),
the chat stays where it was and the next port is tried. If both sides move
at once, each refuses the other's MOVE (`Channel::begin_move()`).

In the client, `move` starts `Client::move_worker()` (state MIGRATING; the
chat keeps flowing meanwhile), and `Client::read_chat()` follows a
partner's MOVE by calling `accept_move()`. Moves can also run on a
schedule: the optional last `im_client` argument sets an interval in
seconds (default 0, off), and the two sides take turns by move count so
they never collide (`Client::schedule_loop()`). `spare_ports()` never picks the port
the chat or listener is on now, nor a port that set off a risk trigger
while others are free.

### Reduced tracking

The MOVE is a sealed record, so the new port is not visible in the
application data; an observer sees only `MOVE 42 B seq=1 ciphertext=...`.
The port is chosen with the secret moving key, so knowing the old endpoint
and even the port list doesn't predict the next one. The new connection
carries no session id or name, only a nonce and a tag that look random to
an outsider. After a move the old connection is closed, and after a risk
trigger the old listening port is closed too, so the old endpoint no longer
answers at all. Still exposed (out of scope per the spec): the IP address
and the timing of the new TCP connection, visible to an on-path observer.

## Risk-responsive moving

`RiskMonitor` in `include/net/risk.hpp` / `src/net/risk.cpp` keeps, for each
exposed local port (the listener and the chat's port), a 10 s sliding
window (`RISK_WINDOW`) of two counts:

- attempts: connections accepted on the port (`Client::listen_loop()`);
- failures: handshakes that failed or timed out there
  (`Client::handle_incoming()`), connections dropped because 4 handshakes
  were already in progress (`MAX_PENDING_HANDSHAKES`), and chat records
  rejected by their tag or freshness check (the `on_reject` hook of
  `recv_checked()`).

More than 10 attempts (`RISK_MAX_ATTEMPTS`) or more than 5 failures
(`RISK_MAX_FAILURES`) in the window is a trigger. `Client::respond_to_risk()`
then logs `[mtd] risk trigger: 6 failures in 10 s on port 6101, moving`,
marks the port as burned, moves the listener to a spare port and closes the
old one (`Client::relocate_listener()`), and moves the chat. After a trigger
or any move, nothing fires again for 30 s (`RISK_COOLDOWN`), so a sustained
flood causes at most one move per 30 s, and the cap on handshakes in
progress keeps a flood from becoming a flood of threads. Both limits keep
the defense itself cheap.

Normal activity (a login, one chat setup, a handful of chat records) stays
far below both limits and never triggers. `im_flood` produces each kind of
abnormal traffic:

| Mode | Traffic | What the client logs |
|------|---------|----------------------|
| `connect` | connect and close | `[direct] dropped an incoming connection` (attempt and failure) |
| `junk` | a bogus DIRECT1 | `[direct] dropped DIRECT1 from flood (no matching invite)` (attempt and failure) |
| `hold` | idle connections | `[mtd] too many handshakes in progress; dropped a connection` (failures) |

<!-- pagebreak -->

## Where each property is shown

| Property | Code (file: function) | Log line that proves it |
|----------|-----------------------|-------------------------|
| Server/client operation | `server/main.cpp: Server::run, handle_client` | `[login] alice logged in from ...` |
| Discovery | `server/main.cpp: Server::on_list` | `[list] available: alice, bob` |
| Chat setup | `server/main.cpp: on_request, on_accept` | `[setup] bob accepted alice, session ... ready` |
| Direct messaging | `client/main.cpp: Client::read_chat` | `alice: hello bob` |
| Authentication | `handshake.cpp: login_server` | `[auth] signature OK for alice`; attack: `[auth] bad signature from alice, login rejected` |
| Unknown user | `handshake.cpp: load_peer_key` | `[auth] no public key on file for mallory` |
| Login replay | `handshake.cpp: auth_transcript` | `relogin: ... got fresh LOGIN2` then `bad signature` |
| Session establishment | `handshake.cpp: direct_initiate, direct_respond` | `[auth] signature OK for bob`, `[session] keys derived with bob; DH secret deleted` |
| Right session only | `client/main.cpp: Client::handle_incoming` | `[direct] dropped DIRECT1 from ... (no matching invite)` |
| Confidentiality | `channel.cpp: seal_record, apply_keystream` | mitm: `CHAT 49 B seq=0 ciphertext=8c7b...`; receiver: `[confidentiality] decrypted 9 B` |
| Integrity | `channel.cpp: open_record, compute_tag` | `[integrity] bad tag from alice (claimed seq=0), dropped` |
| Freshness | `channel.cpp: open_record`; `Channel::recv` | `[freshness] rejected seq=0 from alice, expected 1` |
| Protocol state | `server/main.cpp: UserState`; `client/main.cpp: ChatState` | `[state] dropped ...`; `chat with bob failed` |
| Termination | `client/main.cpp: finish_chat`; `server/main.cpp: on_end` | `[end] alice ended the chat`, `[session] chat keys with alice deleted` |
| Moving | `mover.cpp: move_chat, accept_move`; `client/main.cpp: Client::move_worker` | `[mtd] moved chat to port 6103` / `[mtd] partner moved the chat to port 6103`, then chat lines still arrive |
| Risk trigger | `risk.cpp: RiskMonitor::note_failure`; `client/main.cpp: Client::respond_to_risk` | `[mtd] risk trigger: 6 failures in 10 s on port 6101, moving` |
| Normal vs abnormal | `risk.hpp: RISK_MAX_ATTEMPTS, RISK_MAX_FAILURES` | no `risk trigger` during normal chat; one under `im_flood` |
| Old endpoint gone | `client/main.cpp: Client::relocate_listener` | `[mtd] listener moved from port 6101 to 6102; port 6101 closed`; flood: `accepted=0 refused=10 (endpoint closed)` |
| Reduced tracking | `mover.cpp: pick_move_port`; MOVE sealed by `Channel::send` | mitm: `MOVE 42 B seq=1 ciphertext=...` (no port visible) |

## Demo tools

- `im_mitm <listen port> <target ip> <target port>` (`src/tools/mitm.cpp`)
  forwards frames and prints what an eavesdropper sees. It has no keys; its
  `replay`, `modify`, `inject`, `tamper` and `relogin` commands copy, change
  or forge frames (using `seal_record()` with made-up keys for `inject`).
- `im_flood <ip> <port> [connect|junk|hold] [rate] [seconds]`
  (`src/tools/flood.cpp`) produces abnormal traffic at one endpoint and
  reports, each second, how many connections were accepted or refused.
- `scripts/demo.sh selftest` runs the full scenario and prints the proving
  log line per property; `docs/DEMO.md` is the hand-run version.
- `IM_ADVERTISE_PORT` (client, demo only) makes B tell the server a
  different port, so `im_mitm` can sit between A and B. It is dropped once
  B's listener moves, since the proxy only forwards to the old port.

## Known limits

- The PRNG is not cryptographically strong; the spec requires a standard
  PRNG, and the clock-and-pid seed is guessable in principle.
- Strict sequence numbers detect any lost or altered record, but don't
  recover from one: after a record is changed in flight, later records are
  rejected too.
- The server is not authenticated, as the spec allows; a fake server could
  see who wants to chat with whom, but not chat contents.
- Rejected chat records count as failures on the chat's port, so an
  attacker on the path who replays or forges six records in 10 s also
  triggers a move. That is intended (it is unusual activity at the
  endpoint), but it means such an attacker can force moves at most once
  per cooldown.

## References

[1] "CS 6349 Network Security programming project: Secure instant messaging
with moving-target defense," course handout, Fall 2026.

[2] T. Kivinen and M. Kojo, "More modular exponential (MODP) Diffie-Hellman
groups for Internet Key Exchange (IKE)," RFC 3526, May 2003.

[3] H. Krawczyk, M. Bellare, and R. Canetti, "HMAC: Keyed-hashing for message
authentication," RFC 2104, Feb. 1997.

[4] National Institute of Standards and Technology, "Secure hash standard
(SHS)," FIPS PUB 180-4, Aug. 2015.

[5] K. Moriarty, B. Kaliski, J. Jonsson, and A. Rusch, "PKCS #1: RSA
cryptography specifications version 2.2," RFC 8017, Nov. 2016.

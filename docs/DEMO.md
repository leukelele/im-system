# Demo script

Exact commands for the live demo, one terminal per program. Run everything
from the project root after building (`scripts/demo.sh build`) and making
keys (`scripts/demo.sh keys`, which also makes an attacker key
`keys-attacker/mallory.pem` that the server has never seen).

`scripts/demo.sh selftest` runs all of this unattended on ports 17000+ and
prints a PASS line with the proving log line for each item; it is a good
rehearsal and a fallback if a terminal misbehaves during the demo.

## Layout

```
          T2 mitm-s :5100                 T1 server :5000
 alice ------------------------------------>  (login, list, setup)
 (T4)                                          ^          ^
   |                                           |          |
   |      T3 mitm-c :6100      bob :6101       |          |
   +--------------------------> (T5) ----------+          |
          chat, through the          carol (T6) ----------+
          attacker
```

Alice reaches the server through one attacker and Bob through another, so
both paths (client-server and client-client) can be watched and attacked.
Scheduled moves are off by default, so the chat stays on the attacker's
path until it moves on request or on a risk trigger. To show scheduled
moving too, add an interval in seconds as a last argument (e.g. `30`) in a
separate run; with it on, the chat leaves the attacker's path at the first
scheduled move.
Bob tells the server port 6100 (the attacker) instead of his real 6101, via
the demo-only `IM_ADVERTISE_PORT` variable; nothing else changes.

## Terminals

| T | Command |
|---|---------|
| T1 | `build/im_server 5000 keys` |
| T2 | `build/im_mitm 5100 127.0.0.1 5000` |
| T3 | `build/im_mitm 6100 127.0.0.1 6101` |
| T4 | `build/im_client alice 127.0.0.1 5100 keys/alice.pem 6001,6002,6003` |
| T5 | `IM_ADVERTISE_PORT=6100 build/im_client bob 127.0.0.1 5000 keys/bob.pem 6101,6102,6103` |
| T6 | `build/im_client carol 127.0.0.1 5000 keys/carol.pem 6201,6202,6203` |
| T7 | spare, for attacks and the flood |

## Steps

Each step says what to type, and which log line to point at. The left
column numbers match the course's demo list (section 9 of the spec).

### 1, 2. Login and authentication attacks

1. Start T1, T2, T3. In T7, log in as alice with mallory's key:
   `build/im_client alice 127.0.0.1 5000 keys-attacker/mallory.pem 6301`.
   T1 shows `[auth] bad signature from alice, login rejected`. Type `quit`.
2. In T7, log in as a user the server doesn't know:
   `build/im_client mallory 127.0.0.1 5000 keys-attacker/mallory.pem 6302`.
   T1 shows `[auth] no public key on file for mallory`.
3. Start T4, T5, T6. Each shows `[auth] signed login transcript`,
   `[session] keys derived with server; DH secret deleted`, and
   `[login] logged in as <name>`. T1 shows `[auth] signature OK for <name>`.
4. Replayed login (do this at the end, after alice quits, since the server
   refuses a name that is still logged in): in T2 type `use 1`, then
   `relogin`. T2 shows `relogin: sent old LOGIN1, got fresh LOGIN2`; T1
   shows `[auth] bad signature from alice, login rejected`, because the old
   signature doesn't cover the server's fresh DH value and nonce.
5. Tampered login: in T2 type `tamper up`, then start alice again in T4.
   T2 shows `tampered #0 in flight`; T1 rejects the signature.

### 1. Discovery and chat setup

1. T4: `list` shows `[list] available: bob, carol`.
2. T4: `chat bob`. T5 shows `alice wants to chat`; type `accept`.
3. T1 shows `[setup] alice invited bob, session ...` and `bob accepted
   alice, session ... ready`.

### 3. Session establishment with the intended peer

T5 shows `[auth] signature OK for alice`, T4 shows `[auth] signature OK for
bob`, both show `[session] keys derived with ...; DH secret deleted` and
`chat with ... is active (protected)`. T3 shows the three handshake frames
`DIRECT1`, `DIRECT2`, `DIRECT3` going past.

### 4. Protected traffic and attacks on it

1. T4: `hello bob`; T5: `hi alice`. Each receiver shows `[integrity] tag OK,
   [freshness] seq=N OK, [confidentiality] decrypted ...`.
2. Observe: T3 shows `#3 up CHAT 49 B seq=0 ciphertext=8c7b...`. The text
   never appears. T2 shows the same for `LIST`/`USERS`.
3. Replay: T3 `replay 3`. T5: `[freshness] rejected seq=0 from alice,
   expected 1`.
4. Modify: T3 `modify 3` (flip a ciphertext byte), `modify 3 seq` (claim the
   expected seq), `modify 4 type` (turn a CHAT into an END). Receiver:
   `[integrity] bad tag from ...`, dropped.
5. Fabricate: T3 `inject up hello` and `inject down hi`. A record sealed
   with made-up keys and the right seq: `[integrity] bad tag`.
6. Client-server: T2 `list`, then `replay 3` (alice's LIST) shows T1
   `[freshness] rejected seq=0 from alice`; `modify 4` (USERS) shows T4
   `[integrity] bad tag from server`.
7. T4 sends another line; T5 gets it. Rejected records are dropped and the
   chat goes on.
8. T6: `list` shows `(nobody)`; `chat bob` gives `chat with bob failed`
   (bob is busy).

### 5. Termination

T4: `end`. T5 shows `[end] alice ended the chat` and `[session] chat keys
with alice deleted`; T1 shows `[end] alice left session ...` for each side.
Then T6 `chat alice`, T4 `accept`: a new session with new keys.
Quitting a client mid-chat makes T1 send `END` to the partner (`partner
disconnected from the server`).

### 6, 7, 8. Moving target defense

1. Normal activity: chat for a bit (including the attacks above, if they
   were more than 10 s ago); no `[mtd] risk trigger` lines.
2. Abnormal activity: in T7, flood bob's chat endpoint:
   `build/im_flood 127.0.0.1 6101 junk 30 5`.
3. Within a second T5 shows `[mtd] risk trigger: 6 failures in 10 s on
   port 6101, moving`, then `[mtd] listener moved from port 6101 to 6102;
   port 6101 closed` and `[mtd] moved chat to port 6103`. T4 shows `[mtd]
   partner moved the chat to port 6103`. T3 shows the move only as `MOVE 42
   B seq=1 ciphertext=...`.
4. Keep chatting in T4/T5: messages still arrive, seq numbers carry on (the
   same session, same keys). The chat no longer goes through T3.
5. The old endpoint is gone: the flood output switches to `accepted=0
   refused=30 (endpoint closed)`. Run `build/im_flood 127.0.0.1 6101
   connect 10 1` again to show nothing answers there.
6. Move on request: T4 `move`. T4 shows `[mtd] moved chat to port ...`,
   T5 `[mtd] partner moved the chat to port ...`; chat continues.
7. Reduced tracking: point at T3. It saw the MOVE but only as ciphertext;
   the new port is picked with the chat's moving key
   (`pick_move_port()` in `src/net/mover.cpp`) and the new connection
   carries no session id, so someone who knew only 6101 can't tell where
   the chat went.

Rejected records count as failures too, so if the attacks on protected
traffic (above) were less than 10 s before the flood, the trigger may fire
after only one or two flood connections. A trigger can fire at most once per 30 s.

`im_flood` modes: `connect` (open and close), `junk` (bogus DIRECT1),
`hold` (idle connections; past 4 in progress the client drops them).

## im_mitm commands

| Command | Effect | Expected at the receiver |
|---------|--------|--------------------------|
| `list` | print every frame seen on this connection | |
| `use <id>` | act on an older connection | |
| `replay <n>` | send frame n again | `[freshness] rejected` |
| `modify <n> [data, seq, type]` | send a changed copy of frame n | `[integrity] bad tag` |
| `inject <up, down> [text]` | forge a record under made-up keys | `[integrity] bad tag` |
| `tamper <up, down>` | flip a byte of the next frame in flight | handshake: bad signature |
| `relogin` | replay the captured LOGIN1/3 or DIRECT1/3 on a new connection | `[auth]` / `[direct]` rejection |

`up` is client to target, `down` is target to client. Tampering with a
record in flight (not a copy) is also detected, but the receiver then
rejects every later record too, since the strict sequence check sees a
gap; use `modify` to show a rejection without ending the chat.

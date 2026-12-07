IM-SYSTEM: SECURE INSTANT MESSAGING WITH MOVING-TARGET DEFENSE
CS 6349 Network Security, Fall 2026 - Luke Le

One server and many command-line clients. Users log in with RSA
signatures, find each other through the server, then chat directly over a
channel keyed with Diffie-Hellman. Every protected message is encrypted
with an HMAC-SHA256 keystream, tagged with HMAC-SHA256, and numbered for
freshness. An active chat can move to a new port when its endpoint sees
abnormal traffic. How it works and where each part is in the code:
docs/how-it-works.pdf.


1. LANGUAGE AND VERSION
-----------------------
C++17, built with CMake (3.10 or newer).
Tested with g++ 13.3, CMake 3.28, OpenSSL 3.0.13 on Ubuntu 24.04.
Runs on Linux or macOS.


2. DEPENDENCIES AND HOW TO INSTALL THEM
---------------------------------------
Needed: a C++17 compiler, CMake, OpenSSL headers and library, and the
openssl command-line tool (only used to make keys). Nothing is downloaded
during the build.

Ubuntu / Debian:
    sudo apt update
    sudo apt install -y build-essential cmake libssl-dev openssl

macOS (Homebrew):
    xcode-select --install
    brew install cmake openssl@3

(Unit tests are optional and off by default, because they download
GoogleTest. Turn them on with -DIM_BUILD_TESTS=ON.)


3. BUILD AND MAKE KEYS
----------------------
Run everything from the unzipped project folder.

    cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
    cmake --build build -j

On macOS, if CMake cannot find OpenSSL, add this to the first line:
    -DOPENSSL_ROOT_DIR="$(brew --prefix openssl@3)"

This makes four programs:
    build/im_server   the server
    build/im_client   the client
    build/im_mitm     demo attacker: sits between two parties, forwards and
                      prints what it sees, and can replay, modify, inject
                      or tamper with messages
    build/im_flood    demo attacker: sends abnormal traffic at one port to
                      trigger a migration

Make the user keys (alice, bob, carol) and an attacker key (mallory) that
the server has never seen:

    scripts/gen_keys.sh alice bob carol
    scripts/gen_keys.sh -o keys-attacker mallory

(scripts/demo.sh build and scripts/demo.sh keys do the same two steps.)


4. STARTING THE SERVER AND CLIENTS
----------------------------------
Server:
    build/im_server <port> <public key folder>
    build/im_server 5000 keys

Client:
    build/im_client <name> <server ip> <server port> <private key> <ports> [move every N s]
    build/im_client alice 127.0.0.1 5000 keys/alice.pem 6001,6002,6003
    build/im_client bob   127.0.0.1 5000 keys/bob.pem   6101,6102,6103
    build/im_client carol 127.0.0.1 5000 keys/carol.pem 6201,6202,6203

<ports> is the list of ports the client may listen on for a chat partner.
The first free one is used; the others are spares for moving a chat.
The optional last argument also moves an active chat every N seconds
(off by default).

Client commands:
    list            show available users
    chat <user>     ask the server for a chat with <user>
    accept/decline  answer a chat request
    end             end the current chat
    move            move the current chat to a new port now
    quit            log out and exit
    anything else   sent as a chat message while a chat is active


5. HOW TO TRIGGER A MIGRATION
-----------------------------
A chat moves in three ways:

a) Risk trigger (abnormal traffic). While bob is chatting on port 6101,
   flood that port from another terminal:

       build/im_flood 127.0.0.1 6101 junk 30 5

   (30 connections per second for 5 seconds, each sending a fake
   handshake.) More than 10 connections or 5 failures in 10 seconds on a
   port makes the client move. Bob shows:
       [mtd] risk trigger: 6 failures in 10 s on port 6101, moving
       [mtd] listener moved from port 6101 to 6102; port 6101 closed
       [mtd] moved chat to port 6103
   and alice shows:
       [mtd] partner moved the chat to port 6103
   The flood output switches to "refused" once the old port is closed.
   A trigger fires at most once every 30 seconds.

b) On request: type "move" in either client during a chat.

c) On a schedule: start the client with a last argument, e.g. 30.

Other im_flood modes: connect (open and close fast), hold (open and
leave idle).


6. DEMO STEPS
-------------
Rehearsal / backup: "scripts/demo.sh selftest" runs this whole demo by
itself on ports 17000+ and prints a PASS line, with the log line that
proves it, for each property. Logs go to demo-logs/.

Setup. Alice reaches the server through one attacker (T2) and reaches bob
through another (T3), so both kinds of traffic can be watched and attacked.
On one machine nothing is naturally "in the path", so bob is told to give
the server the attacker's port (6100) instead of his real one (6101) with
the demo-only setting IM_ADVERTISE_PORT. This only places the attacker; it
changes nothing else in the client.

Open 7 terminals in the project folder:

    T1  build/im_server 5000 keys
    T2  build/im_mitm 5100 127.0.0.1 5000
    T3  build/im_mitm 6100 127.0.0.1 6101
    T4  build/im_client alice 127.0.0.1 5100 keys/alice.pem 6001,6002,6003
    T5  IM_ADVERTISE_PORT=6100 build/im_client bob 127.0.0.1 5000 keys/bob.pem 6101,6102,6103
    T6  build/im_client carol 127.0.0.1 5000 keys/carol.pem 6201,6202,6203
    T7  spare, for attacks

Stage 0 - Setup
    Unzip, build and make keys (section 3). Start T1, T2, T3.

Stage 1 - Working application
    1. Start T4, T5, T6. Each shows "[login] logged in as <name>".
       T1 shows "[auth] signature OK for <name>".
    2. T4: list            -> "[list] available: bob, carol"
    3. T4: chat bob        T5 shows "alice wants to chat"; T5: accept
       T1 shows "[setup] ... bob accepted alice, session ... ready".
       T4 and T5 show "chat with ... is active (protected)".
    4. T4: hello bob       T5 shows "alice: hello bob"
       T5: hi alice        T4 shows "bob: hi alice"
    5. T6: chat bob        -> "chat with bob failed" (bob is busy)
    6. T4: end             T5 shows "[end] alice ended the chat" and
       "[session] chat keys with alice deleted"; T1 shows
       "[end] alice left session ...".
    7. T4: chat bob, T5: accept   (a new chat with new keys, used below)

Stage 2 - Security (where in the code, and the logs)
    Authentication     src/net/handshake.cpp  login_client(), login_server()
    Session setup      src/net/handshake.cpp  direct_initiate(), direct_respond()
    Confidentiality    src/net/channel.cpp    apply_keystream()
    Integrity          src/net/channel.cpp    compute_tag(), open_record()
    Freshness          src/net/channel.cpp    open_record() (exact next seq)
    Keys               src/net/channel.cpp    derive_keys()

    1. Logins: T1 "[auth] signature OK for ..."; each client
       "[session] keys derived with server; DH secret deleted".
    2. Chat setup: T4 and T5 "[auth] signature OK for <partner>" and
       "[session] keys derived with ...; DH secret deleted".
    3. T4: hello again. T5 shows
       "[integrity] tag OK, [freshness] seq=N OK, [confidentiality] decrypted ..."
    4. Confidentiality: T3: list. It shows "CHAT ... ciphertext=..."; the
       text never appears.
    5. Replay: T3: replay 3     T5: "[freshness] rejected seq=0 from alice"
    6. Modify: T3: modify 3     T5: "[integrity] bad tag from alice ..., dropped"
       (also: "modify 3 seq" and "inject up hello", same result)
    7. T4: still here    -> T5 gets it; rejected messages don't break the chat.
    8. Fake login: T6: quit (the server refuses a name already logged
       in, so free carol's name first). Then T7:
           build/im_client carol 127.0.0.1 5000 keys-attacker/mallory.pem 6301
       T1: "[auth] bad signature from carol, login rejected". Type quit.
       Unknown user: T7:
           build/im_client mallory 127.0.0.1 5000 keys-attacker/mallory.pem 6302
       T1: "[auth] no public key on file for mallory"

Stage 3 - Moving-Target Defense
    Wait about 10 seconds after the attacks above (rejected messages count
    as failures too, so the trigger could fire early).
    1. Chat normally in T4/T5: no "[mtd] risk trigger" lines.
    2. T7: build/im_flood 127.0.0.1 6101 junk 30 5
    3. T5 shows the risk trigger and the move to port 6103; T4 shows
       "partner moved the chat to port 6103" (section 5).
    4. T4: after the move  -> T5 gets it. Same chat, same keys, seq numbers
       carry on. T3 saw the MOVE only as ciphertext and no longer sees the
       chat.
    5. Old endpoint is gone:
           build/im_flood 127.0.0.1 6101 connect 10 1
       shows "accepted=0 refused=10 (endpoint closed)".
    6. T4: move    -> moves again on request; the chat continues.
    Code: src/net/risk.cpp (trigger), src/net/mover.cpp pick_move_port()
    and move_chat() (the move).

End: type quit in each client, then Ctrl-C the server and attackers.

#!/usr/bin/env bash
# demo helper: builds the project, makes keys, and runs the whole graded
# scenario unattended, printing the log line that proves each property.
#
#   usage: scripts/demo.sh build      configure + build from scratch (offline)
#          scripts/demo.sh keys       keys for alice, bob, carol (+ an
#                                     attacker key "mallory" kept apart)
#          scripts/demo.sh selftest   run everything below; logs land in
#                                     demo-logs/, one file per program
#
# the interactive version of the same steps (one terminal per program) is
# in docs/DEMO.md. run from the project root.
set -uo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
bin="$root/build"
logs="$root/demo-logs"
cd "$root"

# ports used by the selftest, all offset from DEMO_PORT_BASE so it can run
# next to a manual demo on the usual 5000/6000s
base="${DEMO_PORT_BASE:-17000}"
server_port=$((base))
mitm_server_port=$((base + 100))    # alice logs in through here
mitm_chat_port=$((base + 200))      # what bob tells the server
bob_port=$((base + 201))            # bob's real chat port
alice_ports="$((base + 301)),$((base + 302)),$((base + 303))"
bob_ports="$bob_port,$((base + 202)),$((base + 203))"
carol_ports="$((base + 401)),$((base + 402)),$((base + 403))"
spare_port=$((base + 501))          # impostor / unknown / tampered logins

build() {
    cmake -S "$root" -B "$bin" -DCMAKE_BUILD_TYPE=Release &&
        cmake --build "$bin" -j"$(nproc 2>/dev/null || echo 2)"
}

keys() {
    "$root/scripts/gen_keys.sh" alice bob carol
    # an attacker's own key pair, which the server has never seen
    "$root/scripts/gen_keys.sh" -o keys-attacker mallory
}

# ---------------------------------------------------------------------------
# selftest plumbing
# ---------------------------------------------------------------------------

pids=()
cleanup() {
    for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null; done
    wait 2>/dev/null
}
trap cleanup EXIT

# start <name> <cmd...>: runs cmd with its stdin on fd ${fd_<name>} and its
# output in demo-logs/<name>.log
start() {
    local name="$1"; shift
    local fd
    # the child must not hold the other programs' stdin pipes open, or
    # closing one of them later would never reach its program
    exec {fd}> >(
        for v in "${!fd_@}"; do eval "exec ${!v}>&-"; done
        exec "$@" > "$logs/$name.log" 2>&1
    )
    pids+=("$!")
    printf -v "fd_$name" '%s' "$fd"
}

# say <name> <line>: types a line into that program
say() {
    local var="fd_$1"
    echo "$2" >&"${!var}"
    sleep 0.3
}

# stop <name>: closes its stdin (quit for clients, mitm)
stop() {
    local var="fd_$1"
    eval "exec ${!var}>&-"
}

# wait_for <log> <pattern> [seconds]: 0 once the line shows up
wait_for() {
    local file="$logs/$1.log" pattern="$2" limit="${3:-10}"
    local i
    for ((i = 0; i < limit * 10; i++)); do
        grep -q -- "$pattern" "$file" 2>/dev/null && return 0
        sleep 0.1
    done
    echo "  !! timed out waiting for '$pattern' in $1.log"
    return 1
}

passes=0
fails=0

# check <label> <log> <pattern>: prints PASS with the proving line, or FAIL
check() {
    local label="$1" file="$2" pattern="$3" line
    line="$(grep -m1 -- "$pattern" "$logs/$file.log" 2>/dev/null)"
    if [[ -n "$line" ]]; then
        printf '  PASS  %-34s %s.log: %s\n' "$label" "$file" "$line"
        ((passes++))
    else
        printf '  FAIL  %-34s (no "%s" in %s.log)\n' "$label" "$pattern" "$file"
        ((fails++))
    fi
}

# check_absent <label> <log> <pattern>: PASS if the text never appears
check_absent() {
    local label="$1" file="$2" pattern="$3"
    if grep -q -- "$pattern" "$logs/$file.log" 2>/dev/null; then
        printf '  FAIL  %-34s "%s" visible in %s.log\n' "$label" "$pattern" "$file"
        ((fails++))
    else
        printf '  PASS  %-34s "%s" never appears in %s.log\n' "$label" "$pattern" "$file"
        ((passes++))
    fi
}

# check_count <label> <log> <pattern> <n>: PASS if the line shows up n+ times
check_count() {
    local label="$1" file="$2" pattern="$3" want="$4" got
    got="$(grep -c -- "$pattern" "$logs/$file.log" 2>/dev/null)"
    if ((got >= want)); then
        printf '  PASS  %-34s %s.log: "%s" x%s\n' "$label" "$file" "$pattern" "$got"
        ((passes++))
    else
        printf '  FAIL  %-34s "%s" x%s in %s.log, wanted %s\n' "$label" "$pattern" \
            "${got:-0}" "$file" "$want"
        ((fails++))
    fi
}

client() {
    # client <name> <server port> <ports> [key file]. scheduled moves are
    # turned off explicitly (last arg 0), so the chat only moves when the
    # test makes it, whatever the client's default
    local name="$1" port="$2" ports="$3" key="${4:-keys/$1.pem}"
    echo "$bin/im_client" "$name" 127.0.0.1 "$port" "$key" "$ports" 0
}

selftest() {
    [[ -x "$bin/im_server" && -x "$bin/im_mitm" ]] || build || exit 1
    [[ -f keys/alice.pem && -f keys-attacker/mallory.pem ]] || keys
    rm -rf "$logs" && mkdir -p "$logs"

    echo "== starting server and the two on-path attackers"
    start server "$bin/im_server" "$server_port" keys
    wait_for server "listening on port" || exit 1
    start mitm_server "$bin/im_mitm" "$mitm_server_port" 127.0.0.1 "$server_port"
    start mitm_chat "$bin/im_mitm" "$mitm_chat_port" 127.0.0.1 "$bob_port"
    wait_for mitm_server "listening on" && wait_for mitm_chat "listening on"

    echo "== authentication: impostor and unknown user"
    start impostor $(client alice "$server_port" "$spare_port" keys-attacker/mallory.pem)
    wait_for server "bad signature from alice"
    stop impostor
    start unknown $(client mallory "$server_port" "$((spare_port + 1))" keys-attacker/mallory.pem)
    wait_for server "no public key on file for mallory"
    stop unknown

    echo "== login: alice (through mitm_server), bob, carol"
    start alice $(client alice "$mitm_server_port" "$alice_ports")
    IM_ADVERTISE_PORT=$mitm_chat_port \
        start bob $(client bob "$server_port" "$bob_ports")
    start carol $(client carol "$server_port" "$carol_ports")
    wait_for alice "logged in as" && wait_for bob "logged in as" &&
        wait_for carol "logged in as" || exit 1

    echo "== discovery and chat setup"
    say alice list                                   # mitm_server #3 / #4
    wait_for alice "available:"
    say carol list
    say alice "chat bob"
    wait_for bob "wants to chat"
    say bob accept
    wait_for alice "is active" && wait_for bob "is active" || exit 1

    echo "== direct messaging (through mitm_chat)"
    say alice "hello bob"                            # mitm_chat #3
    wait_for bob "alice: hello bob"
    say bob "hi alice"                               # mitm_chat #4
    wait_for alice "bob: hi alice"

    echo "== busy user: carol can't take bob while he chats"
    say carol list
    say carol "chat bob"
    wait_for carol "failed"

    echo "== attacks on the chat (mitm_chat)"
    say mitm_chat list
    say mitm_chat "replay 3"
    wait_for bob "\[freshness\] rejected"
    say mitm_chat "modify 3"
    say mitm_chat "modify 3 seq"
    say mitm_chat "modify 4 type"
    say mitm_chat "inject up forged hello"
    say mitm_chat "inject down forged reply"
    sleep 0.5
    say alice "still here after the attacks"
    wait_for bob "alice: still here after the attacks"

    echo "== attacks on client-server traffic (mitm_server)"
    say mitm_server "replay 3"                       # alice's LIST again
    wait_for server "\[freshness\] rejected seq=0 from alice"
    say mitm_server "modify 4"                       # USERS to alice
    wait_for alice "bad tag from server"

    echo "== abnormal traffic at bob's chat endpoint: risk trigger, move"
    # normal use so far must not have tripped anything
    cp "$logs/bob.log" "$logs/bob-before-flood.log"
    "$bin/im_flood" 127.0.0.1 "$bob_port" junk 30 3 > "$logs/flood.log" 2>&1
    wait_for bob "moved chat to port" 10
    wait_for alice "partner moved the chat to port"
    say alice "the flood did not stop us"
    wait_for bob "alice: the flood did not stop us"
    # the old endpoint no longer answers
    "$bin/im_flood" 127.0.0.1 "$bob_port" connect 10 1 > "$logs/flood-after.log" 2>&1

    echo "== moving on request, the other way"
    say alice move
    wait_for alice "moved chat to port" 10
    wait_for bob "partner moved the chat to port"
    say alice "after the second move"
    wait_for bob "alice: after the second move"

    echo "== termination"
    say alice end
    wait_for bob "ended the chat" && wait_for server "left session"
    wait_for alice "chat keys with bob deleted"

    echo "== second chat: carol with alice"
    say carol "chat alice"
    wait_for alice "wants to chat"
    say alice accept
    wait_for carol "is active"
    say carol "hi alice, it's carol"
    wait_for alice "carol: hi alice"
    say carol end
    wait_for alice "carol ended the chat"

    echo "== replaying alice's old login, then tampering with a new one"
    stop alice
    wait_for server "alice disconnected"
    say mitm_server "use 1"
    say mitm_server relogin
    wait_for mitm_server "relogin: target hung up"
    say mitm_server "tamper up"
    start alice2 $(client alice "$mitm_server_port" "$((spare_port + 2))")
    wait_for mitm_server "tampered"
    sleep 1
    stop alice2
    stop bob
    stop carol
    stop mitm_chat
    stop mitm_server
    sleep 1

    echo
    echo "== evidence (log line that shows each property)"
    check "server up"                    server "listening on port"
    check "auth: impostor key rejected"  server "bad signature from alice, login rejected"
    check "auth: unknown user rejected"  server "no public key on file for mallory"
    check "auth: signature verified"     server "signature OK for alice"
    check "auth: login replay rejected"  mitm_server "relogin: target hung up"
    check "auth: tampered LOGIN1"        mitm_server "tampered #"
    # impostor + replayed login + tampered login = three rejections
    check_count "auth: all three rejected"   server "bad signature from alice, login rejected" 3
    check "login"                        server "alice logged in from"
    check "discovery"                    carol "available: alice, bob"
    check "chat setup (server)"          server "accepted alice, session"
    check "session: B checks A's sig"    bob "signature OK for alice"
    check "session: A checks B's sig"    alice "signature OK for bob"
    check "session: keys, DH deleted"    alice "keys derived with bob; DH secret deleted"
    check "direct message"               bob "alice: hello bob"
    check "busy user refused"            carol "chat with bob failed"
    check "integrity+freshness accept"   bob "tag OK, \[freshness\] seq=.* from alice"
    check "confidentiality: on wire"     mitm_chat "CHAT .* ciphertext="
    check_absent "confidentiality: no text" mitm_chat "hello bob"
    check_absent "confidentiality: no list" mitm_server "carol"
    check "freshness: chat replay"       bob "\[freshness\] rejected seq=0 from alice, expected"
    check "integrity: modified chat"     bob "\[integrity\] bad tag from alice"
    check "integrity: forged to alice"   alice "\[integrity\] bad tag from bob"
    check "freshness: server replay"     server "\[freshness\] rejected seq=0 from alice"
    check "integrity: modified USERS"    alice "bad tag from server"
    check "chat continues after attacks" bob "alice: still here after the attacks"
    check "flood reached endpoint"       bob "dropped DIRECT1 from flood"
    check_absent "mtd: quiet before flood"  bob-before-flood "risk trigger"
    check "mtd: risk trigger"            bob "\[mtd\] risk trigger:"
    check "mtd: listener moved"          bob "\[mtd\] listener moved from port $bob_port"
    check "mtd: chat moved (bob)"        bob "\[mtd\] moved chat to port"
    check "mtd: alice followed"          alice "\[mtd\] partner moved the chat to port"
    check "mtd: MOVE sealed on wire"     mitm_chat "MOVE .* ciphertext="
    check "mtd: chat continues"          bob "alice: the flood did not stop us"
    check "mtd: old endpoint closed"     flood-after "accepted=0 refused="
    check "mtd: move on request"         alice "\[mtd\] moved chat to port"
    check "mtd: chat after 2nd move"     bob "alice: after the second move"
    check "termination: peer told"       bob "alice ended the chat"
    check "termination: server told"     server "alice left session"
    check "termination: keys wiped"      bob "chat keys with alice deleted"
    check "second pair"                  alice "carol: hi alice"
    echo
    echo "$passes passed, $fails failed; full logs in demo-logs/"
    ((fails == 0))
}

case "${1:-}" in
    build)    build ;;
    keys)     keys ;;
    selftest) selftest ;;
    *)
        echo "usage: $0 build | keys | selftest" >&2
        exit 1
        ;;
esac

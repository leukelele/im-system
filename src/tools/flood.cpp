#include "crypto/crypto.hpp"
#include "net/codec.hpp"
#include "net/message.hpp"
#include "net/socket_util.hpp"

#include <atomic>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <iostream>
#include <memory>
#include <string>
#include <system_error>
#include <thread>
#include <vector>

/**
 * @brief im_flood: abnormal traffic at one endpoint, to trigger
 *        risk-responsive moving (step 8) during the demo
 *
 * modes:
 *   connect  open a connection and close it at once (accept churn)
 *   junk     open a connection and send a DIRECT1 with a made-up session
 *            id, which the client logs and drops ("no matching invite")
 *   hold     open connections and leave them idle; each holds one of the
 *            client's few handshake slots until HANDSHAKE_TIMEOUT_SEC runs
 *            out, and the rest are dropped and counted as failures
 *
 * once a second it prints how many attempts were accepted and refused, so
 * the moment the endpoint stops serving (the chat moved away, and the old
 * port was closed) shows up as "refused" taking over.
 *
 * usage: im_flood <ip> <port> [mode] [rate per s] [seconds]
 *   e.g. im_flood 127.0.0.1 6002 junk 50 20
 *   defaults: junk, 50 per second, 15 seconds
 */

namespace {

enum class Mode { CONNECT, JUNK, HOLD };

constexpr size_t HOLD_MAX = 200;     // cap on idle connections kept open

int parse_mode(const std::string& text, Mode& mode) {
    if (text == "connect") { mode = Mode::CONNECT; return 0; }
    if (text == "junk")    { mode = Mode::JUNK;    return 0; }
    if (text == "hold")    { mode = Mode::HOLD;    return 0; }
    return -1;
}   // parse_mode

// a well-formed DIRECT1 that matches no invite; a client that is already in
// a chat (or has none pending) drops it before doing any crypto work
std::vector<uint8_t> junk_direct1() {
    std::vector<uint8_t> body;
    put_bytes(body, random_bytes(SESSION_ID_LEN));
    put_str(body, "flood");
    put_bytes(body, random_bytes(DH_VALUE_LEN));
    put_bytes(body, random_bytes(NONCE_LEN));
    return body;
}   // junk_direct1

} // namespace

int main(int argc, char* argv[]) {

    if (argc < 3 || argc > 6) {
        std::cerr << "usage: " << argv[0]
                  << " <ip> <port> [connect|junk|hold] [rate per s] [seconds]\n"
                  << "  e.g. " << argv[0] << " 127.0.0.1 6002 junk 50 20\n";
        return 1;
    }

    const char* ip = argv[1];
    int port = std::atoi(argv[2]);
    std::string mode_name = argc > 3 ? argv[3] : "junk";
    Mode mode;
    if (parse_mode(mode_name, mode) == -1) {
        std::cerr << "mode must be connect, junk or hold\n";
        return 1;
    }
    int rate    = argc > 4 ? std::atoi(argv[4]) : 50;
    int seconds = argc > 5 ? std::atoi(argv[5]) : 15;
    if (port < 1 || port > 65535 || rate < 1 || seconds < 1) {
        std::cerr << "port, rate and seconds must be positive\n";
        return 1;
    }

    std::cout << "[flood] " << mode_name << " flood on "
              << ip << ":" << port << ", " << rate << "/s for " << seconds
              << " s" << std::endl;

    // connections kept open in hold mode; oldest dropped past HOLD_MAX
    std::deque<std::unique_ptr<TcpStream>> held;
    std::vector<uint8_t> body = junk_direct1();

    auto gap = std::chrono::microseconds(1000000 / rate);
    auto start = std::chrono::steady_clock::now();
    auto next = start;
    long ok = 0, refused = 0, total_ok = 0, total_refused = 0;
    int second = 0;

    while (second < seconds) {
        try {
            TcpConnector connector;
            auto stream = std::make_unique<TcpStream>(connector.connect(port, ip));
            if (mode == Mode::JUNK)
                send_msg(*stream, MsgType::DIRECT1, body);
            if (mode == Mode::HOLD) {
                held.push_back(std::move(stream));
                if (held.size() > HOLD_MAX) held.pop_front();
            }
            ++ok;
        } catch (const std::system_error&) {
            // usually ECONNREFUSED: nothing listens on that port any more
            ++refused;
        }

        next += gap;
        std::this_thread::sleep_until(next);

        auto elapsed = std::chrono::steady_clock::now() - start;
        if (elapsed >= std::chrono::seconds(second + 1)) {
            ++second;
            std::cout << "[flood] t=" << second << "s accepted=" << ok
                      << " refused=" << refused
                      << (ok == 0 && refused > 0 ? "  (endpoint closed)" : "")
                      << std::endl;
            total_ok += ok;
            total_refused += refused;
            ok = refused = 0;
        }
    }

    std::cout << "[flood] done: accepted=" << total_ok
              << " refused=" << total_refused << std::endl;
    return 0;
}   // main

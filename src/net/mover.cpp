#include "net/mover.hpp"

#include "crypto/crypto.hpp"
#include "net/codec.hpp"
#include "net/message.hpp"
#include "net/socket_util.hpp"

#include <arpa/inet.h>   // inet_ntop

#include <cerrno>
#include <chrono>
#include <optional>
#include <string>
#include <system_error>
#include <utility>

namespace {

// releases the begin_move() claim on every way out of a move
class MoveClaim {
    public:
        explicit MoveClaim(Channel& chat) : chat_(chat), held_(chat.begin_move()) {}
        ~MoveClaim() { if (held_) chat_.end_move(); }
        bool held() const { return held_; }

    private:
        Channel& chat_;
        bool     held_;
};

void note(const MoveLog& log, const std::string& line) {
    if (log) log(line);
}   // note

// HMAC(k, label || n || port || n1 [|| n2]) for RESUME1 / RESUME2
int resume_tag(const std::vector<uint8_t>& key, const char* label,
               uint64_t move_count, uint16_t port,
               const std::vector<uint8_t>& n1, const std::vector<uint8_t>& n2,
               std::vector<uint8_t>& tag) {

    std::string text(label);
    std::vector<uint8_t> input(text.begin(), text.end());
    put_u64(input, move_count);
    put_u16(input, port);
    put_bytes(input, n1);
    put_bytes(input, n2);
    return hmac_sha256(key, input, tag);
}   // resume_tag

// splits a RESUME body into nonce + tag; false if it isn't exactly that
bool split_resume(const std::vector<uint8_t>& body, std::vector<uint8_t>& nonce,
                  std::vector<uint8_t>& tag) {
    size_t pos = 0;
    return get_bytes(body, pos, NONCE_LEN, nonce) == 0 &&
           get_bytes(body, pos, TAG_LEN, tag) == 0 && at_end(body, pos);
}   // split_resume

// waits on `accepter` until `deadline` for a connection that opens with a
// valid RESUME1. anything else is dropped and the wait goes on. on success
// `n1` holds the peer's nonce
std::optional<TcpStream> wait_resume1(TcpAccepter& accepter, const Channel& chat,
                                      uint64_t move_count, uint16_t port,
                                      std::chrono::steady_clock::time_point deadline,
                                      std::vector<uint8_t>& n1, const MoveLog& log) {

    using namespace std::chrono;
    while (true) {
        auto left = duration_cast<milliseconds>(deadline - steady_clock::now()).count();
        if (left <= 0) return std::nullopt;

        std::optional<TcpStream> conn;
        try {
            accepter.set_timeout(static_cast<int>(left));
            conn.emplace(accepter.accept());
        } catch (const std::system_error&) {
            return std::nullopt;    // timed out (EAGAIN) or stopped
        }

        // a silent connection mustn't hold us past the deadline either
        conn->set_recv_timeout(static_cast<int>(left));

        Message msg;
        std::vector<uint8_t> tag, expected;
        if (recv_msg(*conn, msg) == 1 && msg.type == MsgType::RESUME1 &&
            split_resume(msg.body, n1, tag) &&
            resume_tag(chat.moving_key(), "resume1", move_count, port, n1, {},
                       expected) == 0 &&
            mac_equal(tag, expected)) {
            conn->set_recv_timeout(0);
            return conn;
        }
        note(log, "[mtd] dropped a connection on port " + std::to_string(port) +
                  " without a valid RESUME1");
    }
}   // wait_resume1

// one attempt at moving to `port`: 0 = moved, 1 = this port didn't work
// (try the next), -1 = the old connection broke while sending MOVE
int try_port(Channel& chat, int port, uint64_t move_count, int timeout_ms,
             const MoveLog& log) {

    auto port16 = static_cast<uint16_t>(port);
    std::string port_str = std::to_string(port);

    // step 1: listen before announcing, so the peer can't race ahead of us
    TcpAccepter accepter(port);
    if (accepter.start() != 0) {
        note(log, "[mtd] port " + port_str + " unavailable, trying another");
        return 1;
    }

    // step 2: MOVE on the old connection, protected like any chat record
    std::vector<uint8_t> move_body;
    put_u16(move_body, port16);
    if (chat.send(MsgType::MOVE, move_body) != 0) return -1;

    // step 4: wait for the partner's RESUME1, then answer with RESUME2
    auto deadline = std::chrono::steady_clock::now() +
                    std::chrono::milliseconds(timeout_ms);
    std::vector<uint8_t> n1;
    std::optional<TcpStream> conn = wait_resume1(accepter, chat, move_count,
                                                 port16, deadline, n1, log);
    if (!conn) {
        note(log, "[mtd] no valid RESUME1 on port " + port_str +
                  " in time; staying on the old connection");
        return 1;
    }

    std::vector<uint8_t> n2 = random_bytes(NONCE_LEN);
    std::vector<uint8_t> tag;
    if (resume_tag(chat.moving_key(), "resume2", move_count, port16, n1, n2,
                   tag) != 0)
        return 1;
    Message resume2{MsgType::RESUME2, {}};
    put_bytes(resume2.body, n2);
    put_bytes(resume2.body, tag);

    // step 5: RESUME2 goes out as the switch's hello, so no chat record can
    // get ahead of it on the new connection. the accepter closes on return,
    // so the port stops listening right away
    if (chat.switch_stream(std::move(*conn), &resume2) != 0) {
        note(log, "[mtd] couldn't send RESUME2 on port " + port_str +
                  "; staying on the old connection");
        return 1;
    }
    return 0;
}   // try_port

} // namespace


int pick_move_port(const std::vector<uint8_t>& moving_key,
                   uint64_t move_count, size_t port_count, size_t& index) {

    if (port_count == 0) {
        errno = EINVAL;
        return -1;
    }

    std::string text("port");
    std::vector<uint8_t> input(text.begin(), text.end());
    put_u64(input, move_count);

    std::vector<uint8_t> mac;
    if (hmac_sha256(moving_key, input, mac) != 0) return -1;

    size_t pos = 0;
    uint32_t value = 0;
    get_u32(mac, pos, value);
    index = value % port_count;
    return 0;
}   // pick_move_port

int move_chat(Channel& chat, const std::vector<int>& ports, int& new_port,
              const MoveLog& log, int timeout_ms) {

    MoveClaim claim(chat);
    if (!claim.held()) {
        errno = EBUSY;
        return -1;
    }

    uint64_t move_count = chat.move_count();
    size_t start;
    if (pick_move_port(chat.moving_key(), move_count, ports.size(), start) != 0)
        return -1;

    // the hmac picks where to start; on failure walk on through the list,
    // so every port gets one try
    for (size_t i = 0; i < ports.size(); ++i) {
        int port = ports[(start + i) % ports.size()];
        int rc = try_port(chat, port, move_count, timeout_ms, log);
        if (rc == -1) return -1;    // errno from send_msg()
        if (rc == 0) {
            new_port = port;
            note(log, "[mtd] moved chat to port " + std::to_string(port));
            return 0;
        }
    }

    note(log, "[mtd] no port in the list worked; chat stays where it was");
    errno = EADDRNOTAVAIL;
    return -1;
}   // move_chat

int accept_move(Channel& chat, const std::vector<uint8_t>& move_body,
                int& new_port, const MoveLog& log, int timeout_ms) {

    MoveClaim claim(chat);
    if (!claim.held()) {
        note(log, "[mtd] dropped MOVE: a move is already running");
        errno = EBUSY;
        return -1;
    }

    uint16_t port;
    size_t pos = 0;
    if (get_u16(move_body, pos, port) != 0 || !at_end(move_body, pos) ||
        port == 0) {
        note(log, "[mtd] dropped a malformed MOVE");
        errno = EBADMSG;
        return -1;
    }
    std::string port_str = std::to_string(port);

    // the new endpoint is the mover's address (the one we already talk to)
    // at the new port
    in_addr addr{};
    addr.s_addr = chat.peer_ip();
    char ip_str[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &addr, ip_str, sizeof(ip_str));

    std::optional<TcpStream> conn;
    try {
        TcpConnector connector;
        conn.emplace(connector.connect(port, ip_str));
    } catch (const std::system_error& e) {
        note(log, "[mtd] can't reach partner's new port " + port_str +
                  "; staying on the old connection");
        errno = e.code().value();
        return -1;
    }
    conn->set_recv_timeout(timeout_ms);

    uint64_t move_count = chat.move_count();
    std::vector<uint8_t> n1 = random_bytes(NONCE_LEN);
    std::vector<uint8_t> tag;
    if (resume_tag(chat.moving_key(), "resume1", move_count, port, n1, {}, tag) != 0)
        return -1;
    std::vector<uint8_t> resume1;
    put_bytes(resume1, n1);
    put_bytes(resume1, tag);
    if (send_msg(*conn, MsgType::RESUME1, resume1) != 0) return -1;

    Message msg;
    int rc = recv_msg(*conn, msg);
    if (rc != 1) {
        note(log, "[mtd] no RESUME2 from partner on port " + port_str +
                  "; staying on the old connection");
        if (rc == 0) errno = ECONNRESET;
        return -1;
    }

    std::vector<uint8_t> n2, expected;
    if (msg.type != MsgType::RESUME2 || !split_resume(msg.body, n2, tag) ||
        resume_tag(chat.moving_key(), "resume2", move_count, port, n1, n2,
                   expected) != 0 ||
        !mac_equal(tag, expected)) {
        note(log, "[mtd] bad RESUME2 on port " + port_str +
                  "; staying on the old connection");
        errno = EBADMSG;
        return -1;
    }

    conn->set_recv_timeout(0);
    if (chat.switch_stream(std::move(*conn)) != 0) return -1;
    new_port = port;
    note(log, "[mtd] partner moved the chat to port " + port_str);
    return 0;
}   // accept_move

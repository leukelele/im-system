#include "crypto/crypto.hpp"
#include "net/channel.hpp"
#include "net/codec.hpp"
#include "net/handshake.hpp"
#include "net/message.hpp"
#include "net/socket_util.hpp"

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

/**
 * @brief im_mitm: an on-path attacker for the demo
 *
 * sits between a client and whatever it connects to (the server, or a chat
 * partner) and forwards every frame, printing what an eavesdropper sees.
 * it holds no keys, so all it can do with a protected record is copy,
 * change or forge it; each of those should be rejected at the far end:
 *
 *   replay <n>         sends frame #n again, unchanged      -> [freshness]
 *   modify <n> [what]  sends a changed copy of frame #n      -> [integrity]
 *                      what = data (default) | seq | type
 *   inject <dir> [txt] sends a record sealed under a made-up key with the
 *                      next expected seq                      -> [integrity]
 *   tamper <dir>       flips one byte of the next frame in <dir> instead of
 *                      forwarding it clean (use on LOGIN1 / DIRECT2 to break
 *                      a signature; on a record it also leaves a seq gap)
 *   relogin            opens a new connection to the target and replays the
 *                      captured LOGIN1/LOGIN3 or DIRECT1/DIRECT3   -> [auth]
 *
 * <dir> is "up" (client -> target) or "down" (target -> client). commands
 * act on the newest connection unless "use <id>" picks another.
 *
 * usage: im_mitm <listen port> <target ip> <target port>
 *   e.g. im_mitm 5100 127.0.0.1 5000   (client logs in to port 5100)
 */

namespace {

/// @brief which way a frame was going
enum class Dir {
    UP,     // client -> target
    DOWN,   // target -> client
};

/// @brief one frame seen on the wire
struct Frame {
    Dir dir;
    Message msg;
};

std::mutex log_mutex;

void log_line(const std::string& line) {
    std::lock_guard<std::mutex> lock(log_mutex);
    std::cout << line << std::endl;
}   // log_line

const char* dir_name(Dir dir) {
    return dir == Dir::UP ? "up  " : "down";
}   // dir_name

int parse_dir(const std::string& text, Dir& dir) {
    if (text == "up")   { dir = Dir::UP;   return 0; }
    if (text == "down") { dir = Dir::DOWN; return 0; }
    return -1;
}   // parse_dir

const char* type_name(MsgType type) {
    static const char* names[] = {
        "?", "LOGIN1", "LOGIN2", "LOGIN3", "LIST", "USERS", "REQUEST",
        "INVITE", "ACCEPT", "DECLINE", "READY", "CHAT_FAILED", "DIRECT1",
        "DIRECT2", "DIRECT3", "CHAT", "END", "MOVE", "RESUME1", "RESUME2",
    };
    size_t i = static_cast<size_t>(type);
    return i < sizeof(names) / sizeof(names[0]) ? names[i] : "?";
}   // type_name

// the handshake frames are signed but not sealed; everything else is a
// protected record [ seq | ciphertext | tag ]
bool is_record(MsgType type) {
    switch (type) {
        case MsgType::LOGIN1: case MsgType::LOGIN2: case MsgType::LOGIN3:
        case MsgType::DIRECT1: case MsgType::DIRECT2: case MsgType::DIRECT3:
            return false;
        default:
            return true;
    }
}   // is_record

uint64_t record_seq(const std::vector<uint8_t>& body) {
    uint64_t seq = 0;
    size_t pos = 0;
    get_u64(body, pos, seq);
    return seq;
}   // record_seq

std::string hex(const std::vector<uint8_t>& bytes, size_t from, size_t count) {
    std::string out;
    char buf[3];
    for (size_t i = from; i < bytes.size() && i < from + count; ++i) {
        snprintf(buf, sizeof(buf), "%02x", bytes[i]);
        out += buf;
    }
    return out;
}   // hex

// "what an eavesdropper sees" for one frame
std::string describe(size_t index, const Frame& f) {
    std::string line = "[mitm] #" + std::to_string(index) + " " +
                       dir_name(f.dir) + " " + type_name(f.msg.type) + " " +
                       std::to_string(f.msg.body.size()) + " B";
    if (is_record(f.msg.type) && f.msg.body.size() >= RECORD_OVERHEAD) {
        size_t ct_len = f.msg.body.size() - RECORD_OVERHEAD;
        line += " seq=" + std::to_string(record_seq(f.msg.body)) +
                " ciphertext=" + (ct_len ? hex(f.msg.body, SEQ_LEN, 12) : "-") +
                (ct_len > 12 ? ".." : "");
    } else {
        line += " (handshake, signed not sealed)";
    }
    return line;
}   // describe

// flips one byte: the first ciphertext byte of a record, or the last byte
// of anything else (a nonce or signature in the handshake messages)
void flip_byte(Message& msg) {
    if (msg.body.empty()) return;
    if (is_record(msg.type) && msg.body.size() > RECORD_OVERHEAD)
        msg.body[SEQ_LEN] ^= 0x01;
    else
        msg.body.back() ^= 0x01;
}   // flip_byte

/// @brief one proxied connection: client <-> proxy <-> target
class Session {
    public:
        Session(int id, TcpStream client, TcpStream target)
            : id_(id),
              client_(std::move(client)),
              target_(std::move(target))
        {}  // Session::Session

        /// @brief starts the two forwarding threads
        void start(const std::shared_ptr<Session>& self);

        /**
         * @brief sends @p msg in direction @p dir, alongside real traffic
         * @return 0 on success, -1 on failure (errno from send_msg())
         */
        int send(Dir dir, const Message& msg);

        /// @brief copy of frame @p index; -1 (ERANGE) if there is none
        int frame(size_t index, Frame& out);

        /// @brief prints every captured frame
        void list();

        /// @brief next seq the receiver in @p dir expects (from what passed)
        uint64_t next_seq(Dir dir);

        /// @brief flip a byte of the next frame going @p dir
        void arm_tamper(Dir dir) { (dir == Dir::UP ? tamper_up_ : tamper_down_) = true; }

        int id() const { return id_; }
        bool open() const { return open_; }

    private:
        int id_;
        TcpStream client_;
        TcpStream target_;
        std::mutex client_mutex_;           // guards writes to client_
        std::mutex target_mutex_;           // guards writes to target_

        std::mutex frames_mutex_;           // guards frames_
        std::vector<Frame> frames_;

        std::atomic<bool> open_{true};
        std::atomic<bool> tamper_up_{false};
        std::atomic<bool> tamper_down_{false};

        void pump(Dir dir);
};

void Session::start(const std::shared_ptr<Session>& self) {
    // each thread holds the session alive until its side closes
    std::thread([self] { self->pump(Dir::UP); }).detach();
    std::thread([self] { self->pump(Dir::DOWN); }).detach();
}   // Session::start

int Session::send(Dir dir, const Message& msg) {
    std::mutex& mtx = dir == Dir::UP ? target_mutex_ : client_mutex_;
    TcpStream& out  = dir == Dir::UP ? target_ : client_;
    std::lock_guard<std::mutex> lock(mtx);
    return send_msg(out, msg.type, msg.body);
}   // Session::send

int Session::frame(size_t index, Frame& out) {
    std::lock_guard<std::mutex> lock(frames_mutex_);
    if (index >= frames_.size()) {
        errno = ERANGE;
        return -1;
    }
    out = frames_[index];
    return 0;
}   // Session::frame

void Session::list() {
    std::lock_guard<std::mutex> lock(frames_mutex_);
    for (size_t i = 0; i < frames_.size(); ++i)
        log_line(describe(i, frames_[i]));
}   // Session::list

uint64_t Session::next_seq(Dir dir) {
    // the newest record that went this way, plus one
    std::lock_guard<std::mutex> lock(frames_mutex_);
    for (size_t i = frames_.size(); i-- > 0;) {
        const Frame& f = frames_[i];
        if (f.dir == dir && is_record(f.msg.type) &&
            f.msg.body.size() >= RECORD_OVERHEAD)
            return record_seq(f.msg.body) + 1;
    }
    return 0;
}   // Session::next_seq

void Session::pump(Dir dir) {

    TcpStream& in = dir == Dir::UP ? client_ : target_;
    std::atomic<bool>& tamper = dir == Dir::UP ? tamper_up_ : tamper_down_;

    Message msg;
    while (recv_msg(in, msg) == 1) {
        size_t index;
        {
            std::lock_guard<std::mutex> lock(frames_mutex_);
            frames_.push_back({dir, msg});
            index = frames_.size() - 1;
        }
        log_line("[conn " + std::to_string(id_) + "] " +
                 describe(index, {dir, msg}));

        if (tamper.exchange(false)) {
            flip_byte(msg);
            log_line("[mitm] tampered #" + std::to_string(index) +
                     " in flight (one byte flipped)");
        }
        if (send(dir, msg) == -1) break;
    }

    // one side is gone; close both so the other side notices too
    open_ = false;
    client_.shutdown();
    target_.shutdown();
    if (dir == Dir::UP)
        log_line("[conn " + std::to_string(id_) + "] closed");
}   // Session::pump

class Proxy {
    public:
        Proxy(int listen_port, std::string target_ip, int target_port)
            : accepter_(listen_port),
              listen_port_(listen_port),
              target_ip_(std::move(target_ip)),
              target_port_(target_port)
        {}  // Proxy::Proxy

        /// @brief opens the port, accepts on a thread, reads commands here
        int run();

    private:
        TcpAccepter accepter_;
        int listen_port_;
        std::string target_ip_;
        int target_port_;

        std::mutex sessions_mutex_;         // guards sessions_ and current_
        std::vector<std::shared_ptr<Session>> sessions_;
        std::shared_ptr<Session> current_;  // what commands act on
        std::atomic<int> pending_tamper_{-1};   // dir for the next conn

        void accept_loop();
        std::shared_ptr<Session> current();
        void command(const std::string& line);
        void do_replay(Session& s, size_t index);
        void do_modify(Session& s, size_t index, const std::string& what);
        void do_inject(Session& s, Dir dir, const std::string& text);
        void do_relogin(Session& s);
};

int Proxy::run() {

    if (accepter_.start() == -1) {
        std::perror("im_mitm: listen");
        return -1;
    }
    log_line("[mitm] listening on " + std::to_string(listen_port_) +
             ", forwarding to " + target_ip_ + ":" +
             std::to_string(target_port_) + "; type help for commands");
    std::thread(&Proxy::accept_loop, this).detach();

    std::string line;
    while (std::getline(std::cin, line)) {
        if (line == "quit" || line == "exit") break;
        if (!line.empty()) command(line);
    }
    return 0;
}   // Proxy::run

void Proxy::accept_loop() {

    int next_id = 1;
    while (true) {
        try {
            TcpStream client = accepter_.accept();
            TcpConnector connector;
            TcpStream target = connector.connect(target_port_, target_ip_.c_str());

            auto s = std::make_shared<Session>(next_id++, std::move(client),
                                               std::move(target));
            {
                std::lock_guard<std::mutex> lock(sessions_mutex_);
                sessions_.push_back(s);
                current_ = s;
            }
            int pending = pending_tamper_.exchange(-1);
            if (pending != -1) s->arm_tamper(static_cast<Dir>(pending));
            log_line("[conn " + std::to_string(s->id()) + "] opened");
            s->start(s);
        } catch (const std::system_error& e) {
            // the client's connection is dropped with it; keep serving
            log_line(std::string("[mitm] connection failed: ") + e.what());
        }
    }
}   // Proxy::accept_loop

std::shared_ptr<Session> Proxy::current() {
    std::lock_guard<std::mutex> lock(sessions_mutex_);
    return current_;
}   // Proxy::current

void Proxy::command(const std::string& line) {

    std::stringstream ss(line);
    std::string cmd, a, b;
    ss >> cmd >> a;
    std::getline(ss >> std::ws, b);

    if (cmd == "help") {
        log_line("commands: list | use <conn> | replay <n> | "
                 "modify <n> [data|seq|type] | inject <up|down> [text] | "
                 "tamper <up|down> | relogin | quit");
        return;
    }
    if (cmd == "use") {
        std::lock_guard<std::mutex> lock(sessions_mutex_);
        for (auto& s : sessions_) {
            if (std::to_string(s->id()) == a) {
                current_ = s;
                log_line("[mitm] now acting on conn " + a);
                return;
            }
        }
        log_line("[mitm] no conn " + a);
        return;
    }

    Dir dir;
    auto s = current();

    // tamper is mostly for handshakes, so with no open connection it waits
    // for the next one (e.g. a fresh login)
    if (cmd == "tamper" && parse_dir(a, dir) == 0 && (!s || !s->open())) {
        pending_tamper_ = static_cast<int>(dir);
        log_line("[mitm] will flip a byte of the first frame going " + a +
                 " on the next connection");
        return;
    }
    if (!s) {
        log_line("[mitm] no connection yet");
        return;
    }

    char* end = nullptr;
    unsigned long index = std::strtoul(a.c_str(), &end, 10);
    bool index_ok = !a.empty() && *end == '\0';

    if (cmd == "list") {
        s->list();
    } else if (cmd == "replay" && index_ok) {
        do_replay(*s, index);
    } else if (cmd == "modify" && index_ok) {
        do_modify(*s, index, b.empty() ? "data" : b);
    } else if (cmd == "inject" && parse_dir(a, dir) == 0) {
        do_inject(*s, dir, b.empty() ? "injected by mitm" : b);
    } else if (cmd == "tamper" && parse_dir(a, dir) == 0) {
        s->arm_tamper(dir);
        log_line("[mitm] will flip a byte of the next frame going " + a);
    } else if (cmd == "relogin") {
        do_relogin(*s);
    } else {
        log_line("[mitm] bad command; type help");
    }
}   // Proxy::command

void Proxy::do_replay(Session& s, size_t index) {
    Frame f;
    if (s.frame(index, f) == -1) {
        log_line("[mitm] no frame #" + std::to_string(index));
        return;
    }
    if (s.send(f.dir, f.msg) == -1) {
        log_line("[mitm] replay send failed");
        return;
    }
    log_line("[mitm] replayed #" + std::to_string(index) + " " +
             type_name(f.msg.type) + " going " + dir_name(f.dir) +
             "; expect a [freshness] rejection at the receiver");
}   // Proxy::do_replay

void Proxy::do_modify(Session& s, size_t index, const std::string& what) {
    Frame f;
    if (s.frame(index, f) == -1) {
        log_line("[mitm] no frame #" + std::to_string(index));
        return;
    }
    if (!is_record(f.msg.type) || f.msg.body.size() < RECORD_OVERHEAD) {
        log_line("[mitm] #" + std::to_string(index) +
                 " is a handshake frame; use tamper on a live handshake");
        return;
    }

    std::string change;
    if (what == "seq") {
        // a replay dressed up as fresh: the seq the receiver wants next.
        // the tag covers seq, so this still fails, now as [integrity]
        uint64_t seq = s.next_seq(f.dir);
        std::vector<uint8_t> body;
        put_u64(body, seq);
        body.insert(body.end(), f.msg.body.begin() + SEQ_LEN, f.msg.body.end());
        f.msg.body = std::move(body);
        change = "seq set to " + std::to_string(seq);
    } else if (what == "type") {
        // e.g. turn a CHAT into an END; the tag covers the type byte
        f.msg.type = f.msg.type == MsgType::CHAT ? MsgType::END : MsgType::CHAT;
        change = std::string("type changed to ") + type_name(f.msg.type);
    } else {
        flip_byte(f.msg);
        change = "one ciphertext byte flipped";
    }

    if (s.send(f.dir, f.msg) == -1) {
        log_line("[mitm] modify send failed");
        return;
    }
    log_line("[mitm] sent modified copy of #" + std::to_string(index) +
             " going " + dir_name(f.dir) + " (" + change +
             "); expect an [integrity] rejection at the receiver");
}   // Proxy::do_modify

void Proxy::do_inject(Session& s, Dir dir, const std::string& text) {

    // the attacker doesn't have the session keys, so it seals with keys of
    // its own; the seq is the one the receiver wants, so only the tag can
    // give it away
    SessionKeys fake;
    fake.enc       = random_bytes(HMAC_LEN);
    fake.integrity = random_bytes(HMAC_LEN);

    uint64_t seq = s.next_seq(dir);
    Role sender = dir == Dir::UP ? Role::INITIATOR : Role::RESPONDER;
    Message msg{MsgType::CHAT, {}};
    if (seal_record(fake, sender, MsgType::CHAT, seq,
                    std::vector<uint8_t>(text.begin(), text.end()),
                    msg.body) == -1 ||
        s.send(dir, msg) == -1) {
        log_line("[mitm] inject failed");
        return;
    }
    log_line("[mitm] injected forged CHAT going " + std::string(dir_name(dir)) +
             " with seq=" + std::to_string(seq) +
             "; expect an [integrity] rejection at the receiver");
}   // Proxy::do_inject

void Proxy::do_relogin(Session& s) {

    // the initiator's two handshake frames, as captured
    Frame f, first, last;
    bool have_first = false, have_last = false;
    for (size_t i = 0; !have_last && s.frame(i, f) == 0; ++i) {
        if (f.dir != Dir::UP) continue;
        MsgType t = f.msg.type;
        if (!have_first && (t == MsgType::LOGIN1 || t == MsgType::DIRECT1)) {
            first = f;
            have_first = true;
        } else if (have_first && (t == MsgType::LOGIN3 || t == MsgType::DIRECT3)) {
            last = f;
            have_last = true;
        }
    }
    if (!have_first || !have_last) {
        log_line("[mitm] no complete handshake captured on this conn");
        return;
    }

    try {
        TcpConnector connector;
        TcpStream stream = connector.connect(target_port_, target_ip_.c_str());
        stream.set_recv_timeout(HANDSHAKE_TIMEOUT_SEC * 1000);   // ms

        // the target answers with a fresh dh value and nonce, which the old
        // signature doesn't cover, so the last step must fail
        Message reply;
        if (send_msg(stream, first.msg.type, first.msg.body) == -1 ||
            recv_msg(stream, reply) != 1) {
            // the server refuses a name that is still logged in before
            // it gets as far as the signature
            log_line("[mitm] relogin: target closed after " +
                     std::string(type_name(first.msg.type)) +
                     " (is that user still logged in? quit it first)");
            return;
        }
        log_line(std::string("[mitm] relogin: sent old ") +
                 type_name(first.msg.type) + ", got fresh " +
                 type_name(reply.type) + "; now sending old " +
                 type_name(last.msg.type));
        send_msg(stream, last.msg.type, last.msg.body);

        // a rejected login is closed by the target; an accepted one would
        // be followed by records. only a clean close counts as rejected:
        // a timeout or reset proves nothing either way
        Message after;
        int rc = recv_msg(stream, after);
        if (rc == 0)
            log_line("[mitm] relogin: target hung up; replay rejected");
        else if (rc == 1)
            log_line("[mitm] relogin: target kept talking (unexpected)");
        else
            log_line(std::string("[mitm] relogin: no clear answer (") +
                     std::strerror(errno) + ")");
    } catch (const std::system_error& e) {
        log_line(std::string("[mitm] relogin: ") + e.what());
    }
}   // Proxy::do_relogin

} // namespace

int main(int argc, char* argv[]) {

    if (argc != 4) {
        std::cerr << "usage: " << argv[0]
                  << " <listen port> <target ip> <target port>\n"
                  << "  e.g. " << argv[0] << " 5100 127.0.0.1 5000\n";
        return 1;
    }

    Proxy proxy(std::atoi(argv[1]), argv[2], std::atoi(argv[3]));
    return proxy.run() == 0 ? 0 : 1;
}   // main

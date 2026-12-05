#include "crypto/crypto.hpp"
#include "net/channel.hpp"
#include "net/codec.hpp"
#include "net/handshake.hpp"
#include "net/message.hpp"
#include "net/mover.hpp"
#include "net/risk.hpp"
#include "net/socket_util.hpp"

#include <arpa/inet.h>   // htonl, inet_ntop

#include <atomic>
#include <chrono>
#include <cstdlib>
#include <iostream>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

/**
 * @brief im_client: logs in to the server, sets up chats through it, then
 *        chats directly with one other client
 *
 * both connections are protected: the server one after the signed login
 * (report Fig. 1), the partner one after the signed DIRECT1-3 handshake
 * (Fig. 3), which the server never sees and so never learns the chat key.
 *
 * threads:
 *   - main:          reads commands from stdin
 *   - server reader: handles USERS, INVITE, READY, CHAT_FAILED, END
 *   - listener:      accepts connections from a partner on our port
 *   - handshake:     one per partner connection; becomes its chat reader
 *   - invite timer:  B only; cancels the chat if A never shows up
 *   - mover:         one per move (command, schedule, or risk trigger)
 *   - move timer:    moves the chat on a fixed schedule (step 7)
 *
 * risk-responsive moving (step 8, see net/risk.hpp): the listener and the
 * chat reader report connection attempts, failed handshakes and rejected
 * records to a RiskMonitor; a trigger moves the chat and the listener off
 * the busy port. the listener also caps handshakes in progress, and each
 * handshake times out after HANDSHAKE_TIMEOUT_SEC.
 *
 * usage: im_client <name> <server ip> <server port> <key file> <ports>
 *                  [move every]
 *        where <key file> is our <name>.pem, and the partners' public keys
 *        (<peer>.pub.pem) sit in the same folder; <ports> is a
 *        comma-separated list, e.g. 6001,6002,6003; [move every] is the
 *        scheduled move interval in seconds (default 0 = off,
 *        so a demo only moves when asked or when a risk trigger fires)
 */

namespace {

/// @brief where this client is with its (at most one) chat
enum class ChatState {
    CLOSED,       // no chat: none yet, or the last one ended
    REQUESTED,    // A: REQUEST sent, waiting for READY or CHAT_FAILED
    INVITED,      // B: INVITE received, waiting for the user's answer
    HANDSHAKING,  // A: READY received; B: ACCEPT sent. DIRECT1-3 under way
    ACTIVE,       // handshake done, chatting over a protected channel
    MIGRATING,    // moving the chat to a new port (step 7)
};

// chatting goes on while a move runs; Channel keeps records in order
bool chatting(ChatState state) {
    return state == ChatState::ACTIVE || state == ChatState::MIGRATING;
}   // chatting

// more handshakes than this at once is a flood, not a partner; extra
// connections are dropped on arrival (and counted as failures)
constexpr int MAX_PENDING_HANDSHAKES = 4;

constexpr int DEFAULT_MOVE_EVERY_SEC = 0;     // scheduled moves off

// B gives A this long after ACCEPT to connect and finish the handshake:
// A's own handshake timeout, plus slack for READY to reach A
constexpr auto ARRIVAL_TIMEOUT = std::chrono::seconds(2 * HANDSHAKE_TIMEOUT_SEC);

// reader threads print while the user types, so lines are printed whole
std::mutex log_mutex;

void log_line(const std::string& line) {
    std::lock_guard<std::mutex> lock(log_mutex);
    std::cout << line << std::endl;
}   // log_line

// folder of `path` ("keys/alice.pem" -> "keys"); partners' public keys
// are looked up next to our own private key
std::string dir_of(const std::string& path) {
    size_t slash = path.find_last_of('/');
    if (slash == std::string::npos) return ".";
    if (slash == 0) return "/";
    return path.substr(0, slash);
}   // dir_of

// parses "6001,6002" into ports; -1 if any entry isn't a valid port
int parse_ports(const std::string& text, std::vector<int>& ports) {
    std::stringstream ss(text);
    std::string item;
    while (std::getline(ss, item, ',')) {
        char* end = nullptr;
        long port = std::strtol(item.c_str(), &end, 10);
        if (item.empty() || *end != '\0' || port < 1 || port > 65535)
            return -1;
        ports.push_back(static_cast<int>(port));
    }
    return ports.empty() ? -1 : 0;
}   // parse_ports

class Client {
    public:
        Client(std::string name, std::string key_file, std::vector<int> ports,
               int move_every_sec);

        /**
         * @brief opens the listener, logs in, and runs the command loop
         * @return 0 on a normal quit, -1 if setup failed
         */
        int run(const char* server_ip, int server_port);

    private:
        std::string name_;
        std::string key_file_;                  // our private key
        std::string key_dir_;                   // partners' public keys
        PkeyPtr my_key_;
        std::vector<int> ports_;                // our candidate listen ports

        // shared so the listener thread keeps its accepter alive while a
        // risk trigger swaps in a new one (relocate_listener())
        std::mutex accepter_mutex_;
        std::shared_ptr<TcpAccepter> accepter_;
        int listen_port_ = 0;                   // guarded by state_mutex_
        int advertise_port_ = 0;                // IM_ADVERTISE_PORT, or 0
        std::shared_ptr<Channel> server_;

        std::mutex state_mutex_;                // guards everything below
        ChatState state_ = ChatState::CLOSED;
        std::string peer_name_;
        std::vector<uint8_t> session_id_;
        std::shared_ptr<Channel> chat_;         // set while ACTIVE
        Role chat_role_ = Role::INITIATOR;      // our side of chat_
        std::chrono::steady_clock::time_point last_move_;  // or chat start

        // step 8
        RiskMonitor risk_;
        std::atomic<int> pending_handshakes_{0};
        int move_every_sec_;                    // 0 = no scheduled moves
        std::set<int> burned_ports_;            // ports that set off a
                                                // trigger; not reused

        // every thread and peer connection, so quit can wake and join them.
        // a partner connection is a raw stream during its handshake and a
        // Channel after; promote() moves it from one list to the other
        std::mutex workers_mutex_;
        std::vector<std::thread> workers_;
        std::vector<std::weak_ptr<TcpStream>> peer_streams_;
        std::vector<std::weak_ptr<Channel>> peer_chans_;
        std::atomic<bool> quitting_{false};

        int  load_key();
        int  open_listener();
        int  login(const char* server_ip, int server_port);
        void command_loop();
        void shut_down();

        void read_server();
        void on_users(const std::vector<uint8_t>& body);
        void on_invite(const std::vector<uint8_t>& body);
        void on_ready(const std::vector<uint8_t>& body);
        void on_chat_failed(const std::vector<uint8_t>& body);
        void on_server_end(const std::vector<uint8_t>& body);

        void listen_loop();
        void connect_to_peer(std::vector<uint8_t> sid, std::string peer,
                             std::string ip, int port);
        void handle_incoming(std::shared_ptr<TcpStream> raw, int port);
        void wait_for_arrival(std::vector<uint8_t> sid);
        bool go_active(const std::vector<uint8_t>& sid,
                       const std::shared_ptr<Channel>& conn, Role role);
        void read_chat(std::shared_ptr<Channel> conn, std::vector<uint8_t> sid);
        void move_worker(std::shared_ptr<Channel> conn, std::vector<uint8_t> sid);
        void schedule_loop();
        void respond_to_risk(const std::string& reason, int port);
        std::vector<int> spare_ports(int chat_port);
        void relocate_listener();
        void moved();
        void finish_chat(const std::vector<uint8_t>& sid, bool tell_peer,
                         bool tell_server, const std::string& reason);

        void start_worker(std::thread t);
        void track(const std::shared_ptr<TcpStream>& raw);
        std::shared_ptr<Channel> promote(const std::shared_ptr<TcpStream>& raw,
                                         SessionKeys keys, Role role);
};

Client::Client(std::string name, std::string key_file, std::vector<int> ports,
               int move_every_sec)
    : name_(std::move(name)),
      key_file_(std::move(key_file)),
      key_dir_(dir_of(key_file_)),
      ports_(std::move(ports)),
      move_every_sec_(move_every_sec)
{}  // Client::Client

int Client::run(const char* server_ip, int server_port) {

    if (load_key() == -1) return -1;
    if (open_listener() == -1) return -1;
    if (login(server_ip, server_port) == -1) return -1;

    start_worker(std::thread(&Client::read_server, this));
    start_worker(std::thread(&Client::listen_loop, this));
    if (move_every_sec_ > 0)
        start_worker(std::thread(&Client::schedule_loop, this));

    log_line("commands: list | chat <user> | accept | decline | end | "
             "move | quit; while chatting, any other line is sent");
    command_loop();
    shut_down();
    return 0;
}   // Client::run

int Client::load_key() {

    // fail at startup rather than at the first signature
    if (load_private_key(key_file_, my_key_) == -1) {
        log_line("[login] can't load private key " + key_file_);
        return -1;
    }
    return 0;
}   // Client::load_key

int Client::open_listener() {

    // first port in the list that is free; the rest are kept for moving the
    // chat later (step 7)
    for (int port : ports_) {
        auto accepter = std::make_shared<TcpAccepter>(port);
        if (accepter->start() == 0) {
            accepter_ = std::move(accepter);
            listen_port_ = port;
            log_line("[direct] listening for partners on port " +
                     std::to_string(port));

            // demo only: lets im_mitm sit between A and B by having A
            // connect to the proxy's port instead of ours. dropped once the
            // listener moves, since the proxy forwards to the old port
            if (const char* env = std::getenv("IM_ADVERTISE_PORT")) {
                int adv = std::atoi(env);
                if (adv > 0 && adv <= 65535) {
                    advertise_port_ = adv;
                    log_line("[direct] IM_ADVERTISE_PORT set: telling the "
                             "server port " + std::to_string(adv));
                }
            }
            return 0;
        }
        log_line("[direct] port " + std::to_string(port) + " unavailable");
    }
    log_line("[direct] no usable port in the list");
    return -1;
}   // Client::open_listener

int Client::login(const char* server_ip, int server_port) {

    std::optional<TcpStream> stream;
    try {
        TcpConnector connector;
        stream.emplace(connector.connect(server_port, server_ip));
    } catch (const std::system_error& e) {
        log_line(std::string("[login] can't reach server: ") + e.what());
        return -1;
    }

    SessionKeys keys;
    if (login_client(*stream, name_, my_key_.get(), keys, log_line) == -1) {
        log_line("[login] login failed (name in use, unknown user, or "
                 "server gone)");
        return -1;
    }

    // the server only says no by hanging up, so a bad signature shows up as
    // the first read failing; the server reader reports that
    server_ = std::make_shared<Channel>(std::move(*stream), std::move(keys),
                                        Role::INITIATOR);
    log_line("[login] logged in as " + name_);
    return 0;
}   // Client::login

void Client::command_loop() {

    std::string line;
    while (!quitting_ && std::getline(std::cin, line)) {
        std::stringstream ss(line);
        std::string cmd, arg;
        ss >> cmd >> arg;
        if (cmd.empty()) continue;

        std::unique_lock<std::mutex> lock(state_mutex_);

        if (cmd == "quit" || cmd == "exit") {
            break;
        } else if (cmd == "list") {
            server_->send(MsgType::LIST, {});
        } else if (cmd == "chat") {
            if (state_ != ChatState::CLOSED) {
                log_line("finish the current chat first");
                continue;
            }
            std::vector<uint8_t> body;
            if (arg.empty() || put_str(body, arg) == -1) {
                log_line("usage: chat <user>");
                continue;
            }
            state_ = ChatState::REQUESTED;
            peer_name_ = arg;
            server_->send(MsgType::REQUEST, body);
            log_line("[setup] asked server to chat with " + arg);
        } else if (cmd == "accept" || cmd == "decline") {
            if (state_ != ChatState::INVITED) {
                log_line("no invite to answer");
                continue;
            }
            std::vector<uint8_t> body;
            put_bytes(body, session_id_);
            if (cmd == "accept") {
                // HANDSHAKING before sending, so a fast DIRECT1 from A
                // can't arrive while we still look INVITED
                int port = advertise_port_ ? advertise_port_ : listen_port_;
                put_u16(body, static_cast<uint16_t>(port));
                state_ = ChatState::HANDSHAKING;
                server_->send(MsgType::ACCEPT, body);
                log_line("[setup] accepted " + peer_name_);
                start_worker(std::thread(&Client::wait_for_arrival, this,
                                         session_id_));
            } else {
                state_ = ChatState::CLOSED;
                server_->send(MsgType::DECLINE, body);
                log_line("[setup] declined " + peer_name_);
            }
        } else if (cmd == "end") {
            if (!chatting(state_)) {
                log_line("not in a chat");
                continue;
            }
            std::vector<uint8_t> sid = session_id_;
            lock.unlock();
            finish_chat(sid, true, true, "[end] you ended the chat");
        } else if (cmd == "move") {
            if (state_ != ChatState::ACTIVE) {
                log_line(state_ == ChatState::MIGRATING ? "already moving"
                                                        : "not in a chat");
                continue;
            }
            // move_chat() can wait a few seconds per port, so it runs on a
            // worker and the prompt stays usable (chat keeps flowing)
            state_ = ChatState::MIGRATING;
            start_worker(std::thread(&Client::move_worker, this, chat_,
                                     session_id_));
        } else if (chatting(state_)) {
            // not a command: the whole line is a chat message
            std::vector<uint8_t> body(line.begin(), line.end());
            if (chat_->send(MsgType::CHAT, body) == -1)
                log_line("[chat] send failed");
        } else {
            log_line("unknown command: " + cmd);
        }
    }

    // leave any chat cleanly so the partner and server aren't left waiting
    std::unique_lock<std::mutex> lock(state_mutex_);
    if (chatting(state_)) {
        std::vector<uint8_t> sid = session_id_;
        lock.unlock();
        finish_chat(sid, true, true, "[end] you ended the chat");
    }
}   // Client::command_loop

void Client::shut_down() {

    quitting_ = true;

    // wake every blocked thread: recv on the server and peer streams returns,
    // and accept() on the listener throws
    server_->shutdown();
    {
        std::lock_guard<std::mutex> lock(accepter_mutex_);
        accepter_->stop();
    }
    {
        std::lock_guard<std::mutex> lock(workers_mutex_);
        for (auto& weak : peer_streams_)
            if (auto raw = weak.lock()) raw->shutdown();
        for (auto& weak : peer_chans_)
            if (auto conn = weak.lock()) conn->shutdown();
    }

    // workers can add more workers (the listener does), so take the list
    // out under the lock and join outside it
    while (true) {
        std::vector<std::thread> batch;
        {
            std::lock_guard<std::mutex> lock(workers_mutex_);
            batch.swap(workers_);
        }
        if (batch.empty()) break;
        for (auto& t : batch) t.join();
    }
}   // Client::shut_down


/****************************************************************************
 * server messages
 ****************************************************************************/

void Client::read_server() {

    Message msg;
    while (recv_checked(*server_, msg, "server", log_line) == 1) {
        switch (msg.type) {
            case MsgType::USERS:       on_users(msg.body);        break;
            case MsgType::INVITE:      on_invite(msg.body);       break;
            case MsgType::READY:       on_ready(msg.body);        break;
            case MsgType::CHAT_FAILED: on_chat_failed(msg.body);  break;
            case MsgType::END:         on_server_end(msg.body);   break;
            default:
                log_line("[state] dropped type " +
                         std::to_string(static_cast<int>(msg.type)) +
                         " from server");
        }
    }
    if (!quitting_)
        log_line("[server] connection lost; type quit to exit");
}   // Client::read_server

void Client::on_users(const std::vector<uint8_t>& body) {

    uint16_t count;
    size_t pos = 0;
    if (get_u16(body, pos, count) == -1) return;

    std::string names;
    for (uint16_t i = 0; i < count; ++i) {
        std::string user;
        if (get_str(body, pos, user) == -1) return;
        names += (i ? ", " : "") + user;
    }
    if (!at_end(body, pos)) return;

    log_line("[list] available: " + (count ? names : "(nobody)"));
}   // Client::on_users

void Client::on_invite(const std::vector<uint8_t>& body) {

    std::string from;
    std::vector<uint8_t> sid;
    size_t pos = 0;
    if (get_str(body, pos, from) == -1 ||
        get_bytes(body, pos, SESSION_ID_LEN, sid) == -1 ||
        !at_end(body, pos))
        return;

    std::lock_guard<std::mutex> lock(state_mutex_);
    if (state_ != ChatState::CLOSED) {
        // the server only invites available users, so this is out of state
        log_line("[state] dropped INVITE from " + from + " (busy)");
        return;
    }
    state_ = ChatState::INVITED;
    peer_name_ = from;
    session_id_ = sid;
    log_line("[setup] " + from + " wants to chat; type accept or decline");
}   // Client::on_invite

void Client::on_ready(const std::vector<uint8_t>& body) {

    std::vector<uint8_t> sid;
    std::string peer;
    uint32_t ip;
    uint16_t port;
    size_t pos = 0;
    if (get_bytes(body, pos, SESSION_ID_LEN, sid) == -1 ||
        get_str(body, pos, peer) == -1 ||
        get_u32(body, pos, ip) == -1 ||
        get_u16(body, pos, port) == -1 || !at_end(body, pos))
        return;

    std::unique_lock<std::mutex> lock(state_mutex_);

    // B: the server confirms our ACCEPT; A connects to us next. A's
    // DIRECT1 can beat this READY here, so ACTIVE is fine too
    if ((state_ == ChatState::HANDSHAKING || state_ == ChatState::ACTIVE) &&
        sid == session_id_) {
        if (state_ == ChatState::HANDSHAKING)
            log_line("[setup] session ready; waiting for " + peer +
                     " to connect");
        return;
    }
    if (state_ != ChatState::REQUESTED || peer != peer_name_) {
        log_line("[state] dropped READY for " + peer);
        return;
    }

    // A: get the endpoint into text form here, then do the connect and
    // the handshake on a worker so this thread keeps reading the server.
    // get_u32() gave host order, inet_ntop() wants network order
    in_addr addr{};
    addr.s_addr = htonl(ip);
    char ip_str[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &addr, ip_str, sizeof(ip_str));

    state_ = ChatState::HANDSHAKING;
    session_id_ = sid;
    lock.unlock();
    start_worker(std::thread(&Client::connect_to_peer, this, sid, peer,
                             std::string(ip_str), static_cast<int>(port)));
}   // Client::on_ready

void Client::on_chat_failed(const std::vector<uint8_t>& body) {

    std::string peer;
    size_t pos = 0;
    if (get_str(body, pos, peer) == -1 || !at_end(body, pos)) return;

    std::lock_guard<std::mutex> lock(state_mutex_);
    bool setting_up = state_ == ChatState::REQUESTED ||
                      state_ == ChatState::INVITED ||
                      state_ == ChatState::HANDSHAKING;
    if (!setting_up || peer != peer_name_) {
        log_line("[state] dropped CHAT_FAILED for " + peer);
        return;
    }
    state_ = ChatState::CLOSED;
    log_line("[setup] chat with " + peer +
             " failed (declined, busy, gone, or timed out)");
}   // Client::on_chat_failed

void Client::on_server_end(const std::vector<uint8_t>& body) {

    std::vector<uint8_t> sid;
    size_t pos = 0;
    if (get_bytes(body, pos, SESSION_ID_LEN, sid) == -1 ||
        !at_end(body, pos))
        return;

    // the partner dropped off the server; the server has already freed us,
    // so there is no END to send back
    finish_chat(sid, false, false,
                "[end] partner disconnected from the server");
}   // Client::on_server_end


/****************************************************************************
 * direct (client-to-client) connection
 ****************************************************************************/

void Client::listen_loop() {

    while (!quitting_) {
        std::shared_ptr<TcpAccepter> accepter;
        int port;
        {
            std::lock_guard<std::mutex> lock(accepter_mutex_);
            accepter = accepter_;
        }
        {
            std::lock_guard<std::mutex> lock(state_mutex_);
            port = listen_port_;
        }

        std::shared_ptr<TcpStream> raw;
        try {
            raw = std::make_shared<TcpStream>(accepter->accept());
        } catch (const std::system_error&) {
            // stop() during quit, or a relocate_listener() that swapped in
            // a new accepter: either way go round and look again
            if (quitting_) return;
            continue;
        }

        std::string reason;
        bool trigger = risk_.note_attempt(port, std::chrono::steady_clock::now(),
                                          reason);

        // a flood of connections must not become a flood of threads
        if (pending_handshakes_ >= MAX_PENDING_HANDSHAKES) {
            log_line("[mtd] too many handshakes in progress; dropped a "
                     "connection on port " + std::to_string(port));
            raw->shutdown();
            trigger = risk_.note_failure(port, std::chrono::steady_clock::now(),
                                         reason) || trigger;
        } else {
            track(raw);

            // a connection that never finishes its handshake would block
            // this loop, so each one gets its own thread
            ++pending_handshakes_;
            start_worker(std::thread(&Client::handle_incoming, this, raw, port));
        }
        if (trigger) respond_to_risk(reason, port);
    }
}   // Client::listen_loop

void Client::connect_to_peer(std::vector<uint8_t> sid, std::string peer,
                             std::string ip, int port) {

    std::shared_ptr<TcpStream> raw;
    try {
        TcpConnector connector;
        raw = std::make_shared<TcpStream>(connector.connect(port, ip.c_str()));
    } catch (const std::system_error& e) {
        // tell the server so we go back to available
        finish_chat(sid, false, true, std::string("[direct] can't reach ") +
                    peer + ": " + e.what());
        return;
    }
    track(raw);
    log_line("[direct] connected to " + peer + " at " + ip + ":" +
             std::to_string(port) + "; handshaking");

    SessionKeys keys;
    if (direct_initiate(*raw, sid, name_, peer, my_key_.get(), key_dir_,
                        keys, log_line) == -1) {
        finish_chat(sid, false, true, "[direct] handshake with " + peer +
                    " failed; chat cancelled");
        raw->shutdown();
        return;
    }

    auto conn = promote(raw, std::move(keys), Role::INITIATOR);
    if (!go_active(sid, conn, Role::INITIATOR)) return;
    read_chat(std::move(conn), sid);
}   // Client::connect_to_peer

void Client::handle_incoming(std::shared_ptr<TcpStream> raw, int port) {

    // only the partner the server introduced, for this exact session
    // (report Fig. 3: B drops if session ID / name don't match)
    auto invite_matches = [this](const std::vector<uint8_t>& sid,
                                 const std::string& from) {
        std::lock_guard<std::mutex> lock(state_mutex_);
        return state_ == ChatState::HANDSHAKING && sid == session_id_ &&
               from == peer_name_;
    };

    std::vector<uint8_t> sid;
    std::string from;
    SessionKeys keys;
    int rc = direct_respond(*raw, name_, my_key_.get(), key_dir_,
                            invite_matches, sid, from, keys, log_line);
    --pending_handshakes_;
    if (rc == -1) {
        // a stray or forged connection doesn't cancel the invite; the real
        // partner can still connect until wait_for_arrival() gives up
        log_line("[direct] dropped an incoming connection");
        raw->shutdown();
        std::string reason;
        if (risk_.note_failure(port, std::chrono::steady_clock::now(), reason))
            respond_to_risk(reason, port);
        return;
    }

    auto conn = promote(raw, std::move(keys), Role::RESPONDER);
    if (!go_active(sid, conn, Role::RESPONDER)) return;

    // this thread becomes the chat reader
    read_chat(std::move(conn), sid);
}   // Client::handle_incoming

void Client::wait_for_arrival(std::vector<uint8_t> sid) {

    // short sleeps so quit isn't held up for the whole timeout
    auto deadline = std::chrono::steady_clock::now() + ARRIVAL_TIMEOUT;
    while (!quitting_ && std::chrono::steady_clock::now() < deadline)
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
    if (quitting_) return;

    // still waiting means A never connected or never finished; END frees us
    // on the server. finish_chat() ignores this if the chat already started
    {
        std::lock_guard<std::mutex> lock(state_mutex_);
        if (state_ != ChatState::HANDSHAKING || sid != session_id_) return;
    }
    finish_chat(sid, false, true,
                "[direct] partner never completed the handshake; chat cancelled");
}   // Client::wait_for_arrival

bool Client::go_active(const std::vector<uint8_t>& sid,
                       const std::shared_ptr<Channel>& conn, Role role) {

    std::lock_guard<std::mutex> lock(state_mutex_);

    // the chat may have been ended or timed out while the handshake ran
    if (state_ != ChatState::HANDSHAKING || sid != session_id_) {
        log_line("[state] handshake finished too late; dropped");
        conn->shutdown();
        return false;
    }
    state_ = ChatState::ACTIVE;
    chat_ = conn;
    chat_role_ = role;
    last_move_ = std::chrono::steady_clock::now();     // schedule starts here
    log_line("[direct] chat with " + peer_name_ + " is active (protected)");
    return true;
}   // Client::go_active

void Client::read_chat(std::shared_ptr<Channel> conn, std::vector<uint8_t> sid) {

    Message msg;
    std::string peer;
    {
        std::lock_guard<std::mutex> lock(state_mutex_);
        peer = peer_name_;
    }

    // a rejected record (bad tag, replay) counts as a failure against the
    // port the chat currently runs on
    auto on_reject = [this, conn]() {
        std::string reason;
        int port = conn->local_port();
        if (risk_.note_failure(port, std::chrono::steady_clock::now(), reason))
            respond_to_risk(reason, port);
    };

    while (recv_checked(*conn, msg, peer, log_line, on_reject) == 1) {
        if (msg.type == MsgType::CHAT) {
            log_line(peer + ": " + std::string(msg.body.begin(),
                                               msg.body.end()));
        } else if (msg.type == MsgType::MOVE) {
            // the partner is moving; follow it here on the reader thread, so
            // the next recv() drains the old connection and moves over. on
            // failure the chat just stays where it was
            int port;
            if (accept_move(*conn, msg.body, port, log_line) == 0) moved();
        } else if (msg.type == MsgType::END && msg.body == sid) {
            finish_chat(sid, false, true, "[end] " + peer +
                        " ended the chat");
            break;
        } else {
            log_line("[state] dropped type " +
                     std::to_string(static_cast<int>(msg.type)) +
                     " from " + peer);
        }
    }

    // closed or broken without END; if the chat already ended,
    // finish_chat() sees that and does nothing
    finish_chat(sid, false, true, "[end] connection to " + peer + " lost");

    // the chat is over and this thread is its only reader, so wipe the
    // keys now (forward secrecy: the dh secrets went at handshake end)
    conn->wipe_keys();
    log_line("[session] chat keys with " + peer + " deleted");
}   // Client::read_chat

void Client::move_worker(std::shared_ptr<Channel> conn,
                         std::vector<uint8_t> sid) {

    std::vector<int> ports;
    {
        std::lock_guard<std::mutex> lock(state_mutex_);
        ports = spare_ports(conn->local_port());
    }

    int port;
    if (ports.empty()) {
        log_line("[mtd] no spare port in the list to move to");
    } else if (move_chat(*conn, ports, port, log_line) == 0) {
        moved();
    } else if (errno == EBUSY) {
        log_line("[mtd] a move is already running; try again shortly");
    }

    // back to ACTIVE either way, unless the chat ended meanwhile
    std::lock_guard<std::mutex> lock(state_mutex_);
    if (state_ == ChatState::MIGRATING && sid == session_id_)
        state_ = ChatState::ACTIVE;
}   // Client::move_worker

void Client::moved() {
    // restarts the schedule and the risk cooldown, whoever moved
    auto now = std::chrono::steady_clock::now();
    risk_.note_move(now);
    std::lock_guard<std::mutex> lock(state_mutex_);
    last_move_ = now;
}   // Client::moved

void Client::schedule_loop() {

    // step 7's basic mode: move every move_every_sec_ even when all is quiet.
    // only one side may fire, or each would refuse the other's MOVE; the
    // turn alternates by move count, so both ends' endpoints get moved
    while (!quitting_) {
        std::this_thread::sleep_for(std::chrono::milliseconds(200));

        std::lock_guard<std::mutex> lock(state_mutex_);
        if (state_ != ChatState::ACTIVE || !chat_) continue;
        if (std::chrono::steady_clock::now() - last_move_ <
            std::chrono::seconds(move_every_sec_))
            continue;
        bool even = chat_->move_count() % 2 == 0;
        if (even != (chat_role_ == Role::INITIATOR)) continue;

        log_line("[mtd] scheduled move (every " +
                 std::to_string(move_every_sec_) + " s)");
        state_ = ChatState::MIGRATING;
        last_move_ = std::chrono::steady_clock::now();  // no retry storm
        start_worker(std::thread(&Client::move_worker, this, chat_,
                                 session_id_));
    }
}   // Client::schedule_loop

std::vector<int> Client::spare_ports(int chat_port) {

    // caller holds state_mutex_. never the listener's port or the one the
    // chat is on now, and no port that set off a trigger (an attacker who
    // knows it may still be hitting it) unless nothing else is left
    std::vector<int> fresh, any;
    for (int port : ports_) {
        if (port == listen_port_ || port == chat_port) continue;
        any.push_back(port);
        if (!burned_ports_.count(port)) fresh.push_back(port);
    }
    return fresh.empty() ? any : fresh;
}   // Client::spare_ports

void Client::respond_to_risk(const std::string& reason, int port) {

    log_line("[mtd] risk trigger: " + reason + ", moving");
    {
        std::lock_guard<std::mutex> lock(state_mutex_);
        burned_ports_.insert(port);
    }
    relocate_listener();

    std::lock_guard<std::mutex> lock(state_mutex_);
    if (state_ == ChatState::ACTIVE) {
        state_ = ChatState::MIGRATING;
        start_worker(std::thread(&Client::move_worker, this, chat_,
                                 session_id_));
    }
}   // Client::respond_to_risk

void Client::relocate_listener() {

    int old_port;
    std::vector<int> candidates;
    {
        std::lock_guard<std::mutex> lock(state_mutex_);

        // the partner may be connecting to the advertised port right now
        if (state_ == ChatState::INVITED || state_ == ChatState::HANDSHAKING) {
            log_line("[mtd] keeping listener on port " +
                     std::to_string(listen_port_) +
                     " until the pending chat connects");
            return;
        }
        old_port = listen_port_;
        candidates = spare_ports(chat_ ? chat_->local_port() : -1);
    }

    // first free spare port; ACCEPT carries our port each time, so the
    // server always hands partners the current one
    for (int port : candidates) {
        auto fresh = std::make_shared<TcpAccepter>(port);
        if (fresh->start() != 0) continue;

        std::shared_ptr<TcpAccepter> old;
        {
            std::lock_guard<std::mutex> lock(accepter_mutex_);
            old = std::move(accepter_);
            accepter_ = fresh;
        }
        {
            std::lock_guard<std::mutex> lock(state_mutex_);
            listen_port_ = port;
            advertise_port_ = 0;
        }
        // wakes the listener thread, which picks up the new accepter; the
        // old socket closes once that thread lets go of it
        old->stop();
        risk_.forget(old_port);
        log_line("[mtd] listener moved from port " + std::to_string(old_port) +
                 " to " + std::to_string(port) + "; port " +
                 std::to_string(old_port) + " closed");
        return;
    }
    log_line("[mtd] no free port to move the listener to");
}   // Client::relocate_listener

void Client::finish_chat(const std::vector<uint8_t>& sid, bool tell_peer,
                         bool tell_server, const std::string& reason) {

    std::shared_ptr<Channel> conn;
    {
        std::lock_guard<std::mutex> lock(state_mutex_);

        // the chat can end from several places at once (our end command,
        // the partner's END, a lost connection); only the first one counts
        bool in_chat = state_ == ChatState::ACTIVE ||
                       state_ == ChatState::HANDSHAKING ||
                       state_ == ChatState::MIGRATING;
        if (!in_chat || sid != session_id_) return;

        state_ = ChatState::CLOSED;
        conn = std::move(chat_);
        session_id_.clear();
    }

    std::vector<uint8_t> body;
    put_bytes(body, sid);

    if (conn) {
        if (tell_peer) conn->send(MsgType::END, body);
        conn->shutdown();   // wakes our chat reader, even mid-move
    }
    if (tell_server) server_->send(MsgType::END, body);

    log_line(reason);
}   // Client::finish_chat

void Client::start_worker(std::thread t) {
    std::lock_guard<std::mutex> lock(workers_mutex_);
    workers_.push_back(std::move(t));
}   // Client::start_worker

void Client::track(const std::shared_ptr<TcpStream>& raw) {
    std::lock_guard<std::mutex> lock(workers_mutex_);
    peer_streams_.push_back(raw);
}   // Client::track

std::shared_ptr<Channel> Client::promote(const std::shared_ptr<TcpStream>& raw,
                                         SessionKeys keys, Role role) {

    // the move happens under workers_mutex_ so shut_down() never calls
    // shutdown() on a stream that is half-way through being moved
    std::lock_guard<std::mutex> lock(workers_mutex_);
    auto conn = std::make_shared<Channel>(std::move(*raw), std::move(keys), role);
    peer_chans_.push_back(conn);
    return conn;
}   // Client::promote

} // namespace

int main(int argc, char* argv[]) {

    if (argc != 6 && argc != 7) {
        std::cerr << "usage: " << argv[0]
                  << " <name> <server ip> <server port> <key file> <ports>"
                  << " [move every s]\n"
                  << "  e.g. " << argv[0]
                  << " alice 127.0.0.1 5000 keys/alice.pem 6001,6002,6003\n";
        return 1;
    }

    std::vector<int> ports;
    if (parse_ports(argv[5], ports) == -1) {
        std::cerr << "ports must be a comma-separated list, e.g. 6001,6002\n";
        return 1;
    }

    int move_every = argc == 7 ? std::atoi(argv[6]) : DEFAULT_MOVE_EVERY_SEC;
    if (move_every < 0) {
        std::cerr << "move interval must be 0 (off) or a number of seconds\n";
        return 1;
    }

    Client client(argv[1], argv[4], ports, move_every);
    return client.run(argv[2], std::atoi(argv[3])) == 0 ? 0 : 1;
}   // main

#include "net/codec.hpp"
#include "net/message.hpp"
#include "net/socket_util.hpp"

#include <arpa/inet.h>   // htonl, inet_ntop

#include <atomic>
#include <cstdlib>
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
 * @brief im_client: talks to the server for login and setup, then chats
 *        directly with one other client (plaintext, step 3)
 *
 * threads:
 *   - main:          reads commands from stdin
 *   - server reader: handles USERS, INVITE, READY, CHAT_FAILED, END
 *   - listener:      accepts connections from a partner on our port
 *   - chat reader:   one per chat; prints the partner's messages
 *
 * usage: im_client <name> <server ip> <server port> <key file> <ports>
 *        where <ports> is a comma-separated list, e.g. 6001,6002,6003
 */

namespace {

/// @brief where this client is with its (at most one) chat
enum class ChatState {
    IDLE,         // no chat
    REQUESTED,    // A: REQUEST sent, waiting for READY or CHAT_FAILED
    INVITED,      // B: INVITE received, waiting for the user's answer
    HANDSHAKING,  // B: ACCEPT sent, waiting for A's DIRECT1
    ACTIVE,       // connected to the partner, chatting
};

/// @brief a connection plus a lock for sending, since two threads may send
struct Conn {
    TcpStream stream;
    std::mutex send_mutex;

    explicit Conn(TcpStream&& s) : stream(std::move(s)) {}
};

int send_locked(Conn& conn, MsgType type, const std::vector<uint8_t>& body) {
    std::lock_guard<std::mutex> lock(conn.send_mutex);
    return send_msg(conn.stream, type, body);
}   // send_locked

// reader threads print while the user types, so lines are printed whole
std::mutex log_mutex;

void log_line(const std::string& line) {
    std::lock_guard<std::mutex> lock(log_mutex);
    std::cout << line << std::endl;
}   // log_line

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
        Client(std::string name, std::string key_file, std::vector<int> ports);

        /**
         * @brief opens the listener, logs in, and runs the command loop
         * @return 0 on a normal quit, -1 if setup failed
         */
        int run(const char* server_ip, int server_port);

    private:
        std::string name_;
        std::string key_file_;                  // used from step 6 on
        std::vector<int> ports_;                // our candidate listen ports

        std::unique_ptr<TcpAccepter> accepter_;
        int listen_port_ = 0;
        std::shared_ptr<Conn> server_;

        std::mutex state_mutex_;                // guards everything below
        ChatState state_ = ChatState::IDLE;
        std::string peer_name_;
        std::vector<uint8_t> session_id_;
        std::shared_ptr<Conn> chat_;            // set while ACTIVE

        // every thread and peer connection, so quit can wake and join them
        std::mutex workers_mutex_;
        std::vector<std::thread> workers_;
        std::vector<std::weak_ptr<Conn>> peer_conns_;
        std::atomic<bool> quitting_{false};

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
        void handle_incoming(std::shared_ptr<Conn> conn);
        void read_chat(std::shared_ptr<Conn> conn, std::vector<uint8_t> sid);
        void finish_chat(const std::vector<uint8_t>& sid, bool tell_peer,
                         bool tell_server, const std::string& reason);

        void start_worker(std::thread t);
        void track(const std::shared_ptr<Conn>& conn);
};

Client::Client(std::string name, std::string key_file, std::vector<int> ports)
    : name_(std::move(name)),
      key_file_(std::move(key_file)),
      ports_(std::move(ports))
{}  // Client::Client

int Client::run(const char* server_ip, int server_port) {

    if (open_listener() == -1) return -1;
    if (login(server_ip, server_port) == -1) return -1;

    start_worker(std::thread(&Client::read_server, this));
    start_worker(std::thread(&Client::listen_loop, this));

    log_line("commands: list | chat <user> | accept | decline | end | "
             "move | quit; while chatting, any other line is sent");
    command_loop();
    shut_down();
    return 0;
}   // Client::run

int Client::open_listener() {

    // first port in the list that is free; the rest are kept for moving the
    // chat later (step 7)
    for (int port : ports_) {
        auto accepter = std::make_unique<TcpAccepter>(port);
        if (accepter->start() == 0) {
            accepter_ = std::move(accepter);
            listen_port_ = port;
            log_line("[direct] listening for partners on port " +
                     std::to_string(port));
            return 0;
        }
        log_line("[direct] port " + std::to_string(port) + " unavailable");
    }
    log_line("[direct] no usable port in the list");
    return -1;
}   // Client::open_listener

int Client::login(const char* server_ip, int server_port) {

    try {
        TcpConnector connector;
        server_ = std::make_shared<Conn>(
            connector.connect(server_port, server_ip));
    } catch (const std::system_error& e) {
        log_line(std::string("[login] can't reach server: ") + e.what());
        return -1;
    }

    // step 3: the name alone; DH value, nonce, and signature come in step 6
    std::vector<uint8_t> body;
    if (put_str(body, name_) == -1) {
        log_line("[login] name must be 1-" + std::to_string(NAME_MAX_LEN) +
                 " characters");
        return -1;
    }
    if (send_locked(*server_, MsgType::LOGIN1, body) == -1) return -1;

    Message msg;
    if (recv_msg(server_->stream, msg) != 1 || msg.type != MsgType::LOGIN2) {
        log_line("[login] server refused the login (name already in use?)");
        return -1;
    }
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
            send_locked(*server_, MsgType::LIST, {});
        } else if (cmd == "chat") {
            if (state_ != ChatState::IDLE) {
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
            send_locked(*server_, MsgType::REQUEST, body);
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
                put_u16(body, static_cast<uint16_t>(listen_port_));
                state_ = ChatState::HANDSHAKING;
                send_locked(*server_, MsgType::ACCEPT, body);
                log_line("[setup] accepted " + peer_name_);
            } else {
                state_ = ChatState::IDLE;
                send_locked(*server_, MsgType::DECLINE, body);
                log_line("[setup] declined " + peer_name_);
            }
        } else if (cmd == "end") {
            if (state_ != ChatState::ACTIVE) {
                log_line("not in a chat");
                continue;
            }
            std::vector<uint8_t> sid = session_id_;
            lock.unlock();
            finish_chat(sid, true, true, "[end] you ended the chat");
        } else if (cmd == "move") {
            log_line("move is not implemented yet (step 7)");
        } else if (state_ == ChatState::ACTIVE) {
            // not a command: the whole line is a chat message
            std::vector<uint8_t> body(line.begin(), line.end());
            if (send_locked(*chat_, MsgType::CHAT, body) == -1)
                log_line("[chat] send failed");
        } else {
            log_line("unknown command: " + cmd);
        }
    }

    // leave any chat cleanly so the partner and server aren't left waiting
    std::unique_lock<std::mutex> lock(state_mutex_);
    if (state_ == ChatState::ACTIVE) {
        std::vector<uint8_t> sid = session_id_;
        lock.unlock();
        finish_chat(sid, true, true, "[end] you ended the chat");
    }
}   // Client::command_loop

void Client::shut_down() {

    quitting_ = true;

    // wake every blocked thread: recv on the server and peer streams returns,
    // and accept() on the listener throws
    server_->stream.shutdown();
    accepter_->stop();
    {
        std::lock_guard<std::mutex> lock(workers_mutex_);
        for (auto& weak : peer_conns_)
            if (auto conn = weak.lock()) conn->stream.shutdown();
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
    while (recv_msg(server_->stream, msg) == 1) {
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
    if (state_ != ChatState::IDLE) {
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

    // A: connect to B at the endpoint the server gave us. get_u32() gave
    // host order, inet_ntop() wants network order
    in_addr addr{};
    addr.s_addr = htonl(ip);
    char ip_str[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &addr, ip_str, sizeof(ip_str));

    std::shared_ptr<Conn> conn;
    try {
        TcpConnector connector;
        conn = std::make_shared<Conn>(connector.connect(port, ip_str));
    } catch (const std::system_error& e) {
        // tell the server so both sides go back to available
        log_line(std::string("[direct] can't reach ") + peer + ": " +
                 e.what());
        std::vector<uint8_t> end_body;
        put_bytes(end_body, sid);
        send_locked(*server_, MsgType::END, end_body);
        state_ = ChatState::IDLE;
        return;
    }
    track(conn);

    // step 3: DIRECT1 is session ID + name; DH value and nonce come in
    // step 6, along with DIRECT2/3
    std::vector<uint8_t> direct1;
    put_bytes(direct1, sid);
    put_str(direct1, name_);
    send_locked(*conn, MsgType::DIRECT1, direct1);

    state_ = ChatState::ACTIVE;
    session_id_ = sid;
    chat_ = conn;
    log_line("[direct] connected to " + peer + " at " + ip_str + ":" +
             std::to_string(port) + "; chat is active");

    lock.unlock();
    start_worker(std::thread(&Client::read_chat, this, conn, sid));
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
    state_ = ChatState::IDLE;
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
        try {
            auto conn = std::make_shared<Conn>(accepter_->accept());
            track(conn);

            // a connection that never sends DIRECT1 would block this loop,
            // so each one gets its own thread
            start_worker(std::thread(&Client::handle_incoming, this, conn));
        } catch (const std::system_error&) {
            // stop() during quit lands here; anything else is retried
            if (quitting_) return;
        }
    }
}   // Client::listen_loop

void Client::handle_incoming(std::shared_ptr<Conn> conn) {

    Message msg;
    if (recv_msg(conn->stream, msg) != 1 || msg.type != MsgType::DIRECT1) {
        log_line("[direct] dropped a connection that didn't start with "
                 "DIRECT1");
        return;
    }

    std::vector<uint8_t> sid;
    std::string from;
    size_t pos = 0;
    if (get_bytes(msg.body, pos, SESSION_ID_LEN, sid) == -1 ||
        get_str(msg.body, pos, from) == -1 || !at_end(msg.body, pos)) {
        log_line("[direct] dropped a malformed DIRECT1");
        return;
    }

    {
        std::lock_guard<std::mutex> lock(state_mutex_);

        // only the partner the server introduced, for this exact session
        // (report Fig. 3: B drops if session ID / name don't match)
        if (state_ != ChatState::HANDSHAKING || sid != session_id_ ||
            from != peer_name_) {
            log_line("[direct] dropped DIRECT1 from " + from +
                     " (no matching invite)");
            return;
        }
        state_ = ChatState::ACTIVE;
        chat_ = conn;
        log_line("[direct] " + from + " connected; chat is active");
    }

    // this thread becomes the chat reader
    read_chat(conn, sid);
}   // Client::handle_incoming

void Client::read_chat(std::shared_ptr<Conn> conn, std::vector<uint8_t> sid) {

    Message msg;
    std::string peer;
    {
        std::lock_guard<std::mutex> lock(state_mutex_);
        peer = peer_name_;
    }

    while (recv_msg(conn->stream, msg) == 1) {
        if (msg.type == MsgType::CHAT) {
            log_line(peer + ": " + std::string(msg.body.begin(),
                                               msg.body.end()));
        } else if (msg.type == MsgType::END) {
            finish_chat(sid, false, true, "[end] " + peer +
                        " ended the chat");
            return;
        } else {
            log_line("[state] dropped type " +
                     std::to_string(static_cast<int>(msg.type)) +
                     " from " + peer);
        }
    }

    // closed or broken without END; if we ended it ourselves, finish_chat()
    // sees the chat is already over and does nothing
    finish_chat(sid, false, true, "[end] connection to " + peer + " lost");
}   // Client::read_chat

void Client::finish_chat(const std::vector<uint8_t>& sid, bool tell_peer,
                         bool tell_server, const std::string& reason) {

    std::shared_ptr<Conn> conn;
    {
        std::lock_guard<std::mutex> lock(state_mutex_);

        // the chat can end from several places at once (our end command,
        // the partner's END, a lost connection); only the first one counts
        bool in_chat = state_ == ChatState::ACTIVE ||
                       state_ == ChatState::HANDSHAKING;
        if (!in_chat || sid != session_id_) return;

        state_ = ChatState::IDLE;
        conn = std::move(chat_);
        session_id_.clear();
    }

    std::vector<uint8_t> body;
    put_bytes(body, sid);

    if (conn) {
        if (tell_peer) send_locked(*conn, MsgType::END, body);
        conn->stream.shutdown();    // wakes our chat reader if it's blocked
    }
    if (tell_server) send_locked(*server_, MsgType::END, body);

    log_line(reason);
}   // Client::finish_chat

void Client::start_worker(std::thread t) {
    std::lock_guard<std::mutex> lock(workers_mutex_);
    workers_.push_back(std::move(t));
}   // Client::start_worker

void Client::track(const std::shared_ptr<Conn>& conn) {
    std::lock_guard<std::mutex> lock(workers_mutex_);
    peer_conns_.push_back(conn);
}   // Client::track

} // namespace

int main(int argc, char* argv[]) {

    if (argc != 6) {
        std::cerr << "usage: " << argv[0]
                  << " <name> <server ip> <server port> <key file> <ports>\n"
                  << "  e.g. " << argv[0]
                  << " alice 127.0.0.1 5000 keys/alice.pem 6001,6002,6003\n";
        return 1;
    }

    std::vector<int> ports;
    if (parse_ports(argv[5], ports) == -1) {
        std::cerr << "ports must be a comma-separated list, e.g. 6001,6002\n";
        return 1;
    }

    Client client(argv[1], argv[4], ports);
    return client.run(argv[2], std::atoi(argv[3])) == 0 ? 0 : 1;
}   // main

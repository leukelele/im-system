#include "net/codec.hpp"
#include "net/message.hpp"
#include "net/socket_util.hpp"

#include <arpa/inet.h>   // ntohl, inet_ntop
#include <unistd.h>      // getpid

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <random>
#include <string>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

/**
 * @brief im_server: login, user list, and chat setup
 *
 * one thread is allocated per connected client. the server only
 * introduces two users to each other; it never sees or relays their chat,
 * which runs directly between the two clients.
 *
 * usage: im_server <port>
 */

namespace {

constexpr auto INVITE_TIMEOUT = std::chrono::seconds(30);

/// @brief where a logged-in user is in the chat-setup flow (report sec. 3)
enum class UserState {
    CONNECTED,  // login started but not finished
    AVAILABLE,  // logged in, free to chat
    PENDING,    // an invite is out, waiting for ACCEPT / DECLINE
    IN_CHAT,    // READY sent, chatting directly with partner
};

/**
 * @brief one client connection plus a lock for sending on it
 *
 * a message to a user can come from another user's thread (INVITE, READY,
 * CHAT_FAILED), so two threads may send on the same stream at once; the
 * lock keeps their frames from interleaving. only the owning thread reads.
 */
struct Conn {
    TcpStream stream;
    std::mutex send_mutex;

    explicit Conn(TcpStream&& s) : stream(std::move(s)) {}
};

/// @brief a message waiting to be sent once the user table is unlocked
struct Outgoing {
    std::shared_ptr<Conn> conn;
    MsgType type;
    std::vector<uint8_t> body;
};

/// @brief what the server knows about one logged-in user
struct User {
    std::shared_ptr<Conn> conn;
    UserState state = UserState::CONNECTED;
    std::string partner;                    // set while PENDING or IN_CHAT
    std::vector<uint8_t> session_id;        // set while PENDING or IN_CHAT
    bool is_requester = false;              // true for A while PENDING
    std::chrono::steady_clock::time_point invite_deadline;
};

int send_locked(Conn& conn, MsgType type, const std::vector<uint8_t>& body) {
    std::lock_guard<std::mutex> lock(conn.send_mutex);
    return send_msg(conn.stream, type, body);
}   // send_locked

// short hex prefix of a session ID; enough to tell sessions apart in logs
std::string short_hex(const std::vector<uint8_t>& bytes) {
    char buf[3];
    std::string hex;
    for (size_t i = 0; i < bytes.size() && i < 4; ++i) {
        snprintf(buf, sizeof(buf), "%02x", bytes[i]);
        hex += buf;
    }
    return hex;
}   // short_hex

std::string endpoint_str(const TcpStream& stream) {
    char ip[INET_ADDRSTRLEN];
    in_addr addr{};
    addr.s_addr = stream.get_peer_ip();
    inet_ntop(AF_INET, &addr, ip, sizeof(ip));
    return std::string(ip) + ":" + std::to_string(ntohs(stream.get_peer_port()));
}   // endpoint_str

// one mutex for all log lines so lines from different threads don't mix
std::mutex log_mutex;

void log_line(const std::string& line) {
    std::lock_guard<std::mutex> lock(log_mutex);
    std::cout << line << std::endl;
}   // log_line

class Server {
    public:
        /// @brief records the port; nothing is opened until run()
        explicit Server(int port);

        /**
         * @brief listens on the port and serves clients until killed
         * @return -1 if the port can't be opened (errno holds the reason);
         *         does not return otherwise
         */
        int run();

    private:
        TcpAccepter accepter_;
        int port_;

        std::mutex users_mutex_;                // guards users_ and rng_
        std::map<std::string, User> users_;     // by name
        std::mt19937_64 rng_;                   // session IDs

        void handle_client(std::shared_ptr<Conn> conn);
        int  login(const std::shared_ptr<Conn>& conn, std::string& name);

        void on_list(const std::string& name, std::vector<Outgoing>& out);
        void on_request(const std::string& name, const std::vector<uint8_t>& body,
                        std::vector<Outgoing>& out);
        void on_accept(const std::string& name, const std::vector<uint8_t>& body,
                       std::vector<Outgoing>& out);
        void on_decline(const std::string& name, const std::vector<uint8_t>& body,
                        std::vector<Outgoing>& out);
        void on_end(const std::string& name, const std::vector<uint8_t>& body);
        void on_disconnect(const std::string& name, std::vector<Outgoing>& out);

        void sweep_invites();
        std::vector<uint8_t> new_session_id();
        void flush(std::vector<Outgoing>& out);
};

Server::Server(int port)
    : accepter_(port),
      port_(port),
      // the spec forbids a CSPRNG, so a standard PRNG is used. time and pid
      // keep two runs (or two servers) from making the same IDs
      rng_(static_cast<uint64_t>(
               std::chrono::steady_clock::now().time_since_epoch().count()) ^
           (static_cast<uint64_t>(getpid()) << 32))
{}  // Server::Server

int Server::run() {

    if (accepter_.start() == -1) return -1;
    log_line("[server] listening on port " + std::to_string(port_));

    // invite timeouts are checked by a timer thread rather than by the
    // users' own threads, which are usually blocked in recv_msg()
    std::thread(&Server::sweep_invites, this).detach();

    while (true) {
        try {
            auto conn = std::make_shared<Conn>(accepter_.accept());
            std::thread(&Server::handle_client, this, conn).detach();
        } catch (const std::system_error& e) {
            // e.g. out of descriptors; one failed accept shouldn't stop
            // the server for everyone else
            log_line(std::string("[server] accept failed: ") + e.what());
        }
    }
}   // Server::run

void Server::handle_client(std::shared_ptr<Conn> conn) {

    std::string who = endpoint_str(conn->stream);
    std::string name;
    if (login(conn, name) == -1) {
        log_line("[login] rejected connection from " + who);
        return;     // conn is closed when the last shared_ptr goes away
    }
    log_line("[login] " + name + " logged in from " + who);

    Message msg;
    while (recv_msg(conn->stream, msg) == 1) {
        std::vector<Outgoing> out;

        switch (msg.type) {
            case MsgType::LIST:    on_list(name, out);               break;
            case MsgType::REQUEST: on_request(name, msg.body, out);  break;
            case MsgType::ACCEPT:  on_accept(name, msg.body, out);   break;
            case MsgType::DECLINE: on_decline(name, msg.body, out);  break;
            case MsgType::END:     on_end(name, msg.body);           break;
            default:
                // anything else isn't a client-to-server message here
                log_line("[state] dropped type " +
                         std::to_string(static_cast<int>(msg.type)) +
                         " from " + name);
        }

        // sends happen after the table lock is released, so one slow
        // client can't stall everyone else's requests
        flush(out);
    }

    std::vector<Outgoing> out;
    on_disconnect(name, out);
    flush(out);
}   // Server::handle_client

int Server::login(const std::shared_ptr<Conn>& conn, std::string& name) {

    Message msg;
    if (recv_msg(conn->stream, msg) != 1) return -1;
    if (msg.type != MsgType::LOGIN1) return -1;

    // step 3: LOGIN1 is just the name; the DH value, nonce, and signed
    // LOGIN3 come in step 6
    size_t pos = 0;
    if (get_str(msg.body, pos, name) == -1 || !at_end(msg.body, pos))
        return -1;

    {
        std::lock_guard<std::mutex> lock(users_mutex_);

        // one session per name; a second login would hijack the first
        if (users_.count(name)) {
            log_line("[login] " + name + " is already logged in");
            return -1;
        }
        User user;
        user.conn = conn;
        user.state = UserState::CONNECTED;
        users_[name] = user;
    }

    // LOGIN2 is empty for now; it tells the client the login went through
    if (send_locked(*conn, MsgType::LOGIN2, {}) == -1) {
        std::lock_guard<std::mutex> lock(users_mutex_);
        users_.erase(name);
        return -1;
    }

    std::lock_guard<std::mutex> lock(users_mutex_);
    users_[name].state = UserState::AVAILABLE;
    return 0;
}   // Server::login

void Server::on_list(const std::string& name, std::vector<Outgoing>& out) {

    std::lock_guard<std::mutex> lock(users_mutex_);

    // only available users are offered (report Fig. 2): pending and busy
    // users couldn't take a request anyway
    std::vector<std::string> names;
    for (const auto& [other, user] : users_)
        if (other != name && user.state == UserState::AVAILABLE)
            names.push_back(other);

    std::vector<uint8_t> body;
    put_u16(body, static_cast<uint16_t>(names.size()));
    for (const auto& other : names) put_str(body, other);

    out.push_back({users_[name].conn, MsgType::USERS, body});
}   // Server::on_list

void Server::on_request(const std::string& name,
                        const std::vector<uint8_t>& body,
                        std::vector<Outgoing>& out) {

    std::string target;
    size_t pos = 0;
    if (get_str(body, pos, target) == -1 || !at_end(body, pos)) {
        log_line("[setup] malformed REQUEST from " + name);
        return;
    }

    std::lock_guard<std::mutex> lock(users_mutex_);
    User& me = users_[name];

    // a user in another setup or chat can't start a new one
    if (me.state != UserState::AVAILABLE) {
        log_line("[state] dropped REQUEST from " + name + " (not available)");
        return;
    }

    auto it = users_.find(target);
    if (target == name || it == users_.end() ||
        it->second.state != UserState::AVAILABLE) {
        log_line("[setup] " + name + " asked for " + target +
                 ", who is not available");
        std::vector<uint8_t> fail;
        put_str(fail, target);
        out.push_back({me.conn, MsgType::CHAT_FAILED, fail});
        return;
    }
    User& peer = it->second;

    std::vector<uint8_t> session_id = new_session_id();
    auto deadline = std::chrono::steady_clock::now() + INVITE_TIMEOUT;

    me.state = UserState::PENDING;
    me.partner = target;
    me.session_id = session_id;
    me.is_requester = true;
    me.invite_deadline = deadline;

    peer.state = UserState::PENDING;
    peer.partner = name;
    peer.session_id = session_id;
    peer.is_requester = false;
    peer.invite_deadline = deadline;

    std::vector<uint8_t> invite;
    put_str(invite, name);
    put_bytes(invite, session_id);
    out.push_back({peer.conn, MsgType::INVITE, invite});

    log_line("[setup] " + name + " invited " + target + ", session " +
             short_hex(session_id));
}   // Server::on_request

void Server::on_accept(const std::string& name,
                       const std::vector<uint8_t>& body,
                       std::vector<Outgoing>& out) {

    std::vector<uint8_t> session_id;
    uint16_t port;
    size_t pos = 0;
    if (get_bytes(body, pos, SESSION_ID_LEN, session_id) == -1 ||
        get_u16(body, pos, port) == -1 || !at_end(body, pos)) {
        log_line("[setup] malformed ACCEPT from " + name);
        return;
    }

    std::lock_guard<std::mutex> lock(users_mutex_);
    User& me = users_[name];

    // only the invited side (B) may accept, and only its own invite
    if (me.state != UserState::PENDING || me.is_requester ||
        me.session_id != session_id) {
        log_line("[state] dropped ACCEPT from " + name);
        return;
    }
    User& requester = users_[me.partner];

    me.state = UserState::IN_CHAT;
    requester.state = UserState::IN_CHAT;

    // A connects to B at the address the server sees B's connection come
    // from. get_peer_ip() is network order and put_u32() converts again, so
    // undo it first or the bytes get swapped twice
    std::vector<uint8_t> to_a;
    put_bytes(to_a, session_id);
    put_str(to_a, name);
    put_u32(to_a, ntohl(me.conn->stream.get_peer_ip()));
    put_u16(to_a, port);
    out.push_back({requester.conn, MsgType::READY, to_a});

    // B waits for A to connect, so it gets no endpoint
    std::vector<uint8_t> to_b;
    put_bytes(to_b, session_id);
    put_str(to_b, me.partner);
    put_u32(to_b, 0);
    put_u16(to_b, 0);
    out.push_back({me.conn, MsgType::READY, to_b});

    log_line("[setup] " + name + " accepted " + me.partner + ", session " +
             short_hex(session_id) + " ready (port " + std::to_string(port) +
             ")");
}   // Server::on_accept

void Server::on_decline(const std::string& name,
                        const std::vector<uint8_t>& body,
                        std::vector<Outgoing>& out) {

    std::vector<uint8_t> session_id;
    size_t pos = 0;
    if (get_bytes(body, pos, SESSION_ID_LEN, session_id) == -1 ||
        !at_end(body, pos)) {
        log_line("[setup] malformed DECLINE from " + name);
        return;
    }

    std::lock_guard<std::mutex> lock(users_mutex_);
    User& me = users_[name];
    if (me.state != UserState::PENDING || me.is_requester ||
        me.session_id != session_id) {
        log_line("[state] dropped DECLINE from " + name);
        return;
    }
    User& requester = users_[me.partner];

    std::vector<uint8_t> fail;
    put_str(fail, name);
    out.push_back({requester.conn, MsgType::CHAT_FAILED, fail});

    log_line("[setup] " + name + " declined " + me.partner);

    requester.state = UserState::AVAILABLE;
    requester.partner.clear();
    me.state = UserState::AVAILABLE;
    me.partner.clear();
}   // Server::on_decline

void Server::on_end(const std::string& name,
                    const std::vector<uint8_t>& body) {

    std::vector<uint8_t> session_id;
    size_t pos = 0;
    if (get_bytes(body, pos, SESSION_ID_LEN, session_id) == -1 ||
        !at_end(body, pos)) {
        log_line("[end] malformed END from " + name);
        return;
    }

    std::lock_guard<std::mutex> lock(users_mutex_);
    User& me = users_[name];
    if (me.state != UserState::IN_CHAT || me.session_id != session_id) {
        log_line("[state] dropped END from " + name);
        return;
    }

    // each side reports its own END (report Fig. 5), so only the sender is
    // freed here; the partner is freed by its own END or by disconnecting
    log_line("[end] " + name + " left session " + short_hex(session_id));
    me.state = UserState::AVAILABLE;
    me.partner.clear();
    me.session_id.clear();
}   // Server::on_end

void Server::on_disconnect(const std::string& name,
                           std::vector<Outgoing>& out) {

    std::lock_guard<std::mutex> lock(users_mutex_);
    User& me = users_[name];

    auto it = users_.find(me.partner);
    bool has_partner = it != users_.end() &&
                       it->second.session_id == me.session_id &&
                       it->second.partner == name;

    if (has_partner) {
        User& peer = it->second;
        std::vector<uint8_t> note;

        if (peer.state == UserState::PENDING) {
            // a half-set-up chat can't go on without both users
            put_str(note, name);
            out.push_back({peer.conn, MsgType::CHAT_FAILED, note});
        } else if (peer.state == UserState::IN_CHAT) {
            // the server ends a chat if a client disconnects (Fig. 5)
            put_bytes(note, peer.session_id);
            out.push_back({peer.conn, MsgType::END, note});
        }
        peer.state = UserState::AVAILABLE;
        peer.partner.clear();
        peer.session_id.clear();
    }

    users_.erase(name);
    log_line("[login] " + name + " disconnected");
}   // Server::on_disconnect

void Server::sweep_invites() {

    while (true) {
        std::this_thread::sleep_for(std::chrono::seconds(1));

        std::vector<Outgoing> out;
        {
            std::lock_guard<std::mutex> lock(users_mutex_);
            auto now = std::chrono::steady_clock::now();

            // each invite is checked once, from the requester's side
            for (auto& [name, user] : users_) {
                if (user.state != UserState::PENDING || !user.is_requester ||
                    now < user.invite_deadline)
                    continue;

                User& peer = users_[user.partner];
                std::vector<uint8_t> to_a, to_b;
                put_str(to_a, user.partner);
                put_str(to_b, name);
                out.push_back({user.conn, MsgType::CHAT_FAILED, to_a});
                out.push_back({peer.conn, MsgType::CHAT_FAILED, to_b});

                log_line("[setup] invite from " + name + " to " +
                         user.partner + " timed out");

                peer.state = UserState::AVAILABLE;
                peer.partner.clear();
                user.state = UserState::AVAILABLE;
                user.partner.clear();
            }
        }
        flush(out);
    }
}   // Server::sweep_invites

std::vector<uint8_t> Server::new_session_id() {

    // caller holds users_mutex_, which also guards rng_
    std::vector<uint8_t> id(SESSION_ID_LEN);
    for (size_t i = 0; i < SESSION_ID_LEN; i += 8) {
        uint64_t word = rng_();
        for (size_t j = 0; j < 8 && i + j < SESSION_ID_LEN; ++j)
            id[i + j] = static_cast<uint8_t>(word >> (8 * j));
    }
    return id;
}   // Server::new_session_id

void Server::flush(std::vector<Outgoing>& out) {

    // a failed send means that client is gone; its own thread notices on
    // its next recv and cleans up, so nothing more to do here
    for (auto& msg : out)
        send_locked(*msg.conn, msg.type, msg.body);
    out.clear();
}   // Server::flush

} // namespace

int main(int argc, char* argv[]) {

    if (argc != 2) {
        std::cerr << "usage: " << argv[0] << " <port>\n";
        return 1;
    }

    Server server(std::atoi(argv[1]));
    server.run();

    // run() only returns if the port couldn't be opened
    std::perror("im_server: listen");
    return 1;
}   // main

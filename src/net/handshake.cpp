#include "net/handshake.hpp"

#include "net/codec.hpp"
#include "net/message.hpp"

#include <cerrno>
#include <cctype>

namespace {

// sets the handshake receive timeout for as long as it's in scope, and
// turns it back off on every return path so the long-lived channel that
// follows can sit idle as long as it likes
class TimeoutGuard {
    public:
        explicit TimeoutGuard(TcpStream& stream) : stream_(stream) {
            stream_.set_recv_timeout(HANDSHAKE_TIMEOUT_SEC * 1000);
        }
        ~TimeoutGuard() {
            int saved = errno;      // keep the caller's failure reason
            stream_.set_recv_timeout(0);
            errno = saved;
        }
    private:
        TcpStream& stream_;
};

// logs `line`, then fails with `err`; logging may itself touch errno, so
// errno is set last
int fail(const LogFn& log, const std::string& line, int err) {
    if (!line.empty()) log(line);
    errno = err;
    return -1;
}   // fail

// reads one message and checks it is the step we expect next
int recv_expect(TcpStream& stream, MsgType type, Message& msg) {
    int rc = recv_msg(stream, msg);
    if (rc == 0) { errno = ECONNRESET; return -1; }
    if (rc != 1) return -1;     // errno from recv_msg(); EAGAIN on timeout
    if (msg.type != type) { errno = EPROTO; return -1; }
    return 0;
}   // recv_expect

// a signature takes up the rest of its body; checks it is a sane size
int get_sig(const std::vector<uint8_t>& body, size_t& pos,
            std::vector<uint8_t>& sig) {
    if (pos >= body.size() || body.size() - pos > SIG_MAX_LEN) return -1;
    return get_bytes(body, pos, body.size() - pos, sig);
}   // get_sig

// "auth" / "chat" labels go in raw, without a length byte; they are fixed
// and both sides know which one they expect
void put_label(std::vector<uint8_t>& out, const char* label) {
    std::string text(label);
    out.insert(out.end(), text.begin(), text.end());
}   // put_label

int load_peer_key(const std::string& key_dir, const std::string& name,
                  PkeyPtr& key, const LogFn& log) {
    if (load_public_key(public_key_path(key_dir, name), key) != 0)
        return fail(log, "[auth] no public key on file for " + name, EACCES);
    return 0;
}   // load_peer_key

// common last step: shared key -> channel keys, then wipe everything the
// dh exchange left behind (this is what makes old chats unreadable later)
int finish_keys(DhKey& dh, const std::vector<uint8_t>& peer_dh,
                const std::vector<uint8_t>& nonce_init,
                const std::vector<uint8_t>& nonce_resp,
                const std::vector<uint8_t>& session_id,
                SessionKeys& keys, const std::string& who, const LogFn& log) {

    std::vector<uint8_t> shared;
    int rc = dh.compute_shared(peer_dh, shared);
    if (rc == 0) rc = derive_keys(shared, nonce_init, nonce_resp, session_id, keys);
    int saved = errno;

    secure_clear(shared);
    dh.clear();
    if (rc != 0) {
        errno = saved;
        return -1;
    }
    log("[session] keys derived with " + who + "; DH secret deleted");
    return 0;
}   // finish_keys

} // namespace


/****************************************************************************
 * shared pieces
 ****************************************************************************/

bool name_ok(const std::string& name) {
    if (name.empty() || name.size() > NAME_MAX_LEN) return false;
    for (char c : name) {
        if (!std::isalnum(static_cast<unsigned char>(c)) && c != '_' && c != '-')
            return false;
    }
    return true;
}   // name_ok

std::string public_key_path(const std::string& key_dir, const std::string& name) {
    return key_dir + "/" + name + ".pub.pem";
}   // public_key_path

std::vector<uint8_t> auth_transcript(const std::string& name,
                                     const std::vector<uint8_t>& dh_c,
                                     const std::vector<uint8_t>& dh_s,
                                     const std::vector<uint8_t>& nonce_c,
                                     const std::vector<uint8_t>& nonce_s) {
    // the name goes in with its length byte (put_str), so "al" + "ice..."
    // and "alice" + "..." can never produce the same bytes
    std::vector<uint8_t> t;
    put_label(t, "auth");
    put_str(t, name);
    put_bytes(t, dh_c);
    put_bytes(t, dh_s);
    put_bytes(t, nonce_c);
    put_bytes(t, nonce_s);
    return t;
}   // auth_transcript

std::vector<uint8_t> chat_transcript(const std::vector<uint8_t>& session_id,
                                     const std::string& name_a,
                                     const std::string& name_b,
                                     const std::vector<uint8_t>& dh_a,
                                     const std::vector<uint8_t>& dh_b,
                                     const std::vector<uint8_t>& nonce_a,
                                     const std::vector<uint8_t>& nonce_b) {
    std::vector<uint8_t> t;
    put_label(t, "chat");
    put_bytes(t, session_id);
    put_str(t, name_a);
    put_str(t, name_b);
    put_bytes(t, dh_a);
    put_bytes(t, dh_b);
    put_bytes(t, nonce_a);
    put_bytes(t, nonce_b);
    return t;
}   // chat_transcript


/****************************************************************************
 * login (Fig. 1)
 ****************************************************************************/

int login_client(TcpStream& stream, const std::string& name, EVP_PKEY* my_key,
                 SessionKeys& keys, const LogFn& log) {

    TimeoutGuard guard(stream);
    if (!name_ok(name)) return fail(log, "[login] bad name", EINVAL);

    DhKey dh;
    if (dh.generate() != 0) return -1;
    std::vector<uint8_t> nonce_c = random_bytes(NONCE_LEN);

    std::vector<uint8_t> body;
    put_str(body, name);
    put_bytes(body, dh.public_value());
    put_bytes(body, nonce_c);
    if (send_msg(stream, MsgType::LOGIN1, body) != 0) return -1;

    Message msg;
    std::vector<uint8_t> dh_s, nonce_s;
    size_t pos = 0;
    if (recv_expect(stream, MsgType::LOGIN2, msg) != 0) return -1;
    if (get_bytes(msg.body, pos, DH_VALUE_LEN, dh_s) != 0 ||
        get_bytes(msg.body, pos, NONCE_LEN, nonce_s) != 0 ||
        !at_end(msg.body, pos))
        return fail(log, "[login] malformed LOGIN2", EINVAL);

    // a server value of 1 or p-1 would make the "shared" key guessable
    if (!dh_value_ok(dh_s))
        return fail(log, "[auth] rejected server DH value (1, p-1, or out of range)", EINVAL);

    std::vector<uint8_t> sig;
    if (rsa_sign(my_key, auth_transcript(name, dh.public_value(), dh_s, nonce_c, nonce_s), sig) != 0)
        return -1;
    if (send_msg(stream, MsgType::LOGIN3, sig) != 0) return -1;
    log("[auth] signed login transcript as " + name);

    return finish_keys(dh, dh_s, nonce_c, nonce_s, {}, keys, "server", log);
}   // login_client

int login_server(TcpStream& stream, const std::string& key_dir,
                 const std::function<bool(const std::string&)>& name_free,
                 std::string& name, SessionKeys& keys, const LogFn& log) {

    TimeoutGuard guard(stream);

    Message msg;
    std::vector<uint8_t> dh_c, nonce_c;
    size_t pos = 0;
    if (recv_expect(stream, MsgType::LOGIN1, msg) != 0) return -1;
    if (get_str(msg.body, pos, name) != 0 ||
        get_bytes(msg.body, pos, DH_VALUE_LEN, dh_c) != 0 ||
        get_bytes(msg.body, pos, NONCE_LEN, nonce_c) != 0 ||
        !at_end(msg.body, pos))
        return fail(log, "[login] malformed LOGIN1", EINVAL);

    // checks ordered cheapest first; nothing costly happens for a request
    // that is going to be refused anyway
    if (!name_ok(name)) return fail(log, "[login] bad name in LOGIN1", EINVAL);
    if (!dh_value_ok(dh_c))
        return fail(log, "[auth] rejected DH value from " + name +
                         " (1, p-1, or out of range)", EINVAL);

    PkeyPtr client_key;
    if (load_peer_key(key_dir, name, client_key, log) != 0) return -1;
    if (!name_free(name))
        return fail(log, "[login] " + name + " is already logged in", EEXIST);

    DhKey dh;
    if (dh.generate() != 0) return -1;
    std::vector<uint8_t> nonce_s = random_bytes(NONCE_LEN);

    std::vector<uint8_t> body;
    put_bytes(body, dh.public_value());
    put_bytes(body, nonce_s);
    if (send_msg(stream, MsgType::LOGIN2, body) != 0) return -1;

    std::vector<uint8_t> sig;
    pos = 0;
    if (recv_expect(stream, MsgType::LOGIN3, msg) != 0) return -1;
    if (get_sig(msg.body, pos, sig) != 0)
        return fail(log, "[login] malformed LOGIN3 from " + name, EINVAL);

    // client authentication: only the holder of <name>'s private key can
    // sign a transcript that includes our fresh dh value and nonce
    if (rsa_verify(client_key.get(),
                   auth_transcript(name, dh_c, dh.public_value(), nonce_c, nonce_s),
                   sig) != 0)
        return fail(log, "[auth] bad signature from " + name + ", login rejected", EBADMSG);
    log("[auth] signature OK for " + name);

    return finish_keys(dh, dh_c, nonce_c, nonce_s, {}, keys, name, log);
}   // login_server


/****************************************************************************
 * direct connection (Fig. 3)
 ****************************************************************************/

int direct_initiate(TcpStream& stream, const std::vector<uint8_t>& session_id,
                    const std::string& my_name, const std::string& peer_name,
                    EVP_PKEY* my_key, const std::string& key_dir,
                    SessionKeys& keys, const LogFn& log) {

    TimeoutGuard guard(stream);

    PkeyPtr peer_key;
    if (!name_ok(peer_name)) return fail(log, "[direct] bad peer name", EINVAL);
    if (load_peer_key(key_dir, peer_name, peer_key, log) != 0) return -1;

    DhKey dh;
    if (dh.generate() != 0) return -1;
    std::vector<uint8_t> nonce_a = random_bytes(NONCE_LEN);

    std::vector<uint8_t> body;
    put_bytes(body, session_id);
    put_str(body, my_name);
    put_bytes(body, dh.public_value());
    put_bytes(body, nonce_a);
    if (send_msg(stream, MsgType::DIRECT1, body) != 0) return -1;

    Message msg;
    std::vector<uint8_t> dh_b, nonce_b, sig_b;
    size_t pos = 0;
    if (recv_expect(stream, MsgType::DIRECT2, msg) != 0) return -1;
    if (get_bytes(msg.body, pos, DH_VALUE_LEN, dh_b) != 0 ||
        get_bytes(msg.body, pos, NONCE_LEN, nonce_b) != 0 ||
        get_sig(msg.body, pos, sig_b) != 0)
        return fail(log, "[direct] malformed DIRECT2 from " + peer_name, EINVAL);

    if (!dh_value_ok(dh_b))
        return fail(log, "[auth] rejected DH value from " + peer_name +
                         " (1, p-1, or out of range)", EINVAL);

    std::vector<uint8_t> transcript = chat_transcript(
        session_id, my_name, peer_name, dh.public_value(), dh_b, nonce_a, nonce_b);

    // B proves it is the user the server introduced, and that it saw our
    // exact dh value and nonce (so this isn't a replay of an old DIRECT2)
    if (rsa_verify(peer_key.get(), transcript, sig_b) != 0)
        return fail(log, "[auth] bad signature from " + peer_name + ", chat rejected", EBADMSG);
    log("[auth] signature OK for " + peer_name);

    std::vector<uint8_t> sig_a;
    if (rsa_sign(my_key, transcript, sig_a) != 0) return -1;
    if (send_msg(stream, MsgType::DIRECT3, sig_a) != 0) return -1;

    return finish_keys(dh, dh_b, nonce_a, nonce_b, session_id, keys, peer_name, log);
}   // direct_initiate

int direct_respond(TcpStream& stream, const std::string& my_name,
                   EVP_PKEY* my_key, const std::string& key_dir,
                   const std::function<bool(const std::vector<uint8_t>&,
                                            const std::string&)>& invite_matches,
                   std::vector<uint8_t>& session_id, std::string& peer_name,
                   SessionKeys& keys, const LogFn& log) {

    TimeoutGuard guard(stream);

    Message msg;
    std::vector<uint8_t> dh_a, nonce_a;
    size_t pos = 0;
    if (recv_expect(stream, MsgType::DIRECT1, msg) != 0) return -1;
    if (get_bytes(msg.body, pos, SESSION_ID_LEN, session_id) != 0 ||
        get_str(msg.body, pos, peer_name) != 0 ||
        get_bytes(msg.body, pos, DH_VALUE_LEN, dh_a) != 0 ||
        get_bytes(msg.body, pos, NONCE_LEN, nonce_a) != 0 ||
        !at_end(msg.body, pos))
        return fail(log, "[direct] malformed DIRECT1", EINVAL);

    if (!name_ok(peer_name)) return fail(log, "[direct] bad name in DIRECT1", EINVAL);

    // only the partner the server introduced, for this exact session
    if (!invite_matches(session_id, peer_name))
        return fail(log, "[direct] dropped DIRECT1 from " + peer_name +
                         " (no matching invite)", EPERM);

    if (!dh_value_ok(dh_a))
        return fail(log, "[auth] rejected DH value from " + peer_name +
                         " (1, p-1, or out of range)", EINVAL);

    PkeyPtr peer_key;
    if (load_peer_key(key_dir, peer_name, peer_key, log) != 0) return -1;

    DhKey dh;
    if (dh.generate() != 0) return -1;
    std::vector<uint8_t> nonce_b = random_bytes(NONCE_LEN);

    std::vector<uint8_t> transcript = chat_transcript(
        session_id, peer_name, my_name, dh_a, dh.public_value(), nonce_a, nonce_b);

    std::vector<uint8_t> sig_b;
    if (rsa_sign(my_key, transcript, sig_b) != 0) return -1;

    std::vector<uint8_t> body;
    put_bytes(body, dh.public_value());
    put_bytes(body, nonce_b);
    put_bytes(body, sig_b);
    if (send_msg(stream, MsgType::DIRECT2, body) != 0) return -1;

    std::vector<uint8_t> sig_a;
    pos = 0;
    if (recv_expect(stream, MsgType::DIRECT3, msg) != 0) return -1;
    if (get_sig(msg.body, pos, sig_a) != 0)
        return fail(log, "[direct] malformed DIRECT3 from " + peer_name, EINVAL);

    if (rsa_verify(peer_key.get(), transcript, sig_a) != 0)
        return fail(log, "[auth] bad signature from " + peer_name + ", chat rejected", EBADMSG);
    log("[auth] signature OK for " + peer_name);

    return finish_keys(dh, dh_a, nonce_a, nonce_b, session_id, keys, peer_name, log);
}   // direct_respond


/****************************************************************************
 * protected receive with logging
 ****************************************************************************/

int recv_checked(Channel& channel, Message& out, const std::string& peer,
                 const LogFn& log, const std::function<void()>& on_reject) {

    while (true) {
        uint64_t expected = channel.next_recv_seq();
        int rc = channel.recv(out);

        if (rc == 1) {
            log("[integrity] tag OK, [freshness] seq=" +
                std::to_string(channel.last_recv_seq()) + " OK, " +
                "[confidentiality] decrypted " + std::to_string(out.body.size()) +
                " B from " + peer);
            return 1;
        }
        if (rc == -1 && errno == EBADMSG) {
            // the seq here is whatever the (untrusted) record claimed
            log("[integrity] bad tag from " + peer + " (claimed seq=" +
                std::to_string(channel.last_recv_seq()) + "), dropped");
            if (on_reject) on_reject();
            continue;
        }
        if (rc == -1 && errno == EPROTO) {
            log("[freshness] rejected seq=" + std::to_string(channel.last_recv_seq()) +
                " from " + peer + ", expected " + std::to_string(expected));
            if (on_reject) on_reject();
            continue;
        }
        return rc;      // 0 = closed, -1 = connection error
    }
}   // recv_checked

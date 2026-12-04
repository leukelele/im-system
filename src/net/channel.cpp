#include "net/channel.hpp"

#include "crypto/crypto.hpp"
#include "net/codec.hpp"

#include <cerrno>
#include <limits>
#include <string>
#include <utility>

namespace {

// HMAC(main, label) for one of the derived keys
int derive_one(const std::vector<uint8_t>& main_key, const char* label,
               std::vector<uint8_t>& out) {
    std::string text(label);
    return hmac_sha256(main_key, std::vector<uint8_t>(text.begin(), text.end()), out);
}   // derive_one

// XORs `data` in place with the keystream for (dir, seq). the same call
// both encrypts and decrypts, since x ^ k ^ k == x
//
// block i = HMAC(enc, dir || seq || i), 32 bytes each; i is a u32, which
// covers far more than MSG_MAX_BODY / 32 blocks
int apply_keystream(const std::vector<uint8_t>& enc_key, Role dir, uint64_t seq,
                    std::vector<uint8_t>& data) {

    std::vector<uint8_t> input;
    std::vector<uint8_t> block;
    for (size_t offset = 0, i = 0; offset < data.size(); offset += HMAC_LEN, ++i) {
        input.clear();
        input.push_back(static_cast<uint8_t>(dir));
        put_u64(input, seq);
        put_u32(input, static_cast<uint32_t>(i));
        if (hmac_sha256(enc_key, input, block) != 0) return -1;

        // the last block may be partial
        for (size_t j = 0; j < HMAC_LEN && offset + j < data.size(); ++j) {
            data[offset + j] ^= block[j];
        }
    }
    secure_clear(block);
    return 0;
}   // apply_keystream

// HMAC(integrity, dir || type || seq || ciphertext)
int compute_tag(const std::vector<uint8_t>& int_key, Role dir, MsgType type,
                uint64_t seq, const std::vector<uint8_t>& ciphertext,
                std::vector<uint8_t>& tag) {

    std::vector<uint8_t> input;
    input.reserve(1 + 1 + SEQ_LEN + ciphertext.size());
    input.push_back(static_cast<uint8_t>(dir));
    input.push_back(static_cast<uint8_t>(type));
    put_u64(input, seq);
    put_bytes(input, ciphertext);
    return hmac_sha256(int_key, input, tag);
}   // compute_tag

Role other_role(Role role) {
    return role == Role::INITIATOR ? Role::RESPONDER : Role::INITIATOR;
}   // other_role

} // namespace


/****************************************************************************
 * session keys
 ****************************************************************************/

void SessionKeys::clear() {
    secure_clear(enc);
    secure_clear(integrity);
    secure_clear(moving);
}   // clear

SessionKeys::SessionKeys(SessionKeys&& other) noexcept
    : enc(std::move(other.enc)),
      integrity(std::move(other.integrity)),
      moving(std::move(other.moving)) {
    other.clear();
}   // SessionKeys (move)

SessionKeys& SessionKeys::operator=(SessionKeys&& other) noexcept {
    if (this != &other) {
        // wipe our old keys before taking the new ones, rather than letting
        // the vectors free them un-zeroed
        clear();
        enc       = std::move(other.enc);
        integrity = std::move(other.integrity);
        moving    = std::move(other.moving);
        other.clear();
    }
    return *this;
}   // operator=

int derive_keys(const std::vector<uint8_t>& dh_shared,
                const std::vector<uint8_t>& initiator_nonce,
                const std::vector<uint8_t>& responder_nonce,
                const std::vector<uint8_t>& session_id,
                SessionKeys& keys) {

    if (dh_shared.empty()
        || initiator_nonce.size() != NONCE_LEN
        || responder_nonce.size() != NONCE_LEN
        || !(session_id.empty() || session_id.size() == SESSION_ID_LEN)) {
        errno = EINVAL;
        return -1;
    }

    // initiator's nonce first, so both ends build the same bytes
    std::vector<uint8_t> salt;
    put_bytes(salt, initiator_nonce);
    put_bytes(salt, responder_nonce);
    put_bytes(salt, session_id);

    std::vector<uint8_t> main_key;
    SessionKeys fresh;
    int rc = hmac_sha256(dh_shared, salt, main_key);
    if (rc == 0) rc = derive_one(main_key, "enc", fresh.enc);
    if (rc == 0) rc = derive_one(main_key, "integrity", fresh.integrity);
    if (rc == 0) rc = derive_one(main_key, "moving", fresh.moving);

    // main is only a stepping stone; don't leave it in memory
    secure_clear(main_key);
    if (rc != 0) return -1;   // errno set by hmac_sha256()

    keys = std::move(fresh);
    return 0;
}   // derive_keys


/****************************************************************************
 * record sealing / opening
 ****************************************************************************/

int seal_record(const SessionKeys& keys, Role dir, MsgType type, uint64_t seq,
                const std::vector<uint8_t>& plaintext,
                std::vector<uint8_t>& body) {

    if (plaintext.size() > RECORD_MAX_PLAINTEXT) {
        errno = EMSGSIZE;
        return -1;
    }

    // encrypt first, then tag the ciphertext (encrypt-then-mac), so the
    // receiver can reject a modified record without decrypting it
    std::vector<uint8_t> ciphertext = plaintext;
    std::vector<uint8_t> tag;
    if (apply_keystream(keys.enc, dir, seq, ciphertext) != 0
        || compute_tag(keys.integrity, dir, type, seq, ciphertext, tag) != 0) {
        return -1;   // errno set by hmac_sha256()
    }

    body.clear();
    body.reserve(RECORD_OVERHEAD + ciphertext.size());
    put_u64(body, seq);
    put_bytes(body, ciphertext);
    put_bytes(body, tag);
    return 0;
}   // seal_record

int open_record(const SessionKeys& keys, Role dir, MsgType type,
                uint64_t expected_seq, const std::vector<uint8_t>& body,
                std::vector<uint8_t>& plaintext, uint64_t& seq_out) {

    // too short to even hold seq + tag: can't be a real record
    if (body.size() < RECORD_OVERHEAD) {
        errno = EBADMSG;
        return -1;
    }

    size_t pos = 0;
    uint64_t seq;
    std::vector<uint8_t> ciphertext;
    std::vector<uint8_t> tag;
    get_u64(body, pos, seq);
    get_bytes(body, pos, body.size() - RECORD_OVERHEAD, ciphertext);
    get_bytes(body, pos, TAG_LEN, tag);
    seq_out = seq;

    // integrity first: until the tag checks out, seq and type could both be
    // the attacker's choice, so don't act on either of them
    std::vector<uint8_t> expected_tag;
    if (compute_tag(keys.integrity, dir, type, seq, ciphertext, expected_tag) != 0)
        return -1;
    if (!mac_equal(tag, expected_tag)) {
        errno = EBADMSG;
        return -1;
    }

    // freshness: a genuine but old (replayed) or skipped-ahead record
    if (seq != expected_seq) {
        errno = EPROTO;
        return -1;
    }

    if (apply_keystream(keys.enc, dir, seq, ciphertext) != 0) return -1;
    plaintext = std::move(ciphertext);
    return 0;
}   // open_record


/****************************************************************************
 * channel
 ****************************************************************************/

Channel::Channel(TcpStream stream, SessionKeys keys, Role role)
    : keys_(std::move(keys)),
      role_(role),
      peer_role_(other_role(role)),
      send_stream_(std::make_shared<TcpStream>(std::move(stream))),
      recv_stream_(send_stream_) {}

int Channel::send(MsgType type, const std::vector<uint8_t>& plaintext) {
    std::lock_guard<std::mutex> lock(send_mutex_);

    if (keys_.enc.empty()) {
        errno = ENOTCONN;
        return -1;
    }

    // reusing a seq would reuse a keystream block; 2^64 records won't
    // happen in practice, but refuse rather than wrap if it ever did
    if (send_seq_ == std::numeric_limits<uint64_t>::max()) {
        errno = EOVERFLOW;
        return -1;
    }

    std::vector<uint8_t> body;
    if (seal_record(keys_, role_, type, send_seq_, plaintext, body) != 0)
        return -1;

    // send_stream_ only changes under send_mutex_, which we hold
    if (send_msg(*send_stream_, type, body) != 0) return -1;

    // only count the seq once the record is really out, so a failed send
    // doesn't leave a gap the peer would reject as out of order
    ++send_seq_;
    return 0;
}   // send

int Channel::recv(Message& out) {
    if (keys_.enc.empty()) {
        errno = ENOTCONN;
        return -1;
    }

    Message frame;
    while (true) {
        std::shared_ptr<TcpStream> stream;
        {
            std::lock_guard<std::mutex> lock(streams_mutex_);
            stream = recv_stream_;
        }
        int rc = recv_msg(*stream, frame);
        if (rc == 1) break;

        // the old connection after a move: once the peer has half-closed
        // it, everything sent on it has been read, so go on with the new one
        std::lock_guard<std::mutex> lock(streams_mutex_);
        if (recv_stream_ == send_stream_) return rc;   // 0 = clean close
        recv_stream_ = send_stream_;
    }

    std::vector<uint8_t> plaintext;
    if (open_record(keys_, peer_role_, frame.type, recv_seq_, frame.body,
                    plaintext, last_recv_seq_) != 0) {
        return -1;   // EBADMSG / EPROTO; recv_seq_ unchanged
    }

    ++recv_seq_;
    out.type = frame.type;
    out.body = std::move(plaintext);
    return 1;
}   // recv

int Channel::switch_stream(TcpStream fresh, const Message* hello) {
    std::lock_guard<std::mutex> send_lock(send_mutex_);

    // swap before the hello goes out: once the peer has the hello it may
    // half-close the old connection at once, and our reader must by then
    // see that a newer stream exists, or it takes that close as the end
    std::shared_ptr<TcpStream> old;
    {
        std::lock_guard<std::mutex> lock(streams_mutex_);
        old = send_stream_;
        send_stream_ = std::make_shared<TcpStream>(std::move(fresh));
        ++move_count_;
    }

    // send_mutex_ is still held, so no record can get ahead of the hello
    if (hello && send_msg(*send_stream_, hello->type, hello->body) != 0) {
        int saved = errno;
        std::lock_guard<std::mutex> lock(streams_mutex_);
        send_stream_ = old;
        --move_count_;
        errno = saved;
        return -1;
    }

    // half-close: the peer still reads what we sent on the old connection,
    // then a clean close, which tells its recv() to move over. a failure
    // here means the old connection is already gone, which is fine
    old->shutdown_write();
    return 0;
}   // switch_stream

bool Channel::begin_move() {
    std::lock_guard<std::mutex> lock(streams_mutex_);
    if (recv_stream_ != send_stream_) return false;
    bool expected = false;
    return moving_.compare_exchange_strong(expected, true);
}   // begin_move

uint64_t Channel::move_count() const {
    std::lock_guard<std::mutex> lock(streams_mutex_);
    return move_count_;
}   // move_count

in_addr_t Channel::peer_ip() const {
    std::lock_guard<std::mutex> lock(streams_mutex_);
    return send_stream_->get_peer_ip();
}   // peer_ip

int Channel::local_port() const {
    // under the lock, so a switch_stream() on another thread can't drop the
    // stream while we read it
    std::lock_guard<std::mutex> lock(streams_mutex_);
    return send_stream_->local_port();
}   // local_port

int Channel::shutdown() {
    std::lock_guard<std::mutex> lock(streams_mutex_);
    int rc = send_stream_->shutdown();
    if (recv_stream_ != send_stream_ && recv_stream_->shutdown() != 0) rc = -1;
    return rc;
}   // shutdown

void Channel::wipe_keys() {
    // send_mutex_ keeps a send() on another thread from using the keys
    // mid-wipe; recv() runs on the caller's own thread, so it can't race
    std::lock_guard<std::mutex> lock(send_mutex_);
    keys_.clear();
}   // wipe_keys

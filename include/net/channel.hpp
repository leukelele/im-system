#pragma once

#include "net/message.hpp"
#include "net/socket_util.hpp"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <vector>

/**
 * @brief the protection layer: key derivation and the protected record
 *        format shared by the client-server and client-client channels
 *
 * a protected record rides inside an ordinary frame from send_msg():
 *     frame type = record type (sent in the clear, but covered by the tag)
 *     frame body = [ seq (8 B) | ciphertext (n B) | tag (32 B) ]
 *
 *   - confidentiality: keystream block i = HMAC(enc, dir || seq || i),
 *     ciphertext = plaintext XOR keystream (ctr mode built from hmac)
 *   - integrity:       tag = HMAC(integrity, dir || type || seq || ciphertext)
 *   - freshness:       the receiver accepts only the exact next seq
 *
 * `dir` is one byte naming who sent the record (see Role). mixing it into
 * both the keystream and the tag means a record can't be reflected back to
 * its sender, and the two directions never reuse a keystream block even
 * though they share one key and both count seq from 0.
 *
 * errno values used here (on top of those from send_msg()/recv_msg()):
 *   - EBADMSG   tag did not match (modified or forged record), or a body too
 *               short to hold seq + tag
 *   - EPROTO    tag was fine but seq was not the next expected one (replay,
 *               reorder, or drop)
 *   - EOVERFLOW send seq would wrap around
 *   - EINVAL    bad key or nonce input
 *   - ENOTCONN  the channel's keys were already wiped
 */

constexpr size_t SEQ_LEN = 8;           // u64 sequence number
constexpr size_t TAG_LEN = 32;          // HMAC-SHA256 tag
constexpr size_t RECORD_OVERHEAD = SEQ_LEN + TAG_LEN;

/// @brief largest plaintext one protected record can carry
constexpr size_t RECORD_MAX_PLAINTEXT = MSG_MAX_BODY - RECORD_OVERHEAD;

/**
 * @brief which end of a channel this side is
 *
 * INITIATOR is whoever spoke first in the handshake (the client on a login
 * channel, A on a chat channel); RESPONDER is the other end (the server, or
 * B). the value doubles as the direction byte for records this side sends.
 */
enum class Role : uint8_t {
    INITIATOR = 1,
    RESPONDER = 2,
};

/**
 * @brief the three keys every protected channel needs
 *
 * the destructor wipes them, so dropping a SessionKeys (e.g. at chat end)
 * deletes the keys from memory.
 */
struct SessionKeys {
    std::vector<uint8_t> enc;           // keystream for confidentiality
    std::vector<uint8_t> integrity;     // tags
    std::vector<uint8_t> moving;        // port choice and RESUME tags (step 7)

    SessionKeys() = default;
    ~SessionKeys() { clear(); }
    SessionKeys(SessionKeys&& other) noexcept;
    SessionKeys& operator=(SessionKeys&& other) noexcept;
    SessionKeys(const SessionKeys&) = delete;
    SessionKeys& operator=(const SessionKeys&) = delete;

    /// @brief overwrites all three keys with zeros and empties them
    void clear();
};

/**
 * @brief derives the channel keys from a finished dh exchange
 *
 *     main      = HMAC(dh_shared, initiator_nonce || responder_nonce
 *                                 [|| session_id])
 *     enc       = HMAC(main, "enc")
 *     integrity = HMAC(main, "integrity")
 *     moving    = HMAC(main, "moving")
 *
 * the nonces make every channel's keys fresh even if a dh value were ever
 * reused, and the session id ties a chat's keys to the invite the server
 * issued. main is wiped once the three keys are made.
 *
 * @param session_id empty for a login channel, SESSION_ID_LEN bytes for chat
 * @return 0 on success, -1 on failure (EINVAL for an empty dh key or a nonce
 *         that isn't NONCE_LEN bytes, EIO if hmac failed)
 */
int derive_keys(const std::vector<uint8_t>& dh_shared,
                const std::vector<uint8_t>& initiator_nonce,
                const std::vector<uint8_t>& responder_nonce,
                const std::vector<uint8_t>& session_id,
                SessionKeys& keys);

/**
 * @brief encrypts and tags @p plaintext into a record body
 *
 * pure function with no socket or state, so it can be unit tested (and
 * reused by a replay/modify proxy) on its own.
 *
 * @param dir   who is sending (the sender's Role)
 * @return 0 on success, -1 on failure (EMSGSIZE if @p plaintext is over
 *         RECORD_MAX_PLAINTEXT, EIO if hmac failed)
 */
int seal_record(const SessionKeys& keys, Role dir, MsgType type, uint64_t seq,
                const std::vector<uint8_t>& plaintext,
                std::vector<uint8_t>& body);

/**
 * @brief checks and decrypts a record body made by seal_record()
 *
 * the tag is checked first, so nothing from a forged record (not even its
 * seq) is trusted; only then is seq compared to @p expected_seq.
 *
 * @param dir      who sent it (the peer's Role)
 * @param seq_out  set to the seq field whenever the body is long enough to
 *                 hold one, even on failure, so callers can log it
 * @return 0 on success, -1 on failure (EBADMSG for a bad tag or short body,
 *         EPROTO for a wrong seq, EIO if hmac failed)
 */
int open_record(const SessionKeys& keys, Role dir, MsgType type,
                uint64_t expected_seq, const std::vector<uint8_t>& body,
                std::vector<uint8_t>& plaintext, uint64_t& seq_out);

/**
 * @brief a protected, ordered connection to one peer
 *
 * owns the stream and the keys, and keeps a separate seq for each
 * direction: send_seq_ for records this side sends, recv_seq_ for the next
 * record it will accept. both start at 0 and go up by one per record.
 *
 * a chat can move to a new connection (step 7, see net/mover.hpp) without
 * starting over: switch_stream() swaps in the new socket while keys and seqs
 * carry on. for a short while after a move the channel holds two sockets:
 * sends go out on the new one, while recv() finishes reading the old one
 * (until the peer half-closes it) before moving over, so records in flight
 * during the move are neither lost nor reordered.
 *
 * thread safety: send() may be called from any thread (it holds
 * send_mutex_, since e.g. the server sends INVITE from another user's
 * thread). recv() must only be called from one reader thread.
 * switch_stream() and shutdown() are safe alongside both.
 */
class Channel {
    public:
        /**
         * @param stream the connected socket; the channel takes ownership
         * @param keys   from derive_keys(); the channel takes ownership
         * @param role   this side's role, which sets the direction bytes
         */
        Channel(TcpStream stream, SessionKeys keys, Role role);

        Channel(const Channel&) = delete;
        Channel& operator=(const Channel&) = delete;

        /**
         * @brief seals @p plaintext under the next send seq and sends it
         * @return 0 on success, -1 on failure (errno from seal_record() or
         *         send_msg(), or EOVERFLOW). the seq is used up only on
         *         success.
         */
        int send(MsgType type, const std::vector<uint8_t>& plaintext);

        /**
         * @brief reads one record, checks it, and decrypts it into @p out
         *
         * a rejected record (EBADMSG or EPROTO) does not move recv_seq_, so
         * the caller can log it, drop it, and keep reading. after a move,
         * the end of the old connection is not reported: recv() just goes
         * on with the new one.
         *
         * @return 1 for an accepted record, 0 if the peer closed cleanly,
         *         -1 on failure (errno from recv_msg() or open_record())
         */
        int recv(Message& out);

        /**
         * @brief moves the channel onto @p fresh once a move has succeeded
         *
         * under the send lock: sends @p hello (if given) unprotected on
         * @p fresh, makes @p fresh the stream for all later records, and
         * half-closes the old one. the hello goes first so no record can
         * get ahead of it (the mover's RESUME2). bumps move_count().
         *
         * @return 0 on success, -1 on failure (errno from send_msg(); the
         *         channel then stays on the old stream)
         */
        int switch_stream(TcpStream fresh, const Message* hello = nullptr);

        /**
         * @brief claims the channel for one move
         *
         * fails if a move is already running here, or if the last move's
         * old connection is still being drained (moving again then would
         * strand records sent on the in-between connection).
         *
         * @return true if claimed; end_move() must follow
         */
        bool begin_move();

        /// @brief releases the claim from begin_move()
        void end_move() { moving_ = false; }

        /// @brief successful moves so far. both ends count in step, so it
        ///        serves as the per-move input to the moving-key hmacs
        uint64_t move_count() const;

        /// @brief the peer's IPv4 address (network order) on the current
        ///        connection
        in_addr_t peer_ip() const;

        /// @brief our own port on the current connection (host order), or
        ///        -1 if it can't be read; e.g. which port a rejected record
        ///        came in on (step 8)
        int local_port() const;

        /**
         * @brief shuts down every socket the channel holds, waking a reader
         *        blocked in recv(); for ending the chat
         * @return 0 on success, -1 if any shutdown failed (errno set)
         */
        int shutdown();

        /// @brief seq of the last record recv() read, accepted or not; for
        ///        log lines like "[freshness] rejected seq=3, expected 5"
        uint64_t last_recv_seq() const { return last_recv_seq_; }

        /// @brief the seq the next accepted record must carry
        uint64_t next_recv_seq() const { return recv_seq_; }

        /// @brief key for choosing move ports and tagging RESUME1/2
        const std::vector<uint8_t>& moving_key() const { return keys_.moving; }

        /**
         * @brief wipes the keys; later send()/recv() fail with ENOTCONN
         *
         * called by the reader thread once a chat is over, so the keys are
         * gone at a known point rather than whenever the last shared_ptr to
         * the channel happens to be dropped.
         */
        void wipe_keys();

    private:
        SessionKeys keys_;
        Role        role_;                  // our direction byte
        Role        peer_role_;             // the peer's direction byte

        // shared_ptr so recv() can keep reading the old stream while
        // switch_stream() replaces it
        mutable std::mutex streams_mutex_;  // guards the two below + count
        std::shared_ptr<TcpStream> send_stream_;    // where records go out
        std::shared_ptr<TcpStream> recv_stream_;    // being read; the old
                                                    // one until drained
        uint64_t    move_count_    = 0;
        std::atomic<bool> moving_{false};

        std::mutex  send_mutex_;            // guards send_seq_ and writes
        uint64_t    send_seq_      = 0;     // seq for our next record
        uint64_t    recv_seq_      = 0;     // seq we accept next
        uint64_t    last_recv_seq_ = 0;     // seq of the last record read
};

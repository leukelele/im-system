#include "net/channel.hpp"

#include "crypto/crypto.hpp"
#include "net/codec.hpp"

#include <gtest/gtest.h>

#include <cerrno>
#include <optional>
#include <stdexcept>
#include <string>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

namespace {

std::vector<uint8_t> bytes_of(const std::string& s) {
    return std::vector<uint8_t>(s.begin(), s.end());
}   // bytes_of

// same inputs every time, so two calls give two identical key sets (one for
// each end of a channel) without needing SessionKeys to be copyable
SessionKeys test_keys(uint8_t salt = 0) {
    SessionKeys keys;
    std::vector<uint8_t> shared(DH_VALUE_LEN, 0x42);
    std::vector<uint8_t> na(NONCE_LEN, 0x01), nb(NONCE_LEN, salt);
    if (derive_keys(shared, na, nb, {}, keys) != 0)
        throw std::runtime_error("derive_keys");
    return keys;
}   // test_keys

// same helper as test_message.cpp: both ends of one loopback connection
std::pair<TcpStream, TcpStream> connect_pair(int port) {
    TcpAccepter accepter(port);
    if (accepter.start() != 0)
        throw std::system_error(errno, std::generic_category(), "start");

    std::optional<TcpStream> client;
    std::thread client_thread([&]() {
        TcpConnector connector;
        client.emplace(connector.connect(port, "127.0.0.1"));
    });

    TcpStream server = accepter.accept();
    client_thread.join();
    return {std::move(server), std::move(*client)};
}   // connect_pair

} // namespace


/****************************************************************************
 * key derivation
 ****************************************************************************/

TEST(DeriveKeys, BothEndsGetTheSameKeys) {
    SessionKeys a = test_keys(), b = test_keys();
    EXPECT_EQ(a.enc, b.enc);
    EXPECT_EQ(a.integrity, b.integrity);
    EXPECT_EQ(a.moving, b.moving);
    EXPECT_EQ(a.enc.size(), HMAC_LEN);
}

// one main key must still give three unrelated keys
TEST(DeriveKeys, LabelsGiveDistinctKeys) {
    SessionKeys k = test_keys();
    EXPECT_NE(k.enc, k.integrity);
    EXPECT_NE(k.enc, k.moving);
    EXPECT_NE(k.integrity, k.moving);
}

// fresh nonces or a different session id must give fresh keys
TEST(DeriveKeys, NoncesAndSessionIdChangeKeys) {
    SessionKeys k1 = test_keys(0), k2 = test_keys(1);
    EXPECT_NE(k1.enc, k2.enc);

    std::vector<uint8_t> shared(DH_VALUE_LEN, 0x42), n(NONCE_LEN, 1);
    SessionKeys s1, s2;
    ASSERT_EQ(derive_keys(shared, n, n, std::vector<uint8_t>(SESSION_ID_LEN, 1), s1), 0);
    ASSERT_EQ(derive_keys(shared, n, n, std::vector<uint8_t>(SESSION_ID_LEN, 2), s2), 0);
    EXPECT_NE(s1.enc, s2.enc);
}

TEST(DeriveKeys, BadInputsRejected) {
    std::vector<uint8_t> shared(DH_VALUE_LEN, 1), n(NONCE_LEN, 1);
    SessionKeys k;
    errno = 0;
    EXPECT_EQ(derive_keys({}, n, n, {}, k), -1);
    EXPECT_EQ(errno, EINVAL);
    EXPECT_EQ(derive_keys(shared, std::vector<uint8_t>(NONCE_LEN - 1, 1), n, {}, k), -1);
    EXPECT_EQ(derive_keys(shared, n, n, std::vector<uint8_t>(3, 1), k), -1);
}

TEST(DeriveKeys, ClearWipesKeys) {
    SessionKeys k = test_keys();
    k.clear();
    EXPECT_TRUE(k.enc.empty() && k.integrity.empty() && k.moving.empty());
}


/****************************************************************************
 * seal / open (no sockets)
 ****************************************************************************/

class Record : public ::testing::Test {
    protected:
        SessionKeys keys_ = test_keys();
        std::vector<uint8_t> plain_ = bytes_of("hello bob, this is alice; meet at noon");
        std::vector<uint8_t> body_;
        std::vector<uint8_t> out_;
        uint64_t seq_ = 0;

        void SetUp() override {
            ASSERT_EQ(seal_record(keys_, Role::INITIATOR, MsgType::CHAT, 4, plain_, body_), 0);
        }

        int open(uint64_t expected = 4, Role dir = Role::INITIATOR,
                 MsgType type = MsgType::CHAT) {
            errno = 0;
            return open_record(keys_, dir, type, expected, body_, out_, seq_);
        }
};

TEST_F(Record, RoundTrip) {
    EXPECT_EQ(body_.size(), plain_.size() + RECORD_OVERHEAD);
    ASSERT_EQ(open(), 0);
    EXPECT_EQ(out_, plain_);
    EXPECT_EQ(seq_, 4u);
}

// the plaintext must not appear in the record body
TEST_F(Record, CiphertextHidesPlaintext) {
    std::vector<uint8_t> ct(body_.begin() + SEQ_LEN, body_.end() - TAG_LEN);
    EXPECT_NE(ct, plain_);
}

// the keystream depends on seq and direction, so the same text never
// encrypts the same way twice
TEST_F(Record, KeystreamVariesWithSeqAndDirection) {
    std::vector<uint8_t> other_seq, other_dir;
    ASSERT_EQ(seal_record(keys_, Role::INITIATOR, MsgType::CHAT, 5, plain_, other_seq), 0);
    ASSERT_EQ(seal_record(keys_, Role::RESPONDER, MsgType::CHAT, 4, plain_, other_dir), 0);

    auto ct = [](const std::vector<uint8_t>& b) {
        return std::vector<uint8_t>(b.begin() + SEQ_LEN, b.end() - TAG_LEN);
    };
    EXPECT_NE(ct(body_), ct(other_seq));
    EXPECT_NE(ct(body_), ct(other_dir));
}

TEST_F(Record, ModifiedCiphertextRejected) {
    body_[SEQ_LEN + 3] ^= 0x01;
    EXPECT_EQ(open(), -1);
    EXPECT_EQ(errno, EBADMSG);
}

TEST_F(Record, ModifiedTagRejected) {
    body_.back() ^= 0x80;
    EXPECT_EQ(open(), -1);
    EXPECT_EQ(errno, EBADMSG);
}

// rewriting seq to the expected value must not sneak a replay past the
// freshness check: seq is covered by the tag
TEST_F(Record, ModifiedSeqRejectedByTag) {
    body_[SEQ_LEN - 1] = 5;
    EXPECT_EQ(open(5), -1);
    EXPECT_EQ(errno, EBADMSG);
}

// the type byte travels outside the body but is still covered by the tag
TEST_F(Record, ChangedTypeRejected) {
    EXPECT_EQ(open(4, Role::INITIATOR, MsgType::END), -1);
    EXPECT_EQ(errno, EBADMSG);
}

// a record sent back to its own sender (reflection) must fail
TEST_F(Record, ReflectedRecordRejected) {
    EXPECT_EQ(open(4, Role::RESPONDER), -1);
    EXPECT_EQ(errno, EBADMSG);
}

TEST_F(Record, WrongKeyRejected) {
    SessionKeys other = test_keys(9);
    errno = 0;
    EXPECT_EQ(open_record(other, Role::INITIATOR, MsgType::CHAT, 4, body_, out_, seq_), -1);
    EXPECT_EQ(errno, EBADMSG);
}

// genuine record, wrong seq: replay (old) or skip (ahead)
TEST_F(Record, WrongSeqRejectedAfterTag) {
    EXPECT_EQ(open(5), -1);
    EXPECT_EQ(errno, EPROTO);
    EXPECT_EQ(seq_, 4u);   // still reported, for logging
    EXPECT_EQ(open(3), -1);
    EXPECT_EQ(errno, EPROTO);
}

TEST_F(Record, ShortBodyRejected) {
    body_.resize(RECORD_OVERHEAD - 1);
    EXPECT_EQ(open(), -1);
    EXPECT_EQ(errno, EBADMSG);
}

TEST(RecordSizes, EmptyAndLargePlaintexts) {
    SessionKeys k = test_keys();
    std::vector<uint8_t> body, out;
    uint64_t seq;

    ASSERT_EQ(seal_record(k, Role::RESPONDER, MsgType::LIST, 0, {}, body), 0);
    ASSERT_EQ(open_record(k, Role::RESPONDER, MsgType::LIST, 0, body, out, seq), 0);
    EXPECT_TRUE(out.empty());

    // many keystream blocks plus a partial last one
    std::vector<uint8_t> big(RECORD_MAX_PLAINTEXT);
    for (size_t i = 0; i < big.size(); ++i) big[i] = static_cast<uint8_t>(i * 7);
    ASSERT_EQ(seal_record(k, Role::RESPONDER, MsgType::CHAT, 1, big, body), 0);
    EXPECT_EQ(body.size(), MSG_MAX_BODY);
    ASSERT_EQ(open_record(k, Role::RESPONDER, MsgType::CHAT, 1, body, out, seq), 0);
    EXPECT_EQ(out, big);

    big.push_back(0);
    errno = 0;
    EXPECT_EQ(seal_record(k, Role::RESPONDER, MsgType::CHAT, 2, big, body), -1);
    EXPECT_EQ(errno, EMSGSIZE);
}


/****************************************************************************
 * channel over a real socket
 ****************************************************************************/

TEST(Channel, MessagesFlowBothWays) {
    auto [s, c] = connect_pair(50701);
    Channel server(std::move(s), test_keys(), Role::RESPONDER);
    Channel client(std::move(c), test_keys(), Role::INITIATOR);

    ASSERT_EQ(client.send(MsgType::LIST, {}), 0);
    ASSERT_EQ(client.send(MsgType::REQUEST, bytes_of("bob")), 0);
    ASSERT_EQ(server.send(MsgType::USERS, bytes_of("alice,bob")), 0);

    Message m;
    ASSERT_EQ(server.recv(m), 1);
    EXPECT_EQ(m.type, MsgType::LIST);
    EXPECT_TRUE(m.body.empty());
    ASSERT_EQ(server.recv(m), 1);
    EXPECT_EQ(m.type, MsgType::REQUEST);
    EXPECT_EQ(m.body, bytes_of("bob"));
    EXPECT_EQ(server.next_recv_seq(), 2u);

    ASSERT_EQ(client.recv(m), 1);
    EXPECT_EQ(m.type, MsgType::USERS);
    EXPECT_EQ(m.body, bytes_of("alice,bob"));
}

// an attacker on the wire replays record 0 and then sends a modified copy
// of record 1; both are dropped, and the real record 1 still gets through
TEST(Channel, ReplayAndModifyRejectedThenRecovers) {
    auto [s, attacker] = connect_pair(50702);
    Channel server(std::move(s), test_keys(), Role::RESPONDER);
    SessionKeys keys = test_keys();   // what the real client would hold

    std::vector<uint8_t> rec0, rec1;
    ASSERT_EQ(seal_record(keys, Role::INITIATOR, MsgType::CHAT, 0, bytes_of("hi"), rec0), 0);
    ASSERT_EQ(seal_record(keys, Role::INITIATOR, MsgType::CHAT, 1, bytes_of("bye"), rec1), 0);
    std::vector<uint8_t> forged = rec1;
    forged[SEQ_LEN] ^= 0x01;

    ASSERT_EQ(send_msg(attacker, MsgType::CHAT, rec0), 0);     // genuine
    ASSERT_EQ(send_msg(attacker, MsgType::CHAT, rec0), 0);     // replay
    ASSERT_EQ(send_msg(attacker, MsgType::CHAT, forged), 0);   // modified
    ASSERT_EQ(send_msg(attacker, MsgType::CHAT, rec1), 0);     // genuine

    Message m;
    ASSERT_EQ(server.recv(m), 1);
    EXPECT_EQ(m.body, bytes_of("hi"));

    errno = 0;
    EXPECT_EQ(server.recv(m), -1);
    EXPECT_EQ(errno, EPROTO);
    EXPECT_EQ(server.last_recv_seq(), 0u);
    EXPECT_EQ(server.next_recv_seq(), 1u);

    errno = 0;
    EXPECT_EQ(server.recv(m), -1);
    EXPECT_EQ(errno, EBADMSG);

    ASSERT_EQ(server.recv(m), 1);
    EXPECT_EQ(m.body, bytes_of("bye"));
}

TEST(Channel, CleanCloseReturnsZero) {
    auto [s, c] = connect_pair(50703);
    Channel server(std::move(s), test_keys(), Role::RESPONDER);
    { TcpStream gone = std::move(c); }   // client end closes here

    Message m;
    EXPECT_EQ(server.recv(m), 0);
}

TEST(Channel, WipedKeysStopTraffic) {
    auto [s, c] = connect_pair(50704);
    Channel client(std::move(c), test_keys(), Role::INITIATOR);
    client.wipe_keys();

    errno = 0;
    EXPECT_EQ(client.send(MsgType::CHAT, bytes_of("x")), -1);
    EXPECT_EQ(errno, ENOTCONN);
    Message m;
    EXPECT_EQ(client.recv(m), -1);
}

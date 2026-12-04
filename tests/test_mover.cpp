#include "net/mover.hpp"

#include "crypto/crypto.hpp"
#include "net/channel.hpp"
#include "net/codec.hpp"

#include <gtest/gtest.h>

#include <cerrno>
#include <optional>
#include <stdexcept>
#include <string>
#include <system_error>
#include <chrono>
#include <functional>
#include <thread>
#include <utility>
#include <vector>

namespace {

std::vector<uint8_t> bytes_of(const std::string& s) {
    return std::vector<uint8_t>(s.begin(), s.end());
}   // bytes_of

// same as test_channel.cpp: identical keys for both ends
SessionKeys test_keys() {
    SessionKeys keys;
    std::vector<uint8_t> shared(DH_VALUE_LEN, 0x42);
    std::vector<uint8_t> na(NONCE_LEN, 0x01), nb(NONCE_LEN, 0x02);
    if (derive_keys(shared, na, nb, {}, keys) != 0)
        throw std::runtime_error("derive_keys");
    return keys;
}   // test_keys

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

// ports used here (278xx) sit below linux's ephemeral range, so an
// unrelated outgoing connection can't already hold one

// the two ends of a chat: a is the mover, b the peer
struct ChatPair {
    Channel a;
    Channel b;

    explicit ChatPair(std::pair<TcpStream, TcpStream> streams)
        : a(std::move(streams.first), test_keys(), Role::RESPONDER),
          b(std::move(streams.second), test_keys(), Role::INITIATOR) {}
};

// b's reader: reads up to the MOVE and follows it; returns accept_move()'s
// result. CHATs read on the way are appended to `seen`
int follow_move(Channel& b, std::vector<std::string>& seen, int& new_port,
                int timeout_ms = MOVE_TIMEOUT_MS) {
    Message m;
    while (b.recv(m) == 1) {
        if (m.type == MsgType::MOVE)
            return accept_move(b, m.body, new_port, nullptr, timeout_ms);
        seen.emplace_back(m.body.begin(), m.body.end());
    }
    return -2;
}   // follow_move

std::string recv_text(Channel& ch) {
    Message m;
    if (ch.recv(m) != 1) return "<recv failed>";
    return std::string(m.body.begin(), m.body.end());
}   // recv_text

} // namespace


/****************************************************************************
 * port choice
 ****************************************************************************/

TEST(PickMovePort, DeterministicAndInRange) {
    SessionKeys k = test_keys();
    size_t i1, i2;
    ASSERT_EQ(pick_move_port(k.moving, 0, 5, i1), 0);
    ASSERT_EQ(pick_move_port(k.moving, 0, 5, i2), 0);
    EXPECT_EQ(i1, i2);
    EXPECT_LT(i1, 5u);

    // the move count feeds the hmac, so successive moves don't all start
    // at the same port
    bool differs = false;
    for (uint64_t n = 1; n < 16 && !differs; ++n) {
        ASSERT_EQ(pick_move_port(k.moving, n, 5, i2), 0);
        differs = i2 != i1;
    }
    EXPECT_TRUE(differs);

    errno = 0;
    EXPECT_EQ(pick_move_port(k.moving, 0, 0, i1), -1);
    EXPECT_EQ(errno, EINVAL);
}


/****************************************************************************
 * moving a chat over loopback
 ****************************************************************************/

// records on the old connection arrive before those on the new one, in both
// directions, and seqs simply carry on
TEST(MoveChat, MovesAndKeepsOrder) {
    ChatPair chat(connect_pair(27801));

    ASSERT_EQ(chat.a.send(MsgType::CHAT, bytes_of("a-old")), 0);
    ASSERT_EQ(chat.b.send(MsgType::CHAT, bytes_of("b-old")), 0);

    std::vector<std::string> seen;
    int b_port = 0, b_rc = 0;
    std::thread reader([&]() { b_rc = follow_move(chat.b, seen, b_port); });

    int a_port = 0;
    ASSERT_EQ(move_chat(chat.a, {27811, 27812}, a_port), 0);
    reader.join();
    ASSERT_EQ(b_rc, 0);
    EXPECT_EQ(a_port, b_port);
    EXPECT_EQ(seen, std::vector<std::string>{"a-old"});
    EXPECT_EQ(chat.a.move_count(), 1u);
    EXPECT_EQ(chat.b.move_count(), 1u);

    ASSERT_EQ(chat.a.send(MsgType::CHAT, bytes_of("a-new")), 0);
    ASSERT_EQ(chat.b.send(MsgType::CHAT, bytes_of("b-new")), 0);
    EXPECT_EQ(recv_text(chat.b), "a-new");
    EXPECT_EQ(recv_text(chat.a), "b-old");     // drained from the old one
    EXPECT_EQ(recv_text(chat.a), "b-new");
    EXPECT_EQ(chat.a.stream().get_peer_ip(), chat.b.stream().get_peer_ip());
    EXPECT_EQ(chat.b.next_recv_seq(), 3u);     // a-old, MOVE, a-new
}

// a second move uses the new count and still works
TEST(MoveChat, MovesTwice) {
    ChatPair chat(connect_pair(27802));
    std::vector<int> ports = {27821, 27822, 27823};

    for (int round = 1; round <= 2; ++round) {
        std::vector<std::string> seen;
        int b_port = 0, b_rc = 0;
        std::thread reader([&]() { b_rc = follow_move(chat.b, seen, b_port); });

        int a_port = 0;
        ASSERT_EQ(move_chat(chat.a, ports, a_port), 0);
        reader.join();
        ASSERT_EQ(b_rc, 0);

        // a has to read b's half-close of the old connection before it may
        // move again; a CHAT from b gets it there
        ASSERT_EQ(chat.b.send(MsgType::CHAT, bytes_of("hi")), 0);
        EXPECT_EQ(recv_text(chat.a), "hi");
        EXPECT_EQ(chat.a.move_count(), static_cast<uint64_t>(round));
    }
}

// someone else reaches the new port first with a forged RESUME1; it is
// dropped and the real partner still gets through
TEST(MoveChat, ForgedResumeDropped) {
    ChatPair chat(connect_pair(27803));
    std::vector<int> ports = {27831, 27832};
    size_t index;
    ASSERT_EQ(pick_move_port(chat.a.moving_key(), 0, ports.size(), index), 0);
    int target = ports[index];

    int b_port = 0, b_rc = 0;
    std::thread reader([&]() {
        Message m;
        if (chat.b.recv(m) != 1 || m.type != MsgType::MOVE) { b_rc = -2; return; }

        TcpConnector connector;
        TcpStream attacker = connector.connect(target, "127.0.0.1");
        std::vector<uint8_t> junk(NONCE_LEN + TAG_LEN, 0xAB);
        send_msg(attacker, MsgType::RESUME1, junk);

        b_rc = accept_move(chat.b, m.body, b_port);
    });

    int a_port = 0;
    ASSERT_EQ(move_chat(chat.a, ports, a_port), 0);
    reader.join();
    ASSERT_EQ(b_rc, 0);
    EXPECT_EQ(a_port, target);

    ASSERT_EQ(chat.a.send(MsgType::CHAT, bytes_of("still here")), 0);
    EXPECT_EQ(recv_text(chat.b), "still here");
}

// the first port is taken by someone else, so the mover falls to the next
TEST(MoveChat, BusyPortSkipped) {
    ChatPair chat(connect_pair(27804));
    std::vector<int> ports = {27841, 27842};
    size_t index;
    ASSERT_EQ(pick_move_port(chat.a.moving_key(), 0, ports.size(), index), 0);
    TcpAccepter squatter(ports[index]);
    ASSERT_EQ(squatter.start(), 0);

    std::vector<std::string> seen;
    int b_port = 0, b_rc = 0;
    std::thread reader([&]() { b_rc = follow_move(chat.b, seen, b_port); });

    int a_port = 0;
    ASSERT_EQ(move_chat(chat.a, ports, a_port), 0);
    reader.join();
    ASSERT_EQ(b_rc, 0);
    EXPECT_EQ(a_port, ports[1 - index]);
}

// the partner never answers: every port times out and the chat carries on
// over the old connection
TEST(MoveChat, NoAnswerStaysOnOldConnection) {
    ChatPair chat(connect_pair(27805));

    int a_port = 0;
    errno = 0;
    EXPECT_EQ(move_chat(chat.a, {27851, 27852}, a_port, nullptr, 200), -1);
    EXPECT_EQ(errno, EADDRNOTAVAIL);
    EXPECT_EQ(chat.a.move_count(), 0u);

    // b sees a MOVE for each port a could listen on, then normal chat
    ASSERT_EQ(chat.a.send(MsgType::CHAT, bytes_of("same socket")), 0);
    Message m;
    int moves = 0;
    while (chat.b.recv(m) == 1 && m.type == MsgType::MOVE) ++moves;
    EXPECT_GE(moves, 1);
    EXPECT_EQ(m.type, MsgType::CHAT);
    EXPECT_EQ(std::string(m.body.begin(), m.body.end()), "same socket");
}

// a MOVE pointing at a port nobody listens on: the peer stays put
TEST(AcceptMove, UnreachablePortStaysPut) {
    ChatPair chat(connect_pair(27806));
    std::vector<uint8_t> body;
    put_u16(body, 27861);

    int port = 0;
    EXPECT_EQ(accept_move(chat.b, body, port), -1);
    EXPECT_EQ(chat.b.move_count(), 0u);

    ASSERT_EQ(chat.a.send(MsgType::CHAT, bytes_of("ok")), 0);
    EXPECT_EQ(recv_text(chat.b), "ok");
}

TEST(AcceptMove, MalformedMoveRejected) {
    ChatPair chat(connect_pair(27807));
    int port = 0;
    errno = 0;
    EXPECT_EQ(accept_move(chat.b, {0x01}, port), -1);
    EXPECT_EQ(errno, EBADMSG);
}

// one move at a time per channel
TEST(MoveChat, OverlappingMoveRefused) {
    ChatPair chat(connect_pair(27808));
    ASSERT_TRUE(chat.a.begin_move());

    int port = 0;
    errno = 0;
    EXPECT_EQ(move_chat(chat.a, {27881}, port), -1);
    EXPECT_EQ(errno, EBUSY);
    chat.a.end_move();
}

// like the client: both ends have a reader running the whole time, and the
// two sides take turns moving
TEST(MoveChat, AlternatingMoversWithLiveReaders) {
    ChatPair chat(connect_pair(27809));
    std::vector<std::string> got_a, got_b;

    auto reader = [](Channel& ch, std::vector<std::string>& got) {
        Message m;
        while (ch.recv(m) == 1) {
            if (m.type == MsgType::MOVE) {
                int port;
                accept_move(ch, m.body, port);
            } else {
                got.emplace_back(m.body.begin(), m.body.end());
                if (got.back() == "bye") return;
            }
        }
    };
    std::thread ra(reader, std::ref(chat.a), std::ref(got_a));
    std::thread rb(reader, std::ref(chat.b), std::ref(got_b));

    int port;
    EXPECT_EQ(move_chat(chat.a, {27891, 27892}, port), 0);
    ASSERT_EQ(chat.a.send(MsgType::CHAT, bytes_of("a1")), 0);
    ASSERT_EQ(chat.b.send(MsgType::CHAT, bytes_of("b1")), 0);
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    EXPECT_EQ(move_chat(chat.b, {27893, 27894}, port), 0);
    ASSERT_EQ(chat.a.send(MsgType::CHAT, bytes_of("a2")), 0);
    ASSERT_EQ(chat.b.send(MsgType::CHAT, bytes_of("b2")), 0);
    ASSERT_EQ(chat.a.send(MsgType::CHAT, bytes_of("bye")), 0);
    ASSERT_EQ(chat.b.send(MsgType::CHAT, bytes_of("bye")), 0);
    ra.join();
    rb.join();
    EXPECT_EQ(got_a, (std::vector<std::string>{"b1", "b2", "bye"}));
    EXPECT_EQ(got_b, (std::vector<std::string>{"a1", "a2", "bye"}));
}

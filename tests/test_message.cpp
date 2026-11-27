#include "net/message.hpp"

#include <gtest/gtest.h>

#include <arpa/inet.h>
#include <cerrno>
#include <cstring>
#include <optional>
#include <random>
#include <thread>
#include <utility>
#include <vector>

namespace {

// connects a client to a fresh accepter on `port` and hands back both ends
// as (server side, client side). the accepter itself is only needed until
// the connection exists, so it is closed when this returns.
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
}

// fills `body` with pseudo-random bytes, seeded so a failing run can be
// reproduced exactly
std::vector<uint8_t> random_body(size_t len, unsigned seed) {
    std::mt19937 rng(seed);
    std::uniform_int_distribution<int> dist(0, 255);
    std::vector<uint8_t> body(len);
    for (uint8_t& b : body) b = static_cast<uint8_t>(dist(rng));
    return body;
}

// builds a raw 5-byte header by hand, bypassing send_msg(), so tests can
// put values on the wire that send_msg() itself would never produce
std::vector<char> raw_header(uint32_t len, uint8_t type) {
    std::vector<char> header(MSG_HEADER_LEN);
    uint32_t net_len = htonl(len);
    memcpy(header.data(), &net_len, sizeof(net_len));
    header[sizeof(net_len)] = static_cast<char>(type);
    return header;
}

} // namespace

// basic round trip: the type and every body byte arrive unchanged
TEST(Message, RoundTripPreservesTypeAndBody) {
    auto [server, client] = connect_pair(50601);
    std::vector<uint8_t> sent = random_body(100, /*seed=*/1);

    ASSERT_EQ(send_msg(client, MsgType::CHAT, sent), 0);

    Message received;
    ASSERT_EQ(recv_msg(server, received), 1);
    EXPECT_EQ(received.type, MsgType::CHAT);
    EXPECT_EQ(received.body, sent);
}

// the bytes on the wire must match the documented layout exactly:
// big-endian length, then the type byte, then the body
TEST(Message, WireFormatIsLengthTypeBody) {
    auto [server, client] = connect_pair(50602);

    ASSERT_EQ(send_msg(client, MsgType::CHAT, {'h', 'i'}), 0);

    char raw[MSG_HEADER_LEN + 2];
    ASSERT_EQ(server.recv_all(raw, sizeof(raw)),
              static_cast<ssize_t>(sizeof(raw)));

    const unsigned char expected[] = {
        0, 0, 0, 2,                                 // length 2, big-endian
        static_cast<unsigned char>(MsgType::CHAT),  // type
        'h', 'i'                                    // body
    };
    EXPECT_EQ(memcmp(raw, expected, sizeof(expected)), 0);
}

// messages like LIST and END carry no body; an empty body must not be
// mistaken for a clean close
TEST(Message, EmptyBodyRoundTrips) {
    auto [server, client] = connect_pair(50603);

    ASSERT_EQ(send_msg(client, MsgType::LIST, {}), 0);

    Message received;
    ASSERT_EQ(recv_msg(server, received), 1);
    EXPECT_EQ(received.type, MsgType::LIST);
    EXPECT_TRUE(received.body.empty());
}

// several messages sent back to back must come out as separate messages,
// which is the whole point of framing a byte stream
TEST(Message, BackToBackMessagesKeepBoundaries) {
    auto [server, client] = connect_pair(50604);
    std::vector<uint8_t> first  = random_body(10, /*seed=*/2);
    std::vector<uint8_t> second = random_body(300, /*seed=*/3);

    ASSERT_EQ(send_msg(client, MsgType::INVITE, first), 0);
    ASSERT_EQ(send_msg(client, MsgType::END, {}), 0);
    ASSERT_EQ(send_msg(client, MsgType::CHAT, second), 0);

    Message received;
    ASSERT_EQ(recv_msg(server, received), 1);
    EXPECT_EQ(received.type, MsgType::INVITE);
    EXPECT_EQ(received.body, first);

    ASSERT_EQ(recv_msg(server, received), 1);
    EXPECT_EQ(received.type, MsgType::END);
    EXPECT_TRUE(received.body.empty());

    ASSERT_EQ(recv_msg(server, received), 1);
    EXPECT_EQ(received.type, MsgType::CHAT);
    EXPECT_EQ(received.body, second);
}

// a body exactly at the cap is still allowed. sent from its own thread since
// 64 KiB may not fit in the socket buffer before the receiver starts reading
TEST(Message, BodyAtCapRoundTrips) {
    auto [server, client] = connect_pair(50605);
    std::vector<uint8_t> sent = random_body(MSG_MAX_BODY, /*seed=*/4);

    int send_status = -2;
    std::thread sender([&]() {
        send_status = send_msg(client, MsgType::CHAT, sent);
    });

    Message received;
    int recv_status = recv_msg(server, received);
    sender.join();

    ASSERT_EQ(send_status, 0);
    ASSERT_EQ(recv_status, 1);
    EXPECT_EQ(received.body, sent);
}

// send_msg() refuses a body over the cap instead of sending it
TEST(Message, SendRejectsBodyOverCap) {
    auto [server, client] = connect_pair(50606);
    std::vector<uint8_t> too_big(MSG_MAX_BODY + 1);

    errno = 0;
    EXPECT_EQ(send_msg(client, MsgType::CHAT, too_big), -1);
    EXPECT_EQ(errno, EMSGSIZE);
}

// a forged length over the cap is rejected before anything is allocated
TEST(Message, RecvRejectsLengthOverCap) {
    auto [server, client] = connect_pair(50607);
    std::vector<char> header = raw_header(MSG_MAX_BODY + 1,
                                          static_cast<uint8_t>(MsgType::CHAT));
    ASSERT_EQ(client.send_all(header.data(), header.size()),
              static_cast<ssize_t>(header.size()));

    Message received;
    errno = 0;
    EXPECT_EQ(recv_msg(server, received), -1);
    EXPECT_EQ(errno, EMSGSIZE);
}

// a type byte that names no MsgType is rejected. 0 is checked on purpose:
// numbering starts at 1 so a zeroed byte is never valid
TEST(Message, RecvRejectsUnknownType) {
    for (uint8_t bad_type : {static_cast<uint8_t>(0),
                             static_cast<uint8_t>(99)}) {
        auto [server, client] = connect_pair(bad_type == 0 ? 50608 : 50609);
        std::vector<char> header = raw_header(0, bad_type);
        ASSERT_EQ(client.send_all(header.data(), header.size()),
                  static_cast<ssize_t>(header.size()));

        Message received;
        errno = 0;
        EXPECT_EQ(recv_msg(server, received), -1) << "type " << int(bad_type);
        EXPECT_EQ(errno, EBADMSG) << "type " << int(bad_type);
    }
}

// a peer that closes between messages is a clean disconnect (0), not an
// error, so the server can tell "user left" apart from "something broke"
TEST(Message, RecvReturnsZeroOnCleanClose) {
    auto [server, client] = connect_pair(50610);
    { TcpStream closing = std::move(client); }   // closes the client side

    Message received;
    EXPECT_EQ(recv_msg(server, received), 0);
}

// a peer that closes after the header but before the full body is an error:
// the message can never be completed
TEST(Message, RecvFailsOnCloseMidBody) {
    auto [server, client] = connect_pair(50611);
    std::vector<char> header = raw_header(10,
                                          static_cast<uint8_t>(MsgType::CHAT));
    ASSERT_EQ(client.send_all(header.data(), header.size()),
              static_cast<ssize_t>(header.size()));
    ASSERT_EQ(client.send_all("abc", 3), 3);    // only 3 of the 10 bytes
    { TcpStream closing = std::move(client); }

    Message received;
    EXPECT_EQ(recv_msg(server, received), -1);
}

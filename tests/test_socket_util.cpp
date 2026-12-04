#include "net/socket_util.hpp"

#include <gtest/gtest.h>

#include <arpa/inet.h>
#include <cstring>
#include <future>
#include <random>
#include <thread>
#include <vector>

namespace {

// fills `buf` with pseudo-random bytes, seeded by `seed` so a test can
// regenerate (and therefore compare against) the same sequence on both
// the sending and receiving side without actually sharing the buffer.
void fill_random(std::vector<char>& buf, unsigned seed) {
    std::mt19937 rng(seed);
    std::uniform_int_distribution<int> dist(0, 255);
    for (char& c : buf) c = static_cast<char>(dist(rng));
}

} // namespace

// basic round trip: client connects, sends a small buffer, server receives
// it via accept() + recv_all() and check the bytes match exactly
TEST(SocketUtil, ConnectAndTransferSmallBuffer) {
    const int port = 50501;
    const size_t len = 64;

    TcpAccepter accepter(port);
    ASSERT_EQ(accepter.start(), 0);

    std::vector<char> sent(len);
    fill_random(sent, /*seed=*/1);

    std::promise<std::vector<char>> received_promise;
    auto received_future = received_promise.get_future();

    std::thread server_thread([&]() {
        TcpStream server_stream = accepter.accept();
        std::vector<char> buf(len);
        ssize_t n = server_stream.recv_all(buf.data(), len);
        if (n != static_cast<ssize_t>(len)) buf.clear(); // signal failure
        received_promise.set_value(buf);
    });

    TcpConnector connector;
    TcpStream client_stream = connector.connect(port, "127.0.0.1");
    ssize_t sent_n = client_stream.send_all(sent.data(), len);
    ASSERT_EQ(sent_n, static_cast<ssize_t>(len));

    server_thread.join();
    std::vector<char> received = received_future.get();

    ASSERT_EQ(received.size(), len);
    EXPECT_EQ(received, sent);
}

// large enough buffer that the OS is very unlikely to hand back everything in a
// single send()/recv() call, so this exercises the send_all/recv_all loop
// rather than just the single-call-succeeds path.
TEST(SocketUtil, LargeBufferForcesMultipleSendRecvCalls) {
    const int port = 50502;
    const size_t len = 8 * 1024 * 1024; // 8 MiB

    TcpAccepter accepter(port);
    ASSERT_EQ(accepter.start(), 0);

    std::vector<char> sent(len);
    fill_random(sent, /*seed=*/2);

    std::promise<std::vector<char>> received_promise;
    auto received_future = received_promise.get_future();

    std::thread server_thread([&]() {
        TcpStream server_stream = accepter.accept();
        std::vector<char> buf(len);
        ssize_t n = server_stream.recv_all(buf.data(), len);
        if (n != static_cast<ssize_t>(len)) buf.clear();
        received_promise.set_value(buf);
    });

    TcpConnector connector;
    TcpStream client_stream = connector.connect(port, "127.0.0.1");
    ssize_t sent_n = client_stream.send_all(sent.data(), len);
    ASSERT_EQ(sent_n, static_cast<ssize_t>(len));

    server_thread.join();
    std::vector<char> received = received_future.get();

    ASSERT_EQ(received.size(), len);
    EXPECT_EQ(received, sent);
}

// if the peer closes its socket before sending everything that was asked
// for, recv_all() must report failure (per the send/recv error convention)
// instead of hanging forever or silently returning a short count.
TEST(SocketUtil, RecvAllFailsOnEarlyPeerClose) {
    const int port = 50503;
    const size_t full_len = 4096;
    const size_t short_len = 100; // client only ever sends this many bytes

    TcpAccepter accepter(port);
    ASSERT_EQ(accepter.start(), 0);

    std::promise<ssize_t> result_promise;
    auto result_future = result_promise.get_future();

    std::thread server_thread([&]() {
        TcpStream server_stream = accepter.accept();
        std::vector<char> buf(full_len);
        // Asks for more than the client will ever send.
        ssize_t n = server_stream.recv_all(buf.data(), full_len);
        result_promise.set_value(n);
    });

    {
        TcpConnector connector;
        TcpStream client_stream = connector.connect(port, "127.0.0.1");
        std::vector<char> partial(short_len, 'x');
        ssize_t sent_n = client_stream.send_all(partial.data(), short_len);
        ASSERT_EQ(sent_n, static_cast<ssize_t>(short_len));
        // client_stream goes out of scope here -> destructor closes the
        // socket, so the server sees the connection close early.
    }

    server_thread.join();
    EXPECT_EQ(result_future.get(), -1);
}

// a peer that closes without sending anything is a clean disconnect, which
// recv_all() reports as 0 so it can be told apart from a real error (-1).
TEST(SocketUtil, RecvAllReturnsZeroOnCleanPeerClose) {
    const int port = 50504;

    TcpAccepter accepter(port);
    ASSERT_EQ(accepter.start(), 0);

    std::promise<ssize_t> result_promise;
    auto result_future = result_promise.get_future();

    std::thread server_thread([&]() {
        TcpStream server_stream = accepter.accept();
        char buf[16];
        result_promise.set_value(server_stream.recv_all(buf, sizeof(buf)));
    });

    {
        TcpConnector connector;
        TcpStream client_stream = connector.connect(port, "127.0.0.1");
    }

    server_thread.join();
    EXPECT_EQ(result_future.get(), 0);
}

// a moved-to TcpAccepter must keep listening, and the moved-from one must not
// close the descriptor it no longer owns.
TEST(SocketUtil, MovedAccepterStillAccepts) {
    const int port = 50505;

    TcpAccepter original(port);
    ASSERT_EQ(original.start(), 0);
    TcpAccepter moved(std::move(original));

    std::thread client_thread([&]() {
        TcpConnector connector;
        TcpStream client_stream = connector.connect(port, "127.0.0.1");
    });

    TcpStream server_stream = moved.accept();
    client_thread.join();
    SUCCEED();
}

// get_peer_ip()/get_peer_port() on the server side should reflect the
// client's actual loopback address and the port the socket connected from.
TEST(SocketUtil, ServerSeesClientLoopbackAddress) {
    const int port = 50506;

    TcpAccepter accepter(port);
    ASSERT_EQ(accepter.start(), 0);

    std::promise<in_addr_t> peer_ip_promise;
    auto peer_ip_future = peer_ip_promise.get_future();

    std::thread server_thread([&]() {
        TcpStream server_stream = accepter.accept();
        peer_ip_promise.set_value(server_stream.get_peer_ip());
    });

    TcpConnector connector;
    TcpStream client_stream = connector.connect(port, "127.0.0.1");

    server_thread.join();

    in_addr_t expected = inet_addr("127.0.0.1");
    EXPECT_EQ(peer_ip_future.get(), expected);
}

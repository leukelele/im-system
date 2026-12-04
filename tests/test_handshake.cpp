#include "net/handshake.hpp"

#include "crypto/crypto.hpp"
#include "net/codec.hpp"

#include <gtest/gtest.h>

#include <openssl/pem.h>
#include <openssl/rsa.h>

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <optional>
#include <string>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

namespace {

// both ends of one loopback connection, as (server side, client side)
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

void quiet(const std::string&) {}

const LogFn no_log = quiet;

} // namespace


/****************************************************************************
 * pure helpers
 ****************************************************************************/

TEST(Handshake, NameRules) {
    EXPECT_TRUE(name_ok("alice"));
    EXPECT_TRUE(name_ok("bob_2-x"));
    EXPECT_FALSE(name_ok(""));
    EXPECT_FALSE(name_ok("../etc/passwd"));   // would escape the key folder
    EXPECT_FALSE(name_ok("a b"));
    EXPECT_FALSE(name_ok(std::string(NAME_MAX_LEN + 1, 'a')));
}

// every field must change the transcript, or a signature over it wouldn't
// pin that field down
TEST(Handshake, TranscriptsCoverEveryField) {
    std::vector<uint8_t> d1(DH_VALUE_LEN, 1), d2(DH_VALUE_LEN, 2);
    std::vector<uint8_t> n1(NONCE_LEN, 1), n2(NONCE_LEN, 2);
    std::vector<uint8_t> s1(SESSION_ID_LEN, 1), s2(SESSION_ID_LEN, 2);

    auto base = chat_transcript(s1, "alice", "bob", d1, d2, n1, n2);
    EXPECT_NE(base, chat_transcript(s2, "alice", "bob", d1, d2, n1, n2));
    EXPECT_NE(base, chat_transcript(s1, "bob", "alice", d1, d2, n1, n2));
    EXPECT_NE(base, chat_transcript(s1, "alice", "bob", d2, d1, n1, n2));
    EXPECT_NE(base, chat_transcript(s1, "alice", "bob", d1, d2, n2, n1));

    // the two labels keep a login signature from passing as a chat one
    auto a = auth_transcript("alice", d1, d2, n1, n2);
    EXPECT_EQ(std::string(a.begin(), a.begin() + 4), "auth");
    EXPECT_EQ(std::string(base.begin(), base.begin() + 4), "chat");
}


/****************************************************************************
 * full handshakes over loopback, with real key files
 ****************************************************************************/

// writes alice's and bob's keys into a temp folder the way gen_keys.sh lays
// them out; "mallory" has a private key but no public key on file
class Handshakes : public ::testing::Test {
    protected:
        static void SetUpTestSuite() {
            dir_ = ::testing::TempDir() + "im_hs_keys";
            std::string mk = "mkdir -p " + dir_;
            ASSERT_EQ(std::system(mk.c_str()), 0);
            for (auto* who : {&alice_, &bob_, &mallory_}) who->reset(EVP_RSA_gen(2048));
            write_pub("alice", alice_.get());
            write_pub("bob", bob_.get());
        }

        static void write_pub(const std::string& name, EVP_PKEY* key) {
            FILE* f = fopen(public_key_path(dir_, name).c_str(), "w");
            ASSERT_NE(f, nullptr);
            PEM_write_PUBKEY(f, key);
            fclose(f);
        }

        static std::string dir_;
        static PkeyPtr alice_, bob_, mallory_;
};
std::string Handshakes::dir_;
PkeyPtr Handshakes::alice_, Handshakes::bob_, Handshakes::mallory_;

TEST_F(Handshakes, LoginGivesMatchingKeys) {
    auto [s, c] = connect_pair(50801);
    SessionKeys ck, sk;
    int client_rc = -1;
    std::thread t([&, &c = c]() { client_rc = login_client(c, "alice", alice_.get(), ck, no_log); });

    std::string name;
    int server_rc = login_server(s, dir_, [](const std::string&) { return true; },
                                 name, sk, no_log);
    t.join();

    ASSERT_EQ(server_rc, 0);
    ASSERT_EQ(client_rc, 0);
    EXPECT_EQ(name, "alice");
    EXPECT_EQ(ck.enc, sk.enc);
    EXPECT_EQ(ck.integrity, sk.integrity);
}

// mallory claims to be alice but signs with the wrong private key
TEST_F(Handshakes, LoginWithWrongKeyRejected) {
    auto [s, c] = connect_pair(50802);
    SessionKeys ck, sk;
    std::thread t([&, &c = c]() { login_client(c, "alice", mallory_.get(), ck, no_log); });

    std::string name;
    errno = 0;
    EXPECT_EQ(login_server(s, dir_, [](const std::string&) { return true; },
                           name, sk, no_log), -1);
    EXPECT_EQ(errno, EBADMSG);
    t.join();
}

TEST_F(Handshakes, LoginUnknownUserRejected) {
    auto [s, c] = connect_pair(50803);
    SessionKeys ck, sk;
    std::thread t([&, &c = c]() { login_client(c, "mallory", mallory_.get(), ck, no_log); });

    std::string name;
    errno = 0;
    EXPECT_EQ(login_server(s, dir_, [](const std::string&) { return true; },
                           name, sk, no_log), -1);
    EXPECT_EQ(errno, EACCES);
    s.shutdown();
    t.join();
}

TEST_F(Handshakes, LoginNameInUseRejected) {
    auto [s, c] = connect_pair(50804);
    SessionKeys ck, sk;
    std::thread t([&, &c = c]() { login_client(c, "alice", alice_.get(), ck, no_log); });

    std::string name;
    errno = 0;
    EXPECT_EQ(login_server(s, dir_, [](const std::string&) { return false; },
                           name, sk, no_log), -1);
    EXPECT_EQ(errno, EEXIST);
    s.shutdown();
    t.join();
}

// a hand-built LOGIN1 with dh value 1 must be refused before any reply
TEST_F(Handshakes, LoginBadDhValueRejected) {
    auto [s, c] = connect_pair(50805);
    std::vector<uint8_t> body, one(DH_VALUE_LEN, 0);
    one.back() = 1;
    put_str(body, "alice");
    put_bytes(body, one);
    put_bytes(body, std::vector<uint8_t>(NONCE_LEN, 0));
    ASSERT_EQ(send_msg(c, MsgType::LOGIN1, body), 0);

    std::string name;
    SessionKeys sk;
    errno = 0;
    EXPECT_EQ(login_server(s, dir_, [](const std::string&) { return true; },
                           name, sk, no_log), -1);
    EXPECT_EQ(errno, EINVAL);
}

TEST_F(Handshakes, DirectGivesMatchingKeys) {
    auto [b_side, a_side] = connect_pair(50806);
    std::vector<uint8_t> sid(SESSION_ID_LEN, 7);
    SessionKeys ak, bk;
    int a_rc = -1;
    std::thread a([&, &a_side = a_side]() {
        a_rc = direct_initiate(a_side, sid, "alice", "bob", alice_.get(), dir_, ak, no_log);
    });

    std::vector<uint8_t> got_sid;
    std::string got_peer;
    auto matches = [&](const std::vector<uint8_t>& s, const std::string& n) {
        return s == sid && n == "alice";
    };
    int b_rc = direct_respond(b_side, "bob", bob_.get(), dir_, matches,
                              got_sid, got_peer, bk, no_log);
    a.join();

    ASSERT_EQ(a_rc, 0);
    ASSERT_EQ(b_rc, 0);
    EXPECT_EQ(got_sid, sid);
    EXPECT_EQ(got_peer, "alice");
    EXPECT_EQ(ak.enc, bk.enc);
    EXPECT_EQ(ak.moving, bk.moving);
}

// B drops a DIRECT1 whose session id it wasn't invited to
TEST_F(Handshakes, DirectWithoutInviteDropped) {
    auto [b_side, a_side] = connect_pair(50807);
    std::vector<uint8_t> sid(SESSION_ID_LEN, 7);
    SessionKeys ak, bk;
    std::thread a([&, &a_side = a_side]() {
        direct_initiate(a_side, sid, "alice", "bob", alice_.get(), dir_, ak, no_log);
    });

    std::vector<uint8_t> got_sid;
    std::string got_peer;
    errno = 0;
    EXPECT_EQ(direct_respond(b_side, "bob", bob_.get(), dir_,
                             [](const std::vector<uint8_t>&, const std::string&) { return false; },
                             got_sid, got_peer, bk, no_log), -1);
    EXPECT_EQ(errno, EPERM);
    b_side.shutdown();
    a.join();
}

// someone answering as "bob" without bob's key is caught by A
TEST_F(Handshakes, DirectImpostorRejectedByA) {
    auto [b_side, a_side] = connect_pair(50808);
    std::vector<uint8_t> sid(SESSION_ID_LEN, 7);
    SessionKeys ak, bk;
    int a_rc = 0, a_errno = 0;
    std::thread a([&, &a_side = a_side]() {
        a_rc = direct_initiate(a_side, sid, "alice", "bob", alice_.get(), dir_, ak, no_log);
        a_errno = errno;
    });

    std::vector<uint8_t> got_sid;
    std::string got_peer;
    direct_respond(b_side, "bob", mallory_.get(), dir_,
                   [](const std::vector<uint8_t>&, const std::string&) { return true; },
                   got_sid, got_peer, bk, no_log);
    b_side.shutdown();
    a.join();

    EXPECT_EQ(a_rc, -1);
    EXPECT_EQ(a_errno, EBADMSG);
}

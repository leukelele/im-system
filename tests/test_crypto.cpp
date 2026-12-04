#include "crypto/crypto.hpp"
#include "net/codec.hpp"   // NONCE_LEN

#include <gtest/gtest.h>

#include <openssl/pem.h>
#include <openssl/rsa.h>

#include <cerrno>
#include <cstdio>
#include <string>
#include <vector>

namespace {

std::vector<uint8_t> bytes_of(const std::string& s) {
    return std::vector<uint8_t>(s.begin(), s.end());
}   // bytes_of

std::vector<uint8_t> from_hex(const std::string& hex) {
    std::vector<uint8_t> out;
    for (size_t i = 0; i + 1 < hex.size(); i += 2) {
        out.push_back(static_cast<uint8_t>(std::stoi(hex.substr(i, 2), nullptr, 16)));
    }
    return out;
}   // from_hex

// big-endian, DH_VALUE_LEN wide, holding the small number `n`
std::vector<uint8_t> dh_small(uint8_t n) {
    std::vector<uint8_t> v(DH_VALUE_LEN, 0);
    v.back() = n;
    return v;
}   // dh_small

// p (or p - delta) as DH_VALUE_LEN bytes
std::vector<uint8_t> dh_prime_minus(unsigned long delta) {
    BIGNUM* p = BN_get_rfc3526_prime_2048(nullptr);
    BN_sub_word(p, delta);
    std::vector<uint8_t> v(DH_VALUE_LEN);
    BN_bn2binpad(p, v.data(), DH_VALUE_LEN);
    BN_free(p);
    return v;
}   // dh_prime_minus

} // namespace


/****************************************************************************
 * random bytes
 ****************************************************************************/

TEST(Random, GivesRequestedLength) {
    EXPECT_EQ(random_bytes(0).size(), 0u);
    EXPECT_EQ(random_bytes(NONCE_LEN).size(), NONCE_LEN);
    EXPECT_EQ(random_bytes(13).size(), 13u);   // not a multiple of 8
}

// two nonces in a row must differ, or freshness checks mean nothing
TEST(Random, ConsecutiveCallsDiffer) {
    EXPECT_NE(random_bytes(16), random_bytes(16));
}

TEST(Random, SameSeedSameOutput) {
    seed_random(42);
    auto a = random_bytes(32);
    seed_random(42);
    auto b = random_bytes(32);
    EXPECT_EQ(a, b);
}


/****************************************************************************
 * hmac
 ****************************************************************************/

// rfc 4231 test case 2
TEST(Hmac, MatchesRfc4231) {
    std::vector<uint8_t> mac;
    ASSERT_EQ(hmac_sha256(bytes_of("Jefe"),
                          bytes_of("what do ya want for nothing?"), mac), 0);
    EXPECT_EQ(mac, from_hex("5bdcc146bf60754e6a042426089575c7"
                            "5a003f089d2739839dec58b964ec3843"));
}

TEST(Hmac, EmptyKeyAndDataWork) {
    std::vector<uint8_t> mac;
    ASSERT_EQ(hmac_sha256({}, {}, mac), 0);
    EXPECT_EQ(mac.size(), HMAC_LEN);
}

TEST(Hmac, MacEqual) {
    std::vector<uint8_t> a(HMAC_LEN, 7), b(HMAC_LEN, 7);
    EXPECT_TRUE(mac_equal(a, b));
    b.back() ^= 1;
    EXPECT_FALSE(mac_equal(a, b));
    EXPECT_FALSE(mac_equal(a, std::vector<uint8_t>(HMAC_LEN - 1, 7)));
}

TEST(Hmac, SecureClearEmpties) {
    std::vector<uint8_t> key(32, 0xAA);
    secure_clear(key);
    EXPECT_TRUE(key.empty());
}


/****************************************************************************
 * rsa
 ****************************************************************************/

// key generation is slow, so make one pair (plus a second public key for
// the "wrong signer" test) and share it across the suite
class Rsa : public ::testing::Test {
    protected:
        static void SetUpTestSuite() {
            priv_.reset(EVP_RSA_gen(2048));
            other_.reset(EVP_RSA_gen(2048));
            ASSERT_TRUE(priv_ && other_);
        }
        static void TearDownTestSuite() {
            priv_.reset();
            other_.reset();
        }
        static PkeyPtr priv_;
        static PkeyPtr other_;
};
PkeyPtr Rsa::priv_;
PkeyPtr Rsa::other_;

TEST_F(Rsa, SignThenVerify) {
    auto data = bytes_of("auth alice ...");
    std::vector<uint8_t> sig;
    ASSERT_EQ(rsa_sign(priv_.get(), data, sig), 0);
    EXPECT_EQ(sig.size(), 256u);   // 2048-bit modulus
    EXPECT_EQ(rsa_verify(priv_.get(), data, sig), 0);
}

TEST_F(Rsa, ModifiedDataRejected) {
    auto data = bytes_of("auth alice ...");
    std::vector<uint8_t> sig;
    ASSERT_EQ(rsa_sign(priv_.get(), data, sig), 0);

    data[0] ^= 1;
    errno = 0;
    EXPECT_EQ(rsa_verify(priv_.get(), data, sig), -1);
    EXPECT_EQ(errno, EBADMSG);
}

TEST_F(Rsa, ModifiedSignatureRejected) {
    auto data = bytes_of("chat ...");
    std::vector<uint8_t> sig;
    ASSERT_EQ(rsa_sign(priv_.get(), data, sig), 0);

    sig[10] ^= 1;
    EXPECT_EQ(rsa_verify(priv_.get(), data, sig), -1);
    sig.pop_back();   // wrong length too
    EXPECT_EQ(rsa_verify(priv_.get(), data, sig), -1);
    EXPECT_EQ(rsa_verify(priv_.get(), data, {}), -1);
}

TEST_F(Rsa, WrongSignerRejected) {
    auto data = bytes_of("auth bob ...");
    std::vector<uint8_t> sig;
    ASSERT_EQ(rsa_sign(other_.get(), data, sig), 0);
    EXPECT_EQ(rsa_verify(priv_.get(), data, sig), -1);
}

TEST_F(Rsa, NullKeyRejected) {
    std::vector<uint8_t> sig;
    errno = 0;
    EXPECT_EQ(rsa_sign(nullptr, {}, sig), -1);
    EXPECT_EQ(errno, EINVAL);
}

// write the pair out as pem (same format `openssl genpkey` / `pkey -pubout`
// produce), load both files back, and check they still work together
TEST_F(Rsa, PemFilesRoundTrip) {
    std::string priv_path = ::testing::TempDir() + "im_test_priv.pem";
    std::string pub_path  = ::testing::TempDir() + "im_test_pub.pem";

    FILE* f = fopen(priv_path.c_str(), "w");
    ASSERT_NE(f, nullptr);
    ASSERT_EQ(PEM_write_PrivateKey(f, priv_.get(), nullptr, nullptr, 0, nullptr, nullptr), 1);
    fclose(f);
    f = fopen(pub_path.c_str(), "w");
    ASSERT_NE(f, nullptr);
    ASSERT_EQ(PEM_write_PUBKEY(f, priv_.get()), 1);
    fclose(f);

    PkeyPtr loaded_priv, loaded_pub;
    ASSERT_EQ(load_private_key(priv_path, loaded_priv), 0);
    ASSERT_EQ(load_public_key(pub_path, loaded_pub), 0);

    auto data = bytes_of("hello");
    std::vector<uint8_t> sig;
    ASSERT_EQ(rsa_sign(loaded_priv.get(), data, sig), 0);
    EXPECT_EQ(rsa_verify(loaded_pub.get(), data, sig), 0);

    // a public key file is not a private key
    PkeyPtr wrong;
    errno = 0;
    EXPECT_EQ(load_private_key(pub_path, wrong), -1);
    EXPECT_EQ(errno, EINVAL);

    std::remove(priv_path.c_str());
    std::remove(pub_path.c_str());
}

TEST(RsaLoad, MissingFileKeepsErrno) {
    PkeyPtr key;
    errno = 0;
    EXPECT_EQ(load_public_key("/nonexistent/key.pem", key), -1);
    EXPECT_EQ(errno, ENOENT);
}


/****************************************************************************
 * diffie-hellman
 ****************************************************************************/

TEST(Dh, BothSidesAgree) {
    DhKey a, b;
    ASSERT_EQ(a.generate(), 0);
    ASSERT_EQ(b.generate(), 0);
    EXPECT_EQ(a.public_value().size(), DH_VALUE_LEN);
    EXPECT_NE(a.public_value(), b.public_value());

    std::vector<uint8_t> ka, kb;
    ASSERT_EQ(a.compute_shared(b.public_value(), ka), 0);
    ASSERT_EQ(b.compute_shared(a.public_value(), kb), 0);
    EXPECT_EQ(ka, kb);
    EXPECT_EQ(ka.size(), DH_VALUE_LEN);
}

// 0, 1, p-1 and p (or anything above) must all be refused
TEST(Dh, BadPeerValuesRejected) {
    DhKey a;
    ASSERT_EQ(a.generate(), 0);
    std::vector<uint8_t> k;

    for (const auto& bad : {dh_small(0), dh_small(1),
                            dh_prime_minus(1), dh_prime_minus(0),
                            std::vector<uint8_t>(DH_VALUE_LEN, 0xFF)}) {
        EXPECT_FALSE(dh_value_ok(bad));
        errno = 0;
        EXPECT_EQ(a.compute_shared(bad, k), -1);
        EXPECT_EQ(errno, EINVAL);
    }

    // the edges of the allowed range are fine
    EXPECT_TRUE(dh_value_ok(dh_small(2)));
    EXPECT_TRUE(dh_value_ok(dh_prime_minus(2)));
}

TEST(Dh, WrongLengthRejected) {
    EXPECT_FALSE(dh_value_ok(std::vector<uint8_t>(DH_VALUE_LEN - 1, 1)));
    EXPECT_FALSE(dh_value_ok(std::vector<uint8_t>(DH_VALUE_LEN + 1, 0)));
    EXPECT_FALSE(dh_value_ok({}));
}

// after clear() the secret is gone, so the old shared key can't be redone
TEST(Dh, ClearDeletesSecret) {
    DhKey a, b;
    ASSERT_EQ(a.generate(), 0);
    ASSERT_EQ(b.generate(), 0);
    EXPECT_TRUE(a.has_secret());

    a.clear();
    EXPECT_FALSE(a.has_secret());
    EXPECT_TRUE(a.public_value().empty());

    std::vector<uint8_t> k;
    EXPECT_EQ(a.compute_shared(b.public_value(), k), -1);
}

TEST(Dh, MoveTransfersSecret) {
    DhKey a;
    ASSERT_EQ(a.generate(), 0);
    auto pub = a.public_value();

    DhKey b(std::move(a));
    EXPECT_FALSE(a.has_secret());
    EXPECT_TRUE(b.has_secret());
    EXPECT_EQ(b.public_value(), pub);
}

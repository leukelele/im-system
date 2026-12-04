#include "crypto/crypto.hpp"

#include <openssl/crypto.h>   // CRYPTO_memcmp, OPENSSL_cleanse
#include <openssl/hmac.h>
#include <openssl/pem.h>

#include <unistd.h>           // getpid

#include <cerrno>
#include <chrono>
#include <cstdio>
#include <mutex>
#include <random>

namespace {

/****************************************************************************
 * shared prng state
 ****************************************************************************/

std::mutex      rng_mutex;     // guards rng and rng_seeded
std::mt19937_64 rng;
bool            rng_seeded = false;

// seeds from the clock and pid only, mixed through seed_seq. std::random_device
// is left out on purpose: it reads the os csprng, which the spec forbids.
// pid keeps two clients started at the same instant on different streams
void seed_once() {
    if (rng_seeded) return;

    auto now = std::chrono::high_resolution_clock::now().time_since_epoch().count();
    std::seed_seq seq{static_cast<uint32_t>(now),
                      static_cast<uint32_t>(static_cast<uint64_t>(now) >> 32),
                      static_cast<uint32_t>(getpid())};
    rng.seed(seq);
    rng_seeded = true;
}   // seed_once


/****************************************************************************
 * small openssl helpers
 ****************************************************************************/

// frees BIGNUMs / BN_CTX on every return path
struct BnDeleter    { void operator()(BIGNUM* bn) const { BN_clear_free(bn); } };
struct BnCtxDeleter { void operator()(BN_CTX* ctx) const { BN_CTX_free(ctx); } };
struct MdCtxDeleter { void operator()(EVP_MD_CTX* ctx) const { EVP_MD_CTX_free(ctx); } };
using BnPtr    = std::unique_ptr<BIGNUM, BnDeleter>;
using BnCtxPtr = std::unique_ptr<BN_CTX, BnCtxDeleter>;
using MdCtxPtr = std::unique_ptr<EVP_MD_CTX, MdCtxDeleter>;

// the rfc 3526 2048-bit prime, built once (function-local statics are
// thread-safe to initialise in c++11 and later)
const BIGNUM* group_prime() {
    static BnPtr p(BN_get_rfc3526_prime_2048(nullptr));
    return p.get();
}   // group_prime

// p - 1, the largest value refused by the range check
const BIGNUM* group_prime_minus_one() {
    static BnPtr p1 = [] {
        BnPtr v(BN_dup(group_prime()));
        if (v) BN_sub_word(v.get(), 1);
        return v;
    }();
    return p1.get();
}   // group_prime_minus_one

// shared by both pem loaders: open the file, run `reader` on it, check that
// the result really is an rsa key
template <typename Reader>
int load_key(const std::string& path, PkeyPtr& key, Reader reader) {
    FILE* file = fopen(path.c_str(), "r");
    if (file == nullptr) return -1;   // fopen already set errno

    EVP_PKEY* raw = reader(file);
    fclose(file);

    // a dh or ec key in the right file name would otherwise be accepted and
    // only fail much later at sign time
    if (raw == nullptr || EVP_PKEY_get_base_id(raw) != EVP_PKEY_RSA) {
        EVP_PKEY_free(raw);
        errno = EINVAL;
        return -1;
    }
    key.reset(raw);
    return 0;
}   // load_key

} // namespace


/****************************************************************************
 * random bytes
 ****************************************************************************/

std::vector<uint8_t> random_bytes(size_t len) {
    std::lock_guard<std::mutex> lock(rng_mutex);
    seed_once();

    // each draw gives 8 bytes; copy as many as are still needed
    std::vector<uint8_t> out;
    out.reserve(len);
    while (out.size() < len) {
        uint64_t word = rng();
        for (int i = 0; i < 8 && out.size() < len; ++i) {
            out.push_back(static_cast<uint8_t>(word >> (8 * i)));
        }
    }
    return out;
}   // random_bytes

void seed_random(uint64_t seed) {
    std::lock_guard<std::mutex> lock(rng_mutex);
    rng.seed(seed);
    rng_seeded = true;
}   // seed_random


/****************************************************************************
 * keyed hash
 ****************************************************************************/

int hmac_sha256(const std::vector<uint8_t>& key,
                const std::vector<uint8_t>& data,
                std::vector<uint8_t>& mac) {

    mac.resize(HMAC_LEN);
    unsigned int out_len = 0;

    // HMAC() refuses a null key pointer even when the length is 0, so hand
    // it a dummy byte for an empty key
    static const uint8_t empty = 0;
    const uint8_t* key_ptr = key.empty() ? &empty : key.data();

    if (HMAC(EVP_sha256(), key_ptr, static_cast<int>(key.size()),
             data.data(), data.size(), mac.data(), &out_len) == nullptr
        || out_len != HMAC_LEN) {
        mac.clear();
        errno = EIO;
        return -1;
    }
    return 0;
}   // hmac_sha256

bool mac_equal(const std::vector<uint8_t>& a, const std::vector<uint8_t>& b) {

    // the length isn't secret (tags are always HMAC_LEN), so checking it
    // first doesn't leak anything
    if (a.size() != b.size()) return false;
    if (a.empty()) return true;
    return CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0;
}   // mac_equal

void secure_clear(std::vector<uint8_t>& data) {
    if (!data.empty()) OPENSSL_cleanse(data.data(), data.size());
    data.clear();
}   // secure_clear


/****************************************************************************
 * rsa signatures
 ****************************************************************************/

int load_private_key(const std::string& path, PkeyPtr& key) {
    return load_key(path, key, [](FILE* f) {
        return PEM_read_PrivateKey(f, nullptr, nullptr, nullptr);
    });
}   // load_private_key

int load_public_key(const std::string& path, PkeyPtr& key) {
    return load_key(path, key, [](FILE* f) {
        return PEM_read_PUBKEY(f, nullptr, nullptr, nullptr);
    });
}   // load_public_key

int rsa_sign(EVP_PKEY* key, const std::vector<uint8_t>& data,
             std::vector<uint8_t>& sig) {

    if (key == nullptr) { errno = EINVAL; return -1; }

    MdCtxPtr ctx(EVP_MD_CTX_new());
    size_t sig_len = 0;

    // first EVP_DigestSign() call with a null buffer only reports the size
    if (!ctx
        || EVP_DigestSignInit(ctx.get(), nullptr, EVP_sha256(), nullptr, key) != 1
        || EVP_DigestSign(ctx.get(), nullptr, &sig_len, data.data(), data.size()) != 1) {
        errno = EIO;
        return -1;
    }

    sig.resize(sig_len);
    if (EVP_DigestSign(ctx.get(), sig.data(), &sig_len,
                       data.data(), data.size()) != 1) {
        sig.clear();
        errno = EIO;
        return -1;
    }
    sig.resize(sig_len);
    return 0;
}   // rsa_sign

int rsa_verify(EVP_PKEY* key, const std::vector<uint8_t>& data,
               const std::vector<uint8_t>& sig) {

    if (key == nullptr) { errno = EINVAL; return -1; }

    MdCtxPtr ctx(EVP_MD_CTX_new());
    if (!ctx
        || EVP_DigestVerifyInit(ctx.get(), nullptr, EVP_sha256(), nullptr, key) != 1) {
        errno = EIO;
        return -1;
    }

    // 1 = good, 0 = wrong signature, < 0 = malformed input or internal
    // error; to the caller both of the last two mean "reject"
    int rc = EVP_DigestVerify(ctx.get(), sig.data(), sig.size(),
                              data.data(), data.size());
    if (rc != 1) {
        errno = EBADMSG;
        return -1;
    }
    return 0;
}   // rsa_verify


/****************************************************************************
 * diffie-hellman
 ****************************************************************************/

bool dh_value_ok(const std::vector<uint8_t>& value) {
    if (value.size() != DH_VALUE_LEN) return false;

    BnPtr v(BN_bin2bn(value.data(), static_cast<int>(value.size()), nullptr));
    if (!v) return false;

    // valid range is [2, p-2]: rejects 0, 1, p-1, and anything >= p
    return BN_cmp(v.get(), BN_value_one()) > 0
        && BN_cmp(v.get(), group_prime_minus_one()) < 0;
}   // dh_value_ok

DhKey::~DhKey() {
    clear();
}   // ~DhKey

DhKey::DhKey(DhKey&& other) noexcept
    : secret_(other.secret_), public_(std::move(other.public_)) {
    other.secret_ = nullptr;
    other.public_.clear();
}   // DhKey (move)

DhKey& DhKey::operator=(DhKey&& other) noexcept {
    if (this != &other) {
        clear();
        secret_ = other.secret_;
        public_ = std::move(other.public_);
        other.secret_ = nullptr;
        other.public_.clear();
    }
    return *this;
}   // operator=

int DhKey::generate() {
    clear();

    std::vector<uint8_t> raw = random_bytes(DH_SECRET_LEN);
    BnPtr secret(BN_bin2bn(raw.data(), static_cast<int>(raw.size()), nullptr));
    secure_clear(raw);

    BnCtxPtr ctx(BN_CTX_new());
    BnPtr pub(BN_new());
    BnPtr g(BN_new());
    if (!secret || !ctx || !pub || !g) { errno = EIO; return -1; }

    // forcing the top bit keeps the exponent a full 256 bits, so it can
    // never come out as a tiny (or zero) value
    BN_set_bit(secret.get(), DH_SECRET_LEN * 8 - 1);

    // makes BN_mod_exp take its constant-time path, so the exponent can't
    // be read off from how long the computation takes
    BN_set_flags(secret.get(), BN_FLG_CONSTTIME);

    if (BN_set_word(g.get(), 2) != 1
        || BN_mod_exp(pub.get(), g.get(), secret.get(), group_prime(), ctx.get()) != 1) {
        errno = EIO;
        return -1;
    }

    // fixed width so both sides hash identical bytes into the transcript
    public_.resize(DH_VALUE_LEN);
    if (BN_bn2binpad(pub.get(), public_.data(), DH_VALUE_LEN) != DH_VALUE_LEN) {
        public_.clear();
        errno = EIO;
        return -1;
    }

    secret_ = secret.release();
    return 0;
}   // generate

int DhKey::compute_shared(const std::vector<uint8_t>& peer_value,
                          std::vector<uint8_t>& shared) const {

    if (secret_ == nullptr || !dh_value_ok(peer_value)) {
        errno = EINVAL;
        return -1;
    }

    BnPtr peer(BN_bin2bn(peer_value.data(), static_cast<int>(peer_value.size()), nullptr));
    BnPtr result(BN_new());
    BnCtxPtr ctx(BN_CTX_new());
    if (!peer || !result || !ctx
        || BN_mod_exp(result.get(), peer.get(), secret_, group_prime(), ctx.get()) != 1) {
        errno = EIO;
        return -1;
    }

    shared.resize(DH_VALUE_LEN);
    if (BN_bn2binpad(result.get(), shared.data(), DH_VALUE_LEN) != DH_VALUE_LEN) {
        secure_clear(shared);
        errno = EIO;
        return -1;
    }
    return 0;
}   // compute_shared

void DhKey::clear() {
    // BN_clear_free zeroes the digits before freeing them
    BN_clear_free(secret_);
    secret_ = nullptr;
    public_.clear();
}   // clear

#pragma once

#include <openssl/bn.h>
#include <openssl/evp.h>

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

/**
 * @brief thin wrappers over the four crypto building blocks the course
 *        allows: a standard prng, hmac-sha256, rsa signatures, and
 *        diffie-hellman
 *
 * everything works on plain byte vectors so the results drop straight into
 * the codec helpers (put_bytes()/get_bytes()). functions follow the same
 * convention as the rest of the project: 0 on success, -1 on failure with
 * errno set. errno values used here:
 *   - EINVAL  bad input (wrong length, out-of-range dh value, non-rsa key)
 *   - EBADMSG signature did not verify
 *   - EIO     openssl itself failed (out of memory, internal error)
 *   - file errors from fopen() (e.g. ENOENT) are passed through as-is
 */

constexpr size_t HMAC_LEN      = 32;    // sha-256 output size
constexpr size_t DH_VALUE_LEN  = 256;   // 2048-bit group, fixed-width on the wire
constexpr size_t DH_SECRET_LEN = 32;    // 256-bit private exponent


/****************************************************************************
 * random bytes (std::mt19937_64, not a csprng, as the spec requires)
 ****************************************************************************/

/**
 * @brief returns @p len pseudo-random bytes from a shared std::mt19937_64
 *
 * the generator is seeded once on first use and guarded by a mutex, so
 * any thread (e.g. the server making session ids) can call this.
 */
std::vector<uint8_t> random_bytes(size_t len);

/**
 * @brief reseeds the shared generator with a fixed value
 *
 * only for tests that need repeatable output; normal code never calls it.
 */
void seed_random(uint64_t seed);


/****************************************************************************
 * keyed hash
 ****************************************************************************/

/**
 * @brief computes HMAC-SHA256(@p key, @p data) into @p mac (HMAC_LEN bytes)
 * @return 0 on success, -1 on failure (EIO)
 */
int hmac_sha256(const std::vector<uint8_t>& key,
                const std::vector<uint8_t>& data,
                std::vector<uint8_t>& mac);

/**
 * @brief compares two tags in constant time
 *
 * a normal == stops at the first differing byte, which leaks through
 * timing how much of a forged tag was right.
 */
bool mac_equal(const std::vector<uint8_t>& a, const std::vector<uint8_t>& b);

/// @brief overwrites @p data with zeros (in a way the compiler won't skip),
///        then empties it; used to delete dh secrets and derived keys
void secure_clear(std::vector<uint8_t>& data);


/****************************************************************************
 * rsa signatures (sha-256, pkcs#1 v1.5 padding)
 ****************************************************************************/

/// @brief frees an EVP_PKEY when a PkeyPtr goes out of scope
struct PkeyDeleter {
    void operator()(EVP_PKEY* key) const { EVP_PKEY_free(key); }
};
using PkeyPtr = std::unique_ptr<EVP_PKEY, PkeyDeleter>;

/**
 * @brief loads an rsa private key from a pem file made by `openssl genpkey`
 * @return 0 on success, -1 on failure (fopen errno, or EINVAL if the file
 *         is not an rsa private key)
 */
int load_private_key(const std::string& path, PkeyPtr& key);

/**
 * @brief loads an rsa public key from a pem file made by `openssl pkey -pubout`
 * @return 0 on success, -1 on failure (fopen errno, or EINVAL if the file
 *         is not an rsa public key)
 */
int load_public_key(const std::string& path, PkeyPtr& key);

/**
 * @brief signs SHA-256(@p data) with @p key into @p sig
 * @return 0 on success, -1 on failure (EINVAL for a null key, EIO otherwise)
 */
int rsa_sign(EVP_PKEY* key, const std::vector<uint8_t>& data,
             std::vector<uint8_t>& sig);

/**
 * @brief checks that @p sig is @p key's signature over @p data
 * @return 0 if it verifies, -1 otherwise (EBADMSG for a wrong signature,
 *         EINVAL for a null key, EIO if openssl itself failed)
 */
int rsa_verify(EVP_PKEY* key, const std::vector<uint8_t>& data,
               const std::vector<uint8_t>& sig);


/****************************************************************************
 * diffie-hellman over the rfc 3526 2048-bit group (g = 2)
 ****************************************************************************/

/**
 * @brief one side's dh key pair for a single login or chat
 *
 * holds the private exponent a and the public value g^a mod p. the
 * exponent is wiped when clear() is called or the object is destroyed,
 * which is what gives forward secrecy once a chat ends.
 *
 * move-only, like TcpStream: two objects must never share (and both
 * wipe) the same secret.
 */
class DhKey {
    public:
        DhKey() = default;
        ~DhKey();

        DhKey(DhKey&& other) noexcept;
        DhKey& operator=(DhKey&& other) noexcept;
        DhKey(const DhKey&) = delete;
        DhKey& operator=(const DhKey&) = delete;

        /**
         * @brief picks a fresh exponent from random_bytes() and computes
         *        the public value; replaces (and wipes) any old exponent
         * @return 0 on success, -1 on failure (EIO)
         */
        int generate();

        /// @brief g^a mod p as DH_VALUE_LEN big-endian bytes; empty before
        ///        generate() or after clear()
        const std::vector<uint8_t>& public_value() const { return public_; }

        /**
         * @brief computes the shared key (peer^a mod p) into @p shared
         *
         * @p peer_value must be DH_VALUE_LEN bytes and lie in [2, p-2].
         * 0, 1 and p-1 are refused because they force the shared key to a
         * value an attacker can guess (small subgroup), and anything >= p is
         * not a group element at all.
         *
         * @return 0 on success, -1 on failure (EINVAL for a bad peer value or
         *         no exponent, EIO if openssl failed)
         */
        int compute_shared(const std::vector<uint8_t>& peer_value,
                           std::vector<uint8_t>& shared) const;

        /// @brief wipes the exponent and public value
        void clear();

        /// @brief true once generate() succeeded and clear() hasn't run
        bool has_secret() const { return secret_ != nullptr; }

    private:
        BIGNUM* secret_ = nullptr;      // private exponent a
        std::vector<uint8_t> public_;   // g^a mod p, fixed width
};

/**
 * @brief checks a received dh value without needing a key pair
 *
 * same rule as DhKey::compute_shared(): exactly DH_VALUE_LEN bytes and in
 * [2, p-2]. lets handlers drop a bad LOGIN1/DIRECT1 early.
 */
bool dh_value_ok(const std::vector<uint8_t>& value);

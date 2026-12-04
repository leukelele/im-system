#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

/**
 * @brief helpers for packing fields into a message body and reading them
 *        back out
 *
 * send_msg()/recv_msg() treat the body as one opaque blob. these helpers
 * define what is inside it: every multi-byte number is written in network
 * (big-endian) order, and every field has a fixed size or an explicit
 * length, so the same bytes always decode to the same fields.
 *
 * writers append to the end of @p out. readers start at @p pos, and on
 * success move @p pos past the field they read; on failure (not enough
 * bytes left, or a bad length) they return -1 and leave @p pos unchanged.
 */

constexpr size_t SESSION_ID_LEN = 16;   // random session identifier
constexpr size_t NONCE_LEN      = 16;   // 128-bit random nonce
constexpr size_t NAME_MAX_LEN   = 32;   // longest allowed user name

/// @brief appends @p value as 2 bytes, network byte order
void put_u16(std::vector<uint8_t>& out, uint16_t value);

/// @brief appends @p value as 4 bytes, network byte order
void put_u32(std::vector<uint8_t>& out, uint32_t value);

/// @brief appends @p value as 8 bytes, network byte order (record seq)
void put_u64(std::vector<uint8_t>& out, uint64_t value);

/// @brief appends @p data as-is; for fixed-size fields (IDs, nonces)
void put_bytes(std::vector<uint8_t>& out, const std::vector<uint8_t>& data);

/**
 * @brief appends @p text as a 1-byte length followed by the text
 * @return 0 on success, -1 if @p text is empty or over NAME_MAX_LEN
 */
int put_str(std::vector<uint8_t>& out, const std::string& text);

/**
 * @brief reads a 2-byte network-order number at @p pos
 * @return 0 on success, -1 if fewer than 2 bytes remain
 */
int get_u16(const std::vector<uint8_t>& in, size_t& pos, uint16_t& value);

/**
 * @brief reads a 4-byte network-order number at @p pos
 * @return 0 on success, -1 if fewer than 4 bytes remain
 */
int get_u32(const std::vector<uint8_t>& in, size_t& pos, uint32_t& value);

/**
 * @brief reads an 8-byte network-order number at @p pos
 * @return 0 on success, -1 if fewer than 8 bytes remain
 */
int get_u64(const std::vector<uint8_t>& in, size_t& pos, uint64_t& value);

/**
 * @brief reads exactly @p len raw bytes at @p pos
 * @return 0 on success, -1 if fewer than @p len bytes remain
 */
int get_bytes(const std::vector<uint8_t>& in, size_t& pos, size_t len,
              std::vector<uint8_t>& data);

/**
 * @brief reads a length-prefixed string written by put_str()
 * @return 0 on success, -1 if the length is 0, over NAME_MAX_LEN, or more
 *         than the bytes remaining
 */
int get_str(const std::vector<uint8_t>& in, size_t& pos, std::string& text);

/**
 * @brief checks that every byte of the body was used
 *
 * extra bytes after the last expected field mean a malformed message, so
 * callers check this after reading all fields and reject the message if
 * it is false.
 */
bool at_end(const std::vector<uint8_t>& in, size_t pos);

#include "net/codec.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <cstdint>
#include <limits>
#include <string>
#include <vector>

// codec works on plain byte vectors, so none of these tests need sockets

// numbers must go on the wire big-endian, regardless of the host's order
TEST(Codec, IntegersAreBigEndian) {
    std::vector<uint8_t> out;
    put_u16(out, 0x1234);
    put_u32(out, 0xA1B2C3D4);

    const std::vector<uint8_t> expected = {0x12, 0x34,
                                           0xA1, 0xB2, 0xC3, 0xD4};
    EXPECT_EQ(out, expected);
}

// every writer followed by its reader must give back the same values, and
// the reader must land exactly at the end of the buffer
TEST(Codec, AllFieldsRoundTrip) {
    const std::vector<uint8_t> id(SESSION_ID_LEN, 0x5A);

    std::vector<uint8_t> out;
    put_u16(out, 65535);
    put_u32(out, 0);
    put_bytes(out, id);
    ASSERT_EQ(put_str(out, "alice"), 0);

    size_t pos = 0;
    uint16_t a;
    uint32_t b;
    std::vector<uint8_t> id_back;
    std::string name;
    ASSERT_EQ(get_u16(out, pos, a), 0);
    ASSERT_EQ(get_u32(out, pos, b), 0);
    ASSERT_EQ(get_bytes(out, pos, SESSION_ID_LEN, id_back), 0);
    ASSERT_EQ(get_str(out, pos, name), 0);

    EXPECT_EQ(a, 65535);
    EXPECT_EQ(b, 0u);
    EXPECT_EQ(id_back, id);
    EXPECT_EQ(name, "alice");
    EXPECT_TRUE(at_end(out, pos));
}

// a string is one length byte followed by the text, with no terminator
TEST(Codec, StringWireFormat) {
    std::vector<uint8_t> out;
    ASSERT_EQ(put_str(out, "bob"), 0);

    const std::vector<uint8_t> expected = {3, 'b', 'o', 'b'};
    EXPECT_EQ(out, expected);
}

// empty and over-long names are refused, and nothing is appended
TEST(Codec, PutStrRejectsBadLengths) {
    std::vector<uint8_t> out;
    EXPECT_EQ(put_str(out, ""), -1);
    EXPECT_EQ(put_str(out, std::string(NAME_MAX_LEN + 1, 'x')), -1);
    EXPECT_TRUE(out.empty());

    // the cap itself is allowed
    EXPECT_EQ(put_str(out, std::string(NAME_MAX_LEN, 'x')), 0);
    EXPECT_EQ(out.size(), 1 + NAME_MAX_LEN);
}

// a short buffer must fail the read and leave pos where it was
TEST(Codec, ShortReadsFailWithoutMovingPos) {
    const std::vector<uint8_t> in = {0x01, 0x02, 0x03};

    size_t pos = 2;
    uint16_t a;
    uint32_t b;
    std::vector<uint8_t> data;
    EXPECT_EQ(get_u16(in, pos, a), -1);
    EXPECT_EQ(get_u32(in, pos, b), -1);
    EXPECT_EQ(get_bytes(in, pos, 2, data), -1);
    EXPECT_EQ(pos, 2u);

    // the one byte left can still be read
    EXPECT_EQ(get_bytes(in, pos, 1, data), 0);
    EXPECT_EQ(pos, 3u);
    EXPECT_TRUE(at_end(in, pos));
}

// a huge length (as from a forged field) must not wrap around the bounds
// check and read past the buffer
TEST(Codec, HugeLengthDoesNotOverflow) {
    const std::vector<uint8_t> in = {0x01, 0x02, 0x03, 0x04};

    size_t pos = 1;
    std::vector<uint8_t> data;
    EXPECT_EQ(get_bytes(in, pos, std::numeric_limits<size_t>::max(), data),
              -1);
    EXPECT_EQ(pos, 1u);

    // a pos already past the end must fail too, not underflow
    pos = 10;
    EXPECT_EQ(get_bytes(in, pos, 0, data), -1);
}

// get_str() checks the peer's length byte against the same rules put_str()
// enforces, and also against the bytes actually present
TEST(Codec, GetStrRejectsBadLengthByte) {
    std::string text;
    size_t pos = 0;

    const std::vector<uint8_t> zero_len = {0};
    EXPECT_EQ(get_str(zero_len, pos, text), -1);

    std::vector<uint8_t> too_long = {NAME_MAX_LEN + 1};
    too_long.insert(too_long.end(), NAME_MAX_LEN + 1, 'x');
    EXPECT_EQ(get_str(too_long, pos, text), -1);

    const std::vector<uint8_t> truncated = {5, 'a', 'b'};
    EXPECT_EQ(get_str(truncated, pos, text), -1);

    const std::vector<uint8_t> empty;
    EXPECT_EQ(get_str(empty, pos, text), -1);

    EXPECT_EQ(pos, 0u);
}

// trailing bytes after the last field mean a malformed message
TEST(Codec, AtEndDetectsTrailingBytes) {
    std::vector<uint8_t> out;
    put_u16(out, 7);
    out.push_back(0xFF);   // junk the reader doesn't expect

    size_t pos = 0;
    uint16_t value;
    ASSERT_EQ(get_u16(out, pos, value), 0);
    EXPECT_FALSE(at_end(out, pos));
}

// the record seq is 64-bit; check byte order and the full range
TEST(Codec, U64RoundTripsBigEndian) {
    std::vector<uint8_t> out;
    put_u64(out, 0x0102030405060708ULL);
    put_u64(out, std::numeric_limits<uint64_t>::max());

    const std::vector<uint8_t> first = {1, 2, 3, 4, 5, 6, 7, 8};
    EXPECT_TRUE(std::equal(first.begin(), first.end(), out.begin()));

    size_t pos = 0;
    uint64_t a, b;
    ASSERT_EQ(get_u64(out, pos, a), 0);
    ASSERT_EQ(get_u64(out, pos, b), 0);
    EXPECT_EQ(a, 0x0102030405060708ULL);
    EXPECT_EQ(b, std::numeric_limits<uint64_t>::max());
    EXPECT_TRUE(at_end(out, pos));

    // 7 bytes is one short; pos must not move
    const std::vector<uint8_t> short_buf(7, 0);
    pos = 0;
    EXPECT_EQ(get_u64(short_buf, pos, a), -1);
    EXPECT_EQ(pos, 0u);
}

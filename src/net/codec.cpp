#include "net/codec.hpp"

#include <arpa/inet.h>   // htons, htonl, ntohs, ntohl
#include <cstring>       // memcpy

namespace {

// checks that at least `len` bytes are left in `in` starting at `pos`
//
// written as a subtraction rather than `pos + len <= in.size()` so a huge
// `len` (e.g. from a forged field) can't wrap around and pass the check
bool has_room(const std::vector<uint8_t>& in, size_t pos, size_t len) {
    return pos <= in.size() && len <= in.size() - pos;
}   // has_room

} // namespace


/****************************************************************************
 * writers: append a field to the end of `out`
 ****************************************************************************/

void put_u16(std::vector<uint8_t>& out, uint16_t value) {

    // convert to network order, then copy its 2 raw bytes (same trick as
    // the length field in send_msg())
    uint16_t net_value = htons(value);
    const uint8_t* bytes = reinterpret_cast<const uint8_t*>(&net_value);
    out.insert(out.end(), bytes, bytes + sizeof(net_value));
}   // put_u16

void put_u32(std::vector<uint8_t>& out, uint32_t value) {

    uint32_t net_value = htonl(value);
    const uint8_t* bytes = reinterpret_cast<const uint8_t*>(&net_value);
    out.insert(out.end(), bytes, bytes + sizeof(net_value));
}   // put_u32

void put_u64(std::vector<uint8_t>& out, uint64_t value) {

    // there's no portable htonll(), so write the bytes most-significant
    // first by hand; the result is the same big-endian layout as put_u32()
    for (int shift = 56; shift >= 0; shift -= 8) {
        out.push_back(static_cast<uint8_t>(value >> shift));
    }
}   // put_u64

void put_bytes(std::vector<uint8_t>& out, const std::vector<uint8_t>& data) {

    // fixed-size fields carry no length on the wire; both sides already know
    // the size from a constant (e.g. SESSION_ID_LEN)
    out.insert(out.end(), data.begin(), data.end());
}   // put_bytes

int put_str(std::vector<uint8_t>& out, const std::string& text) {

    // the length is stored in 1 byte, and names are capped well below 255
    if (text.empty() || text.size() > NAME_MAX_LEN) return -1;

    out.push_back(static_cast<uint8_t>(text.size()));
    out.insert(out.end(), text.begin(), text.end());
    return 0;
}   // put_str


/****************************************************************************
 * readers: read a field at `pos`, then move `pos` past it
 *
 * each one checks for enough bytes first and only moves `pos` once the read
 * has succeeded, so a failed read leaves `pos` unchanged
 ****************************************************************************/

int get_u16(const std::vector<uint8_t>& in, size_t& pos, uint16_t& value) {

    uint16_t net_value;
    if (!has_room(in, pos, sizeof(net_value))) return -1;

    memcpy(&net_value, in.data() + pos, sizeof(net_value));
    value = ntohs(net_value);
    pos += sizeof(net_value);
    return 0;
}   // get_u16

int get_u32(const std::vector<uint8_t>& in, size_t& pos, uint32_t& value) {

    uint32_t net_value;
    if (!has_room(in, pos, sizeof(net_value))) return -1;

    memcpy(&net_value, in.data() + pos, sizeof(net_value));
    value = ntohl(net_value);
    pos += sizeof(net_value);
    return 0;
}   // get_u32

int get_u64(const std::vector<uint8_t>& in, size_t& pos, uint64_t& value) {

    if (!has_room(in, pos, 8)) return -1;

    uint64_t result = 0;
    for (size_t i = 0; i < 8; ++i) {
        result = (result << 8) | in[pos + i];
    }
    value = result;
    pos += 8;
    return 0;
}   // get_u64

int get_bytes(const std::vector<uint8_t>& in, size_t& pos, size_t len,
              std::vector<uint8_t>& data) {

    if (!has_room(in, pos, len)) return -1;

    data.assign(in.begin() + pos, in.begin() + pos + len);
    pos += len;
    return 0;
}   // get_bytes

int get_str(const std::vector<uint8_t>& in, size_t& pos, std::string& text) {

    // first byte is the length; read it without moving `pos` yet, so a bad
    // length still leaves `pos` where it started
    if (!has_room(in, pos, 1)) return -1;
    size_t len = in[pos];

    // the length comes from the peer, so check it against the same rules
    // put_str() enforces before trusting it
    if (len == 0 || len > NAME_MAX_LEN) return -1;
    if (!has_room(in, pos + 1, len)) return -1;

    text.assign(in.begin() + pos + 1, in.begin() + pos + 1 + len);
    pos += 1 + len;
    return 0;
}   // get_str

bool at_end(const std::vector<uint8_t>& in, size_t pos) {
    return pos == in.size();
}   // at_end

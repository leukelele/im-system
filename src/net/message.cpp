#include "net/message.hpp"

#include <arpa/inet.h>   // htonl, ntohl
#include <cerrno>        // errno, EMSGSIZE, EBADMSG, ECONNRESET
#include <cstring>       // memcpy

namespace {

// checks that a raw type byte from the wire names a real MsgType
//
// a byte outside the enum's range would otherwise be cast into a MsgType that
// matches no case anywhere. LOGIN1 is the first value and RESUME2 the last,
// so this must be updated whenever a type is added after RESUME2.
bool is_known_type(uint8_t raw) {
    return raw >= static_cast<uint8_t>(MsgType::LOGIN1) &&
           raw <= static_cast<uint8_t>(MsgType::RESUME2);
}   // is_known_type

} // namespace

int send_msg(TcpStream& stream, MsgType type,
             const std::vector<uint8_t>& body) {

    // a body larger than the cap would be rejected by the receiver anyway,
    // so fail here instead of sending something that can never be accepted
    if (body.size() > MSG_MAX_BODY) {
        errno = EMSGSIZE;
        return -1;
    }

    // the length field is 4 bytes on the wire in network order
    uint32_t net_len = htonl(static_cast<uint32_t>(body.size()));

    // header and body go into one buffer so the message is sent in one piece
    std::vector<uint8_t> buf;
    buf.reserve(MSG_HEADER_LEN + body.size());
    const uint8_t* len_bytes = 
        reinterpret_cast<const uint8_t*>(&net_len);     // length: copy the 4
                                                        // raw bytes of net_len
    buf.insert(buf.end(), len_bytes, len_bytes + sizeof(net_len));
    buf.push_back(static_cast<uint8_t>(type));          // *type: enum class
                                                        // needs an explicit
                                                        // cast to its byte 
                                                        // value
    buf.insert(buf.end(), body.begin(), body.end());    // *body

    // send_all() takes formatted chars; the bytes are the same, only the
    // pointer type differs
    if (stream.send_all(reinterpret_cast<const char*>(buf.data()),
                        buf.size()) == -1)
        return -1;      // errno already set by send()

    return 0;
}   // send_msg

int recv_msg(TcpStream& stream, Message& out) {

    // read the fixed-size header first: it says how much body follows
    uint8_t header[MSG_HEADER_LEN];
    ssize_t header_status = stream.recv_all(reinterpret_cast<char*>(header),
                                            MSG_HEADER_LEN);

    // recv_all() already uses the same 0 / -1 meaning: 0 is a clean close
    // before any byte of a new message, -1 is an error or a close mid-header
    if (header_status == 0) return 0;
    if (header_status == -1) return -1;

    // length: copy the first 4 bytes back into an integer, then undo htonl()
    uint32_t net_len;
    memcpy(&net_len, header, sizeof(net_len));
    uint32_t body_len = ntohl(net_len);

    // the length comes from the peer and can't be trusted, so check it before
    // allocating anything; a forged huge length would otherwise exhaust memory
    if (body_len > MSG_MAX_BODY) {
        errno = EMSGSIZE;
        return -1;
    }

    // type: the 5th byte. an unknown value means a broken or hostile peer
    uint8_t raw_type = header[sizeof(net_len)];
    if (!is_known_type(raw_type)) {
        errno = EBADMSG;
        return -1;
    }

    out.type = static_cast<MsgType>(raw_type);
    out.body.resize(body_len);

    // an empty body is valid (e.g. LIST, END), and recv_all() with a length of
    // 0 would return 0, which looks like a clean close, so skip it entirely
    if (body_len == 0) return 1;

    ssize_t body_status = stream.recv_all(
        reinterpret_cast<char*>(out.body.data()), body_len);

    // the header has already arrived, so any close here is mid-message: even
    // a "clean" 0 from recv_all() means the body will never come
    if (body_status != static_cast<ssize_t>(body_len)) {
        if (body_status == 0) errno = ECONNRESET;
        return -1;
    }

    return 1;
}   // recv_msg

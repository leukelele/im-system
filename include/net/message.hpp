#pragma once

#include "net/socket_util.hpp"

#include <cstdint>
#include <vector>

/**
 * @brief size of the header placed in front of every message
 *
 * every message on the wire is framed as
 *     [ length (4 B) | type (1 B) | body (length bytes) ]
 * with the length in network byte order. TCP is a byte stream with no
 * message boundaries, so the receiver reads this header first to know how
 * many body bytes belong to the current message.
 */
constexpr size_t MSG_HEADER_LEN = 5;            // 4 B length + 1 B type

/**
 * @brief largest body a message may carry
 *
 * the receiver trusts the length field to decide how much memory to
 * allocate, so any length above this cap is rejected before allocating
 * (otherwise a forged length of e.g. 4 GB could exhaust memory). 64 KiB is
 * well above anything this project sends (short text, DH values,
 * signatures).
 */
constexpr uint32_t MSG_MAX_BODY = 64 * 1024;    // larger lengths are rejected

/**
 * @brief identifies what a message is and so how its body is read
 *
 * stored as the single type byte in the message header, hence the
 * `uint8_t` underlying type. one value exists per step of the protocol so
 * that each side can drop any message that does not fit its current state.
 *
 * numbering starts at 1 so that a zeroed or garbage byte is never mistaken
 * for a valid type.
 */
enum class MsgType : uint8_t {
    LOGIN1 = 1,   // client -> server: name, DH value, nonce
    LOGIN2,       // server -> client: DH value, nonce
    LOGIN3,       // client -> server: signature
    LIST,         // client -> server: ask for available users
    USERS,        // server -> client: list of users
    REQUEST,      // client -> server: chat with <user>
    INVITE,       // server -> client: <user> wants to chat, session ID
    ACCEPT,       // client -> server: yes, with listening port
    DECLINE,      // client -> server: no
    READY,        // server -> client: session ID (+ endpoint)
    CHAT,         // client <-> client: text message
    END,          // client <-> client / server: chat over
    MOVE,         // client <-> client: new endpoint
};

/**
 * @brief a single received message
 *
 * the body is kept as raw bytes (`uint8_t`) rather than text, since it may
 * hold binary data such as DH values, signatures, or ciphertext. the vector
 * owns its memory and knows its own length, so no separate size is stored.
 */
struct Message {
    MsgType type;               // what the message is
    std::vector<uint8_t> body;  // message contents (may be empty)
};

/**
 * @brief frames and sends one message over @p stream
 *
 * the header and body are built into one buffer and written with a single
 * send_all(), so the message goes out in one piece.
 *
 * @param stream the connection to send on
 * @param type   the message's type
 * @param body   the message contents; may be empty, at most MSG_MAX_BODY
 * @return 0 on success, -1 on failure (errno holds the reason, e.g.
 *         EMSGSIZE if @p body is over MSG_MAX_BODY)
 */
int send_msg(TcpStream& stream, MsgType type,
             const std::vector<uint8_t>& body);

/**
 * @brief reads exactly one framed message from @p stream
 *
 * reads the header, checks that the length is within MSG_MAX_BODY and the
 * type is a known MsgType, then reads exactly that many body bytes.
 *
 * @param stream the connection to read from
 * @param out    output parameter: filled in with the message on success
 * @return 1 if a full message was received, 0 if the peer closed cleanly
 *         before a new message started, -1 on error, a close mid-message,
 *         or a bad header (length over the cap, or an unknown type)
 */
int recv_msg(TcpStream& stream, Message& out);

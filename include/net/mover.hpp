#pragma once

#include "net/channel.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

/**
 * @brief moving an active chat to a new endpoint (report Fig. 6)
 *
 * either client can be the mover. with k = the channel's moving key and
 * n = moves so far (Channel::move_count(), equal at both ends):
 *
 *   1. mover picks a port from its list, starting at index
 *      HMAC(k, "port" || n) mod list size, and listens on it
 *   2. mover -> peer, old connection, protected:  MOVE    [ port (2 B) ]
 *   3. peer connects to the mover's ip at that port and sends
 *      peer -> mover, new connection:  RESUME1 [ n1 (16 B) | t1 (32 B) ]
 *          t1 = HMAC(k, "resume1" || n || port || n1)
 *   4. mover checks t1, then
 *      mover -> peer, new connection:  RESUME2 [ n2 (16 B) | t2 (32 B) ]
 *          t2 = HMAC(k, "resume2" || n || port || n1 || n2)
 *   5. both switch the channel to the new connection (Channel::
 *      switch_stream()); the mover stops listening and the old connection
 *      is half-closed and drained, then closed.
 *
 * keys and seq numbers continue; no session id is sent on the new
 * connection, so it can't be linked to the setup by an outsider. n in the
 * tags stops a RESUME1/2 from one move being replayed in a later one, and
 * n1 in t2 makes RESUME2 an answer to this exact RESUME1. connections to
 * the new port that don't open with a valid RESUME1 (a scan, a guess) are
 * dropped and the mover keeps waiting.
 *
 * on any failure (port busy, no valid RESUME1 in time) the chat stays on
 * the old connection and the mover tries the next port in its list.
 *
 * both moving at once: each refuses the other's MOVE (Channel::
 * begin_move()), so both time out, stay put, and can try again.
 */

/// @brief how long each side waits on the new connection before giving up
constexpr int MOVE_TIMEOUT_MS = 5000;

/// @brief optional sink for "[mtd] ..." log lines; may be empty
using MoveLog = std::function<void(const std::string&)>;

/**
 * @brief index of the first port to try for the next move
 *
 * HMAC(@p moving_key, "port" || @p move_count), first 4 bytes mod
 * @p port_count. an outsider without the key can't predict the sequence of
 * ports, even knowing the list.
 *
 * @return 0 on success, -1 on failure (EINVAL if @p port_count is 0, EIO if
 *         hmac failed)
 */
int pick_move_port(const std::vector<uint8_t>& moving_key,
                   uint64_t move_count, size_t port_count, size_t& index);

/**
 * @brief mover side: moves @p chat to a new port from @p ports
 *
 * runs the mover's half of the exchange above (1, 2, 4, 5), trying each
 * port in turn (starting at pick_move_port()) until one works. call it from
 * any thread except the channel's reader, which must keep reading so the
 * old connection drains.
 *
 * @param new_port set to the port the chat now uses, on success
 * @return 0 on success, -1 on failure (EBUSY if a move is already running,
 *         EADDRNOTAVAIL if every port failed, or errno from sending MOVE if
 *         the old connection itself broke). on failure the chat is still on
 *         the old connection.
 */
int move_chat(Channel& chat, const std::vector<int>& ports, int& new_port,
              const MoveLog& log = nullptr,
              int timeout_ms = MOVE_TIMEOUT_MS);

/**
 * @brief peer side: follows a MOVE the channel's reader just received
 *
 * runs the peer's half of the exchange above (3, and its part of 5).
 * meant to be called by the reader thread itself, right after recv()
 * returned a MOVE; the next recv() then drains the old connection and goes
 * on with the new one.
 *
 * @param move_body the decrypted MOVE body
 * @param new_port  set to the port the chat now uses, on success
 * @return 0 on success, -1 on failure (EBUSY if a move is already running,
 *         EBADMSG for a malformed MOVE or a bad RESUME2, ECONNRESET if the
 *         mover closed, or errno from connect/recv, e.g. EAGAIN on timeout).
 *         on failure the chat is still on the old connection.
 */
int accept_move(Channel& chat, const std::vector<uint8_t>& move_body,
                int& new_port, const MoveLog& log = nullptr,
                int timeout_ms = MOVE_TIMEOUT_MS);

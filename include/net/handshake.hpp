#pragma once

#include "crypto/crypto.hpp"
#include "net/channel.hpp"
#include "net/socket_util.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

/**
 * @brief the signed handshakes that turn a raw TcpStream into a protected
 *        Channel: login (client <-> server, report Fig. 1) and the direct
 *        chat connection (A <-> B, report Fig. 3)
 *
 * message bodies (dh values are DH_VALUE_LEN bytes, nonces NONCE_LEN, the
 * session id SESSION_ID_LEN; a signature fills the rest of its body):
 *     LOGIN1   name, dh_c, nonce_c                      client -> server
 *     LOGIN2   dh_s, nonce_s                            server -> client
 *     LOGIN3   sig_c("auth" transcript)                 client -> server
 *     DIRECT1  session id, name_a, dh_a, nonce_a        A -> B
 *     DIRECT2  dh_b, nonce_b, sig_b("chat" transcript)  B -> A
 *     DIRECT3  sig_a("chat" transcript)                 A -> B
 *
 * every function here sets a HANDSHAKE_TIMEOUT_SEC receive timeout for the
 * duration of the handshake (and clears it after), wipes its dh secret
 * before returning, and reports each security check through @p log.
 *
 * return 0 on success, -1 on failure with errno set:
 *   - EBADMSG  bad signature
 *   - EINVAL   malformed message, bad name, or bad dh value (0, 1, p-1, >= p)
 *   - EACCES   no public key on file for that name
 *   - EEXIST   name already logged in (login_server only)
 *   - EPERM    DIRECT1 doesn't match our invite (direct_respond only)
 *   - EAGAIN   peer went quiet past the timeout
 *   - EPROTO   wrong message type at this step
 *   - others   from send_msg()/recv_msg()
 */

constexpr int    HANDSHAKE_TIMEOUT_SEC = 10;    // half-finished handshakes end
constexpr size_t SIG_MAX_LEN           = 512;   // up to 4096-bit rsa keys

/// @brief where log lines go (e.g. the program's log_line())
using LogFn = std::function<void(const std::string&)>;

/**
 * @brief checks a user name: 1-NAME_MAX_LEN of [A-Za-z0-9_-]
 *
 * names pick key files (<dir>/<name>.pub.pem), so anything like "../x"
 * must never get as far as building a path.
 */
bool name_ok(const std::string& name);

/// @brief <key_dir>/<name>.pub.pem
std::string public_key_path(const std::string& key_dir, const std::string& name);

/// @brief "auth" || name || dh_c || dh_s || nonce_c || nonce_s (Fig. 1)
std::vector<uint8_t> auth_transcript(const std::string& name,
                                     const std::vector<uint8_t>& dh_c,
                                     const std::vector<uint8_t>& dh_s,
                                     const std::vector<uint8_t>& nonce_c,
                                     const std::vector<uint8_t>& nonce_s);

/// @brief "chat" || session id || name_a || name_b || dh_a || dh_b ||
///        nonce_a || nonce_b (Fig. 3)
std::vector<uint8_t> chat_transcript(const std::vector<uint8_t>& session_id,
                                     const std::string& name_a,
                                     const std::string& name_b,
                                     const std::vector<uint8_t>& dh_a,
                                     const std::vector<uint8_t>& dh_b,
                                     const std::vector<uint8_t>& nonce_a,
                                     const std::vector<uint8_t>& nonce_b);

/**
 * @brief client side of login: LOGIN1, LOGIN2, LOGIN3
 *
 * the server isn't authenticated (not required by the spec), so the only
 * check here is on its dh value.
 *
 * @param my_key this user's rsa private key
 * @param keys   on success, the login channel's keys
 */
int login_client(TcpStream& stream, const std::string& name, EVP_PKEY* my_key,
                 SessionKeys& keys, const LogFn& log);

/**
 * @brief server side of login: checks the name, dh value and signature
 *
 * @param key_dir   folder holding every user's <name>.pub.pem
 * @param name_free asked before the server replies; false = already in use
 * @param name      on success, the authenticated user
 * @param keys      on success, the login channel's keys
 */
int login_server(TcpStream& stream, const std::string& key_dir,
                 const std::function<bool(const std::string&)>& name_free,
                 std::string& name, SessionKeys& keys, const LogFn& log);

/**
 * @brief A's side of the direct handshake: DIRECT1, DIRECT2, DIRECT3
 *
 * @param session_id from READY
 * @param peer_name  B, as named by the server; B's signature must verify
 *                   under this user's public key
 * @param key_dir    folder holding <peer_name>.pub.pem
 */
int direct_initiate(TcpStream& stream, const std::vector<uint8_t>& session_id,
                    const std::string& my_name, const std::string& peer_name,
                    EVP_PKEY* my_key, const std::string& key_dir,
                    SessionKeys& keys, const LogFn& log);

/**
 * @brief B's side of the direct handshake
 *
 * @param invite_matches asked with DIRECT1's session id and name; false
 *                       (no such invite) drops the connection before B
 *                       does any crypto work or reveals anything
 * @param session_id     on success, the chat's session id
 * @param peer_name      on success, A's (authenticated) name
 */
int direct_respond(TcpStream& stream, const std::string& my_name,
                   EVP_PKEY* my_key, const std::string& key_dir,
                   const std::function<bool(const std::vector<uint8_t>&,
                                            const std::string&)>& invite_matches,
                   std::vector<uint8_t>& session_id, std::string& peer_name,
                   SessionKeys& keys, const LogFn& log);

/**
 * @brief Channel::recv() plus the security log lines the demo needs
 *
 * logs every accepted record ("[integrity] tag OK ... [freshness] seq=4
 * OK ...") and every rejected one, and keeps reading past rejected
 * records (a replayed or modified record is dropped, not fatal).
 *
 * @param on_reject if given, called once per rejected record, so the
 *                  caller can count them (risk-responsive moving)
 * @return as Channel::recv(): 1 for a record, 0 clean close, -1 error
 */
int recv_checked(Channel& channel, Message& out, const std::string& peer,
                 const LogFn& log,
                 const std::function<void()>& on_reject = nullptr);

#pragma once

#include <netinet/in.h>

/**
 * @brief converts a numeric IPv4 address string to binary form
 *
 * Thin wrapper around `inet_pton()`, translating its return
 * convention (1 = success, 0 = bad input, -1 = system error)
 * into the 0 = success / -1 = error convention used elsewhere
 * in this file (matching bind()/connect()/listen()).
 *
 * @param host the address string to parse
 * @param addr output parameter: filled in with the parsed
 *             address on success
 * @return 0 on success, -1 on failure
 */
int resolve_host(const char* host, struct in_addr* addr);

class TcpAccepter;
class TcpConnector;

/**
 * @brief facilitates a connection between TCP sockets
 *
 * Wraps a single connected socket descriptor either produced by
 * - TcpAccepter::accept() on the server side, or
 * - TcpConnector::connect() on the client side 
 * together with the peer's IPv4 address and port.
 *
 * TcpStream owns its underlying socket descriptor: the destructor closes
 * it, and the class cannot be copied (two objects must never believe they
 * own the same descriptor), only moved.
 */
class TcpStream {
    public:
        /**
         * @brief closes the underlying socket, if still owned.
         *
         * no-op if this object was moved-from (sock_desc_ == -1).
         */
        ~TcpStream();

        /**
         * @brief move constructor: transfers ownership of the socket
         *
         * Steals @p stream's socket descriptor and peer info, then leaves
         * @p stream in an empty state (sock_desc_ == -1) so its destructor
         * does not also try to close the same descriptor.
         *
         * marked `noexcept` so standard containers will prefer moving
         * TcpStream over copying it; copying is deleted below, so this is the
         * only way to relocate one.
         */
        TcpStream(TcpStream&& stream) noexcept;

        /// @brief move assignment: same transfer-of-ownership as the move
        /// constructor, but into an already-existing TcpStream.
        TcpStream& operator=(TcpStream&& stream) noexcept;

        // the only classes allowed to construct a TcpStream.
        friend class TcpAccepter;
        friend class TcpConnector;

        /**
         * @brief writes all @p len bytes, looping over partial send()s
         * @return @p len on success, -1 on error (errno holds the reason)
         */
        ssize_t send_all(const char* buffer, size_t len);

        /**
         * @brief reads exactly @p len bytes, looping over partial recv()s
         * @return @p len on success, 0 if the peer closed cleanly before
         *         any byte arrived, -1 on error or a close mid-message
         */
        ssize_t recv_all(char* buffer, size_t len);

        /**
         * @brief getter for connected peer's IPv4 address
         * @return the peer's address, in network byte order
         */
        in_addr_t get_peer_ip() const;

        /**
         * @brief getter for connected peer's TCP port
         * @return the peer's port, in network byte order
         */
        in_port_t get_peer_port() const;

        /**
         * @brief our own port on this connection, from getsockname()
         * @return the port in host order, or -1 on failure (errno set)
         */
        int local_port() const;

        /**
         * @brief shuts down both directions of the connection
         *
         * unlike close(), this is safe while another thread is blocked in
         * recv_all() on the same stream: that call wakes up and returns 0
         * or -1. the descriptor itself is still closed by the destructor.
         *
         * @return 0 on success, -1 on failure (errno holds the reason)
         */
        int shutdown();

        /**
         * @brief shuts down only our sending direction (a half-close)
         *
         * the peer reads everything we already sent and then a clean close,
         * while we can still read what it sends. used to retire the old
         * connection after a chat moves without losing records in flight.
         *
         * @return 0 on success, -1 on failure (errno holds the reason)
         */
        int shutdown_write();

        /**
         * @brief makes recv_all() give up after @p ms milliseconds
         *
         * a timed-out read returns -1 with errno EAGAIN. 0 turns the limit
         * back off (block forever, the default).
         *
         * @return 0 on success, -1 on failure (errno holds the reason)
         */
        int set_recv_timeout(int ms);

    private:
        int sock_desc_;         // socket descriptor (-1 if moved-from/unowned)
        in_addr_t peer_ip_;     // peer's IPv4 address in byte order
        in_port_t peer_port_;   // peer's port in net byte order

        /**
         * @brief disabled: a TcpStream is never created "empty"
         *
         * only the parameterized constructor below may be used, so that
         * every TcpStream in existence is guaranteed to wrap a real,
         * connected socket rather than half-initialized/garbage state.
         */
        TcpStream() = delete;

        /**
         * @brief constructs a TcpStream from an already-connected socket
         *
         * only TcpAccepter and TcpConnector may call this, since they are the
         * only classes that legitimately produce an already-connected socket
         * descriptor and peer address.
         *
         * @param sock_desc the connected socket's file descriptor
         * @param addr      the peer's address/port, as filled in by
         *                  accept() or resolved by TcpConnector. Taken by
         *                  const reference to avoid copying the struct.
         */
        TcpStream(int sock_desc, const struct sockaddr_in& addr);

        /**
         * @brief disabled: copying would duplicate ownership of one fd
         *
         * if two TcpStream objects held the same socket descriptor, both
         * destructors would eventually call close() on it. The second
         * call would either fail or, worse, close an unrelated descriptor
         * the OS has since reused. Copying is therefore forbidden; only
         * moving (which transfers, rather than duplicates, ownership) is
         * allowed.
         */
        TcpStream(const TcpStream&) = delete;

        /// @brief disabled for the same reason as the copy constructor.
        TcpStream& operator=(const TcpStream&) = delete;
};

/**
 * @brief listens for and accepts incoming TCP connections
 *
 * Represents the server side of a TCP connection: binds to a local
 * port (and optionally a specific local interface), listens for
 * incoming connections, and hands back a TcpStream for each one
 * accepted.
 *
 * owns its own listening socket descriptor, so it cannot be copied, only
 * moved.
 */
class TcpAccepter {
    public:
        /**
         * @brief closes the listening socket, if still owned
         */
        ~TcpAccepter();

        /**
         * @brief configures (but does not yet open) a listening socket.
         *
         * construction only records the desired port/address; the actual
         * socket()/bind()/listen() calls happen in start(), so that
         * failures there can be reported through a return code instead of
         * needing to fail inside a constructor.
         *
         * @param port the local TCP port to listen on
         * @param addr the local interface to bind to, as a string. An
         *             empty string (the default) means "any interface"
         *             rather than one specific local address
         */
        TcpAccepter(int port, const char* addr="");

        /**
         * @brief creates, binds, and begins listening on the socket.
         *
         * on failure, any socket opened along the way is closed and `errno`
         * holds the reason (e.g. EADDRINUSE if the port is already taken),
         * so callers can report it with `strerror(errno)`.
         *
         * @return 0 on success, -1 on failure
         */
        int       start();

        /**
         * @brief blocks until a client connects, then returns its stream
         * @return a TcpStream wrapping the newly-accepted connection
         */
        TcpStream accept();

        /**
         * @brief wakes up any thread blocked in accept() and stops listening
         *
         * the blocked accept() then throws, which lets a listener thread
         * leave its loop. the descriptor itself is closed by the destructor.
         *
         * @return 0 on success, -1 on failure (errno holds the reason)
         */
        int stop();

        /**
         * @brief makes accept() give up after @p ms milliseconds
         *
         * call after start(). a timed-out accept() throws std::system_error
         * with EAGAIN; 0 turns the limit back off.
         *
         * @return 0 on success, -1 on failure (errno holds the reason)
         */
        int set_timeout(int ms);

        /// @brief move constructor: transfers ownership of the listening
        /// socket, same reasoning as TcpStream's move constructor.
        TcpAccepter(TcpAccepter&& other) noexcept;

        /// @brief move assignment counterpart to the move constructor.
        TcpAccepter& operator=(TcpAccepter&& other) noexcept;

    private:
        int listen_sock_desc_;  // listening socket fd (-1 = unowned)
        in_addr_t local_ip_;    // local address bound to
        in_port_t local_port_;  // local port being listened on
        bool is_listening_;     // success of start()

        /// @brief disabled: a TcpAccepter must always be given a port.
        TcpAccepter() = delete;

        /// @brief disabled: would duplicate ownership of the listening fd.
        TcpAccepter(const TcpAccepter&) = delete;

        /// @brief disabled for the same reason as the copy constructor.
        TcpAccepter& operator=(const TcpAccepter&) = delete;
};

/**
 * @brief initiates outgoing TCP connections
 *
 * represents the client side of a TCP connection: resolves a target
 * address, connects to it, and hands back a TcpStream for the new
 * connection. Holds no state of its own (no member variables), so it
 * needs no custom copy/move handling.
 */
class TcpConnector {
    public:
        /**
         * @brief resolves @p server and connects to it on @p port
         *
         * @param port   the remote TCP port to connect to
         * @param server the remote host, as a numeric IPv4 address
         *               string. Resolved internally
         *               via resolve_host()
         * @return a TcpStream wrapping the new connection
         */
        TcpStream connect(int port, const char* server);
};

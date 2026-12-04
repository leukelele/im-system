#include "net/socket_util.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <cstring>
#include <netinet/in.h>
#include <system_error>
#include <sys/socket.h>
#include <sys/time.h>     // timeval for SO_RCVTIMEO
#include <unistd.h>

namespace {

// closes `fd` and marks it unowned (-1) without disturbing `errno`
//
// a failed syscall leaves its reason in `errno`, and close() may overwrite
// it. callers that clean up on a failure path use this so that whoever
// receives the -1 can still read the original cause (e.g. EADDRINUSE).
void close_preserving_errno(int& fd) {
    int saved_errno = errno;
    close(fd);
    fd = -1;
    errno = saved_errno;
}   // close_preserving_errno

// SO_RCVTIMEO of `ms` milliseconds on `fd` (0 = none). on linux it bounds
// both recv() and accept(), which then fail with EAGAIN
int set_rcvtimeo(int fd, int ms) {
    if (fd == -1 || ms < 0) {
        errno = (fd == -1) ? EBADF : EINVAL;
        return -1;
    }
    struct timeval tv{};
    tv.tv_sec  = ms / 1000;
    tv.tv_usec = (ms % 1000) * 1000;
    return setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
}   // set_rcvtimeo

} // namespace


int resolve_host(const char* host, struct in_addr* addr) {

    // `&addr->s_addr` is the same as `&(addr->s_addr)`. `&` doesn't
    // dereference addr but instead gets the pointer for s_addr
    int err = inet_pton(AF_INET, host, &addr->s_addr);

    // the conditional is for translating return codes; success for inet_pton
    // is 1 upon sucess
    if (err != 1) return -1;
    return 0;
}   // resolve_host

/****************************************************************************
 * TcpStream class
 ****************************************************************************/

TcpStream::~TcpStream() {
    if (sock_desc_ != -1) close(sock_desc_);
}   // ~TcpStream

TcpStream::TcpStream(int sock_desc, const struct sockaddr_in& addr)
    : sock_desc_(sock_desc),
      peer_ip_(addr.sin_addr.s_addr),
      peer_port_(addr.sin_port)
{}  // TcpStream

TcpStream::TcpStream(TcpStream&& other) noexcept
    : sock_desc_(other.sock_desc_),
      peer_ip_(other.peer_ip_),
      peer_port_(other.peer_port_)
{other.sock_desc_ = -1;}    // TcpStream::TcpStream

TcpStream& TcpStream::operator=(TcpStream&& other) noexcept {
    if (this != &other) {
        if (sock_desc_ != -1) close(sock_desc_);
        sock_desc_ = other.sock_desc_;
        peer_ip_ = other.peer_ip_;
        peer_port_ = other.peer_port_;
        other.sock_desc_ = -1;
    }
    return *this;
}   // TcpStream::operator

ssize_t TcpStream::send_all(const char* buffer, size_t len) {

    // a single send() may possibly accept only part of the buffer, so 
    // progress is tracked across calls
    size_t total_write = 0;     // bytes successfully sent so far
    size_t bytes_remain = len;  // bytes still left to send
    ssize_t n = 0;              // bytes accepted by the most recent send()

    while (total_write < len) {

        // resume from where the last call left off: `buffer+total_write` is
        // the first unsent byte, and `bytes_remain` is how many are left
        //
        // MSG_NOSIGNAL: writing to a peer that already closed normally raises
        // SIGPIPE, which kills the whole process by default. with this flag,
        // send() instead returns -1 with errno set to EPIPE
        n = send(sock_desc_, (buffer+total_write), bytes_remain, MSG_NOSIGNAL);

        // a failure means the full `len` bytes will never be sent, so report
        // -1 rather than a partial count; errno holds the reason
        if (n == -1) return -1;

        // n may be less than bytes_remain; advance the offset and shrink the
        // remainder by however much was actually sent
        total_write += static_cast<size_t>(n);
        bytes_remain -= static_cast<size_t>(n);
    }

    return static_cast<ssize_t>(total_write);
}   // send_all

ssize_t TcpStream::recv_all(char* buffer, size_t len) {

    size_t total_read = 0; // bytes received thus far

    while (total_read < len) {
        ssize_t bytes_received = recv(sock_desc_, (buffer+total_read),
                                     (len-total_read), 0);

        // recv() returns -1 on error and 0 if the peer closed the connection.
        // a close before any byte of this request arrived is a clean
        // disconnect (0); anything else means the full `len` bytes will never
        // arrive, so give up
        if (bytes_received == 0 && total_read == 0) return 0;
        if (bytes_received <= 0) return -1;

        total_read += bytes_received;
    }

    return total_read;
}   // recv_all

in_addr_t TcpStream::get_peer_ip() const {
    return peer_ip_;
}   // get_peer_ip

in_port_t TcpStream::get_peer_port() const {
    return peer_port_;
}   // get_peer_port

int TcpStream::local_port() const {
    struct sockaddr_in addr{};
    socklen_t len = sizeof(addr);
    if (getsockname(sock_desc_, (struct sockaddr*)&addr, &len) == -1)
        return -1;
    return ntohs(addr.sin_port);
}   // local_port

int TcpStream::shutdown() {

    // SHUT_RDWR rather than close(): closing a descriptor another thread is
    // reading from is a race (the number could be reused), shutting it down
    // is not
    if (sock_desc_ == -1) {
        errno = EBADF;
        return -1;
    }
    return ::shutdown(sock_desc_, SHUT_RDWR);
}   // TcpStream::shutdown

int TcpStream::shutdown_write() {
    if (sock_desc_ == -1) {
        errno = EBADF;
        return -1;
    }
    return ::shutdown(sock_desc_, SHUT_WR);
}   // TcpStream::shutdown_write

int TcpStream::set_recv_timeout(int ms) {
    return set_rcvtimeo(sock_desc_, ms);
}   // TcpStream::set_recv_timeout


/****************************************************************************
 * TcpAccepter class
 ****************************************************************************/

TcpAccepter::~TcpAccepter() {
    if (listen_sock_desc_ != -1) close(listen_sock_desc_);
}   // TcpAccepter::~TcpAccepter

TcpAccepter::TcpAccepter(int port, const char* addr) {

    TcpAccepter::listen_sock_desc_ = -1;    // listening socket not yet in use

    // in_addr is already a structure w a single member for storing 
    // the resolved 32b ipv4 address
    //
    // should there be no addr provided, the assumption should be that any
    // addr is fine
    struct in_addr resolved_addr;
    if (addr[0] == '\0') local_ip_ = INADDR_ANY;
    else {
        if (resolve_host(addr, &resolved_addr) != 0)
            throw std::system_error(EINVAL, std::generic_category(),
                                    "TcpAccepter: invalid IPv4 address");
        local_ip_ = resolved_addr.s_addr;
    }

    // converts computer byte order ot network byte order
    TcpAccepter::local_port_ = htons(static_cast<uint16_t>(port));

    TcpAccepter::is_listening_ = false;
}   // TcpAccepter::TcpAccepter

TcpAccepter::TcpAccepter(TcpAccepter&& other) noexcept
    : listen_sock_desc_(other.listen_sock_desc_),
      local_ip_(other.local_ip_),
      local_port_(other.local_port_),
      is_listening_(other.is_listening_)
{other.listen_sock_desc_ = -1; other.is_listening_ = false;}
                                                // TcpAccepter::TcpAccepter

TcpAccepter& TcpAccepter::operator=(TcpAccepter&& other) noexcept {
    if (this != &other) {
        if (listen_sock_desc_ != -1) close(listen_sock_desc_);
        listen_sock_desc_ = other.listen_sock_desc_;
        local_ip_ = other.local_ip_;
        local_port_ = other.local_port_;
        is_listening_ = other.is_listening_;
        other.listen_sock_desc_ = -1;
        other.is_listening_ = false;
    }
    return *this;
}   // TcpAccepter::operator

int TcpAccepter::start() {

    // AF_INET describes the address family as ipv4
    TcpAccepter::listen_sock_desc_ = socket(AF_INET, SOCK_STREAM, 0);
    if (listen_sock_desc_ == -1) return -1;

    struct sockaddr_in server_addr;
    memset(&server_addr, 0, sizeof(server_addr));
    server_addr.sin_family = AF_INET;
    server_addr.sin_addr.s_addr = local_ip_;
    server_addr.sin_port   = local_port_;

    int reuse_addr = 1;     // enable SO_REUSEADDR
    int sockopt_status = setsockopt(listen_sock_desc_,
                                    SOL_SOCKET,
                                    SO_REUSEADDR,
                                    &reuse_addr,
                                    sizeof(reuse_addr));
    if (sockopt_status == -1) {
        // release the socket but keep errno intact for the caller
        close_preserving_errno(listen_sock_desc_);
        return -1;
    }

    int bind_status = ::bind(listen_sock_desc_,
                            (struct sockaddr*)&server_addr,
                            sizeof(server_addr));
    if (bind_status == -1) {
        close_preserving_errno(listen_sock_desc_);
        return -1;
    }

    int listen_status = ::listen(listen_sock_desc_, 9);
    if (listen_status == -1) {
        close_preserving_errno(listen_sock_desc_);
        return -1;
    }

    TcpAccepter::is_listening_ = true;

    return 0;
}   // TcpAccepter::start

TcpStream TcpAccepter::accept() {

    struct sockaddr_in client_addr{};
    socklen_t addr_len = sizeof(client_addr);
    int client_sock = ::accept(listen_sock_desc_,
                              (struct sockaddr*)&client_addr,
                              &addr_len);

      if (client_sock == -1)
          throw std::system_error(errno, std::generic_category(), "accept");

    // hands the created connection to TcpStream class
    TcpStream stream(client_sock, client_addr);
    return stream;
}   // TcpAccepter::accept

int TcpAccepter::stop() {

    if (listen_sock_desc_ == -1) {
        errno = EBADF;
        return -1;
    }

    // on linux, shutdown() on a listening socket wakes a blocked accept()
    // with EINVAL, which close() alone is not guaranteed to do
    is_listening_ = false;
    return ::shutdown(listen_sock_desc_, SHUT_RDWR);
}   // TcpAccepter::stop

int TcpAccepter::set_timeout(int ms) {
    return set_rcvtimeo(listen_sock_desc_, ms);
}   // TcpAccepter::set_timeout


/****************************************************************************
 * TcpConnector class
 ****************************************************************************/

TcpStream TcpConnector::connect(int port, const char* server) {

    struct in_addr resolved_addr;
    int resolve_status = resolve_host(server, &resolved_addr);
    if (resolve_status != 0)
        throw std::system_error(EINVAL, std::generic_category(),
                                "connect(): invalid IPv4 address");

    struct sockaddr_in server_addr;
    memset(&server_addr, 0, sizeof(server_addr));
    server_addr.sin_family = AF_INET;
    server_addr.sin_addr.s_addr = resolved_addr.s_addr;
    server_addr.sin_port   = htons(static_cast<uint16_t>(port));

    int server_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (server_fd == -1)
        throw std::system_error(errno, std::generic_category(), "socket");

    // creates the actual connection given the information retrieved prior
    //
    // :: is needed as the class also has a `connect` method when kernel's 
    // connect(). Additionally, need to cast `server_addr` bc connect() expects
    // a generic struct rather than one defined by `sockaddr_in`
    if (::connect(server_fd, (struct sockaddr*)&server_addr,
                  sizeof(server_addr)) == -1) {
        close_preserving_errno(server_fd);
        throw std::system_error(errno, std::generic_category(), "connect");
    }

    // hands the created connection to TcpStream class
    TcpStream stream(server_fd, server_addr);
    return stream;
}   // TcpConnector::connect

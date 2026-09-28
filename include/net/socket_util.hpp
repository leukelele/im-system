#pragma once

#include <netinet/in.h>

class TcpAccepter;
class TcpConnector;

class TcpStream {
    public:
        ~TcpStream();

        // the classes that will initiate `TcpStream`
        friend class TcpAccepter;
        friend class TcpConnector;

        // given an established connection, the `send_all` and `recv_all` are
        // for exchanges of data between the two endpoints
        //
        // `ssize_t` and `size_t` are tied to the platform where the program is
        // being ran. It represents the largest obj the platform can support.
        ssize_t send_all(char* buffer, size_t len);
        ssize_t recv_all(char* buffer, size_t len);

        // the `const()` after the param list is to prevent the functions from
        // modifying content
        in_addr_t get_peer_ip() const;
        in_port_t get_peer_port() const;

    private:
        int sock_desc_;
        in_addr_t peer_ip_;
        in_port_t peer_port_;

        // defining the constructor in private is a precaution. This is to
        // prevent half-initialized TcpStreams with garbage. The idea is that
        // only `TcpAcceptor` and `TcpConnector` can start a stream.
        //
        // `const` ensures that the function will not modify the struct, and
        // the struct will be passed by reference
        TcpStream() = delete;
        TcpStream(int sock_desc, const struct sockaddr_in& addr);

        // The difference between cosntructor and assignment is as follows:
        //
        // TcpStream b = a;   // copy CONSTRUCTOR (b doesn't exist yet)
        // b = a;             // copy ASSIGNMENT (b already exists)
        //
        // `noexcept` is a precaution. Should some error occur somewhere
        // within the program with moving stream, the usual fallback by the
        // compiler would be to copy but that has been removed altogether in
        // the following block. Program will terminate if issues with this
        // functions occur.
        //
        // tentatively no `const` as there is a potential need to modify values
        // when moving
        TcpStream(TcpStream&& stream) noexcept;
        TcpStream& operator=(TcpStream&& stream) noexcept;

        // this is to avoid two copies of the same class instance. By having
        // copies, both instances will be pointed towards the same stream
        // which may result in unexpected situations or problems. Best to avoid
        // that.
        TcpStream(const TcpStream&) = delete;
        TcpStream& operator=(const TcpStream&) = delete;
};

class TcpAccepter {
    public:
        ~TcpAccepter();

        // empty string meeans no need to bind to a particular interface but
        // listen to all
        TcpAccepter(int port, const char* addr="");

        // this is for setting up the server and accepting connections from
        // client device
        int       start();
        TcpStream accept();

    private:
        int listen_sock_desc_;
        in_addr_t local_ip_;
        in_port_t local_port_;
        bool is_listening_;

        // prevent accidental externsl calls for TcpAccepter with garbage
        TcpAccepter() = delete;

        TcpAccepter(TcpAccepter&& other) noexcept;
        TcpAccepter& operator=(TcpAccepter&& other) noexcept;

        TcpAccepter(const TcpAccepter&) = delete;
        TcpAccepter& operator=(const TcpAccepter&) = delete;
};

class TcpConnector {
    public:
        // this is for client device. connector needs port and takes server
        // string (DNS, ip addr, etc.) and will resolve it.
        TcpStream connect(int port, const char* server);

    private:
        int resolveHost(const char* host, struct in_addr* addr);
};

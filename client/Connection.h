// Connection.h
// The TCP connection to the server with Winsock2, and two helpers for the
// protocol: send_request() and receive_response().
//
// Checks:
//   - connect has a timeout, and also send and recv, so the client doesn't
//     get stuck if the server doesn't answer
//   - send_all() sends in a loop until all the bytes are sent
//   - receive_exact() reads until we have all the bytes, finds when the
//     server disconnects in the middle, and doesn't accept huge sizes
//   - receive_response() checks the 7 byte header before reading the payload
//   - after any error the socket is closed, and the client connects again
//   - the destructor always closes the socket and Winsock
//
// windows.h is not included here (the socket is saved as a number),
// so it doesn't get into the other files.
#pragma once

#include "Protocol.h"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <string>

namespace net {

const std::chrono::milliseconds DEFAULT_CONNECT_TIMEOUT{10'000};
const std::chrono::milliseconds DEFAULT_IO_TIMEOUT{60'000};
const std::size_t IO_CHUNK_SIZE    = 64 * 1024;     // max for one send() or recv()
const std::size_t MAX_RECEIVE_SIZE = 1024 * 1024;   // max for one read

// network error: refused, timeout, the server closed the connection ...
class ConnectionError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

// a full response from the server, after we checked it
struct Response {
    protocol::ResponseHeader header;
    protocol::Bytes          payload;   // header.payload_size bytes

    [[nodiscard]] protocol::ResponseCode code() const noexcept {
        return static_cast<protocol::ResponseCode>(header.code);
    }
};

// one TCP connection to the server
class Connection {
public:
    explicit Connection(std::chrono::milliseconds connect_timeout = DEFAULT_CONNECT_TIMEOUT,
                        std::chrono::milliseconds io_timeout = DEFAULT_IO_TIMEOUT);
    ~Connection();

    Connection(const Connection&) = delete;
    Connection& operator=(const Connection&) = delete;
    Connection(Connection&& other) noexcept;
    Connection& operator=(Connection&& other) noexcept;

    // connect to an IPv4 address. closes the old connection first
    void connect(const std::string& ipv4, std::uint16_t port);
    void close() noexcept;
    [[nodiscard]] bool is_connected() const noexcept;

    // send and receive bytes. on error they close the socket and throw ConnectionError
    void send_all(protocol::ByteView data);
    [[nodiscard]] protocol::Bytes receive_exact(std::size_t size);

    // for the protocol
    void send_request(const protocol::ClientId& client_id, protocol::RequestCode code,
                      protocol::ByteView payload);
    // throws ConnectionError if the network fails and ProtocolError if the
    // header is bad. in both cases the connection is closed
    [[nodiscard]] Response receive_response();

private:
    static const std::uintptr_t NO_SOCKET = ~std::uintptr_t{0};   // same as INVALID_SOCKET

    std::uintptr_t            socket_ = NO_SOCKET;
    std::chrono::milliseconds connect_timeout_;
    std::chrono::milliseconds io_timeout_;
};

}  // namespace net

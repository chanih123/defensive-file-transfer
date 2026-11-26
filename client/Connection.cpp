// Connection.cpp
// The connection to the server with Winsock2 (see Connection.h)
#include "Connection.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>

#include <algorithm>
#include <climits>
#include <utility>

#ifdef _MSC_VER
#pragma comment(lib, "Ws2_32.lib")   // so we don't need to add it in the project settings
#endif

namespace net {

namespace {

const WORD WINSOCK_VERSION_REQUESTED = MAKEWORD(2, 2);
const long MS_PER_SECOND = 1000;
const long US_PER_MS     = 1000;

static_assert(sizeof(SOCKET) == sizeof(std::uintptr_t), "SOCKET must fit the stored handle");

// calls WSAStartup at the start and WSACleanup at the end, only once
class WinsockLibrary {
public:
    WinsockLibrary() noexcept {
        WSADATA data{};
        error_ = WSAStartup(WINSOCK_VERSION_REQUESTED, &data);
    }
    ~WinsockLibrary() {
        if (error_ == 0) WSACleanup();
    }
    WinsockLibrary(const WinsockLibrary&) = delete;
    WinsockLibrary& operator=(const WinsockLibrary&) = delete;
    [[nodiscard]] int error() const noexcept { return error_; }

private:
    int error_ = 0;
};

void ensure_winsock() {
    static const WinsockLibrary library;
    if (library.error() != 0) {
        throw ConnectionError("cannot initialise Winsock (error " + std::to_string(library.error()) + ")");
    }
}

// a message that is easy to understand for common errors
[[nodiscard]] std::string describe_error(int code) {
    switch (code) {
        case WSAECONNREFUSED: return "connection refused - is the server running on that port?";
        case WSAETIMEDOUT:    return "timed out - the server did not respond";
        case WSAECONNRESET:   return "connection reset by the server";
        case WSAECONNABORTED: return "connection aborted";
        case WSAEHOSTUNREACH: return "host unreachable";
        case WSAENETUNREACH:  return "network unreachable";
        case WSAENETDOWN:     return "network is down";
        default:              return "Winsock error " + std::to_string(code);
    }
}

[[nodiscard]] SOCKET to_socket(std::uintptr_t handle) noexcept { return static_cast<SOCKET>(handle); }

// closes the socket at the end, unless we called release() (used in connect)
class SocketGuard {
public:
    explicit SocketGuard(SOCKET s) noexcept : s_(s) {}
    ~SocketGuard() {
        if (s_ != INVALID_SOCKET) closesocket(s_);
    }
    SocketGuard(const SocketGuard&) = delete;
    SocketGuard& operator=(const SocketGuard&) = delete;
    [[nodiscard]] SOCKET get() const noexcept { return s_; }
    SOCKET release() noexcept { return std::exchange(s_, INVALID_SOCKET); }

private:
    SOCKET s_;
};

void set_blocking(SOCKET s, bool blocking) {
    u_long non_blocking = blocking ? 0 : 1;
    if (ioctlsocket(s, FIONBIO, &non_blocking) == SOCKET_ERROR) {
        throw ConnectionError("cannot change socket mode: " + describe_error(WSAGetLastError()));
    }
}

void set_timeouts(SOCKET s, std::chrono::milliseconds timeout) {
    const auto ms = static_cast<DWORD>(std::clamp<long long>(timeout.count(), 1, LONG_MAX));
    const auto* raw = reinterpret_cast<const char*>(&ms);   // setsockopt needs char*
    if (setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, raw, sizeof(ms)) == SOCKET_ERROR ||
        setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, raw, sizeof(ms)) == SOCKET_ERROR) {
        throw ConnectionError("cannot set socket timeouts: " + describe_error(WSAGetLastError()));
    }
    const BOOL no_delay = TRUE;   // send small messages right away
    setsockopt(s, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&no_delay), sizeof(no_delay));
}

}  // namespace

// ===== create, move and close =====
Connection::Connection(std::chrono::milliseconds connect_timeout, std::chrono::milliseconds io_timeout)
    : connect_timeout_(connect_timeout), io_timeout_(io_timeout) {}

Connection::~Connection() { close(); }

Connection::Connection(Connection&& other) noexcept
    : socket_(std::exchange(other.socket_, NO_SOCKET)),
      connect_timeout_(other.connect_timeout_),
      io_timeout_(other.io_timeout_) {}

Connection& Connection::operator=(Connection&& other) noexcept {
    if (this != &other) {
        close();
        socket_ = std::exchange(other.socket_, NO_SOCKET);
        connect_timeout_ = other.connect_timeout_;
        io_timeout_ = other.io_timeout_;
    }
    return *this;
}

bool Connection::is_connected() const noexcept { return socket_ != NO_SOCKET; }

void Connection::close() noexcept {
    if (socket_ != NO_SOCKET) {
        closesocket(to_socket(socket_));
        socket_ = NO_SOCKET;
    }
}

// ===== connect with timeout =====
void Connection::connect(const std::string& ipv4, std::uint16_t port) {
    ensure_winsock();
    close();
    if (port == 0) throw ConnectionError("invalid port 0");

    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(port);
    if (inet_pton(AF_INET, ipv4.c_str(), &address.sin_addr) != 1) {
        throw ConnectionError("invalid IPv4 address \"" + ipv4 + "\"");
    }

    SocketGuard guard(socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
    if (guard.get() == INVALID_SOCKET) {
        throw ConnectionError("cannot create socket: " + describe_error(WSAGetLastError()));
    }

    // non blocking connect, and then select() waits up to connect_timeout_
    set_blocking(guard.get(), false);
    const auto* sa = reinterpret_cast<const sockaddr*>(&address);   // connect needs this cast
    if (::connect(guard.get(), sa, sizeof(address)) == SOCKET_ERROR) {
        const int err = WSAGetLastError();
        if (err != WSAEWOULDBLOCK) {
            throw ConnectionError("cannot connect to " + ipv4 + ":" + std::to_string(port) + ": " +
                                  describe_error(err));
        }
        fd_set writable, failed;
        FD_ZERO(&writable);
        FD_ZERO(&failed);
        FD_SET(guard.get(), &writable);
        FD_SET(guard.get(), &failed);
        const long long ms = connect_timeout_.count();
        timeval tv{};
        tv.tv_sec = static_cast<long>(ms / MS_PER_SECOND);
        tv.tv_usec = static_cast<long>((ms % MS_PER_SECOND) * US_PER_MS);

        const int ready = select(0, nullptr, &writable, &failed, &tv);
        if (ready == 0) {
            throw ConnectionError("cannot connect to " + ipv4 + ":" + std::to_string(port) +
                                  ": " + describe_error(WSAETIMEDOUT));
        }
        int so_error = 0;
        int len = sizeof(so_error);
        getsockopt(guard.get(), SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&so_error), &len);
        if (ready == SOCKET_ERROR || FD_ISSET(guard.get(), &failed) || so_error != 0) {
            const int code = (ready == SOCKET_ERROR) ? WSAGetLastError() : (so_error ? so_error : WSAECONNREFUSED);
            throw ConnectionError("cannot connect to " + ipv4 + ":" + std::to_string(port) + ": " +
                                  describe_error(code));
        }
    }
    set_blocking(guard.get(), true);
    set_timeouts(guard.get(), io_timeout_);
    socket_ = static_cast<std::uintptr_t>(guard.release());
}

// ===== send and receive =====
void Connection::send_all(protocol::ByteView data) {
    if (!is_connected()) throw ConnectionError("not connected to the server");
    std::size_t sent = 0;
    while (sent < data.size()) {
        const int chunk = static_cast<int>(std::min(data.size() - sent, IO_CHUNK_SIZE));   // max 64KB
        const int n = send(to_socket(socket_), reinterpret_cast<const char*>(data.data() + sent), chunk, 0);
        if (n == SOCKET_ERROR || n <= 0) {
            const int err = WSAGetLastError();
            close();
            throw ConnectionError("sending to the server failed: " + describe_error(err));
        }
        sent += static_cast<std::size_t>(n);
    }
}

protocol::Bytes Connection::receive_exact(std::size_t size) {
    if (!is_connected()) throw ConnectionError("not connected to the server");
    if (size > MAX_RECEIVE_SIZE) {
        close();
        throw ConnectionError("refusing to receive " + std::to_string(size) + " bytes (limit " +
                              std::to_string(MAX_RECEIVE_SIZE) + ")");
    }
    protocol::Bytes buffer(size);
    std::size_t received = 0;
    while (received < size) {
        const int chunk = static_cast<int>(std::min(size - received, IO_CHUNK_SIZE));
        const int n = recv(to_socket(socket_), reinterpret_cast<char*>(buffer.data() + received), chunk, 0);
        if (n == 0) {
            close();
            throw ConnectionError("the server closed the connection (after " + std::to_string(received) +
                                  " of " + std::to_string(size) + " bytes)");
        }
        if (n == SOCKET_ERROR || n < 0) {
            const int err = WSAGetLastError();
            close();
            throw ConnectionError("receiving from the server failed: " + describe_error(err));
        }
        received += static_cast<std::size_t>(n);
    }
    return buffer;
}

// ===== protocol =====
void Connection::send_request(const protocol::ClientId& client_id, protocol::RequestCode code,
                              protocol::ByteView payload) {
    const protocol::Bytes request = protocol::build_request(client_id, code, payload);
    send_all(request);
}

Response Connection::receive_response() {
    const protocol::Bytes raw = receive_exact(protocol::RESPONSE_HEADER_SIZE);
    Response response;
    try {
        response.header = protocol::parse_response_header(raw);   // checks the header first
    } catch (const protocol::ProtocolError&) {
        close();   // we can't trust the rest of the data
        throw;
    }
    response.payload = receive_exact(response.header.payload_size);   // max 279 bytes, already checked
    return response;
}

}  // namespace net

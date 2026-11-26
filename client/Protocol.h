// Protocol.h
// Constants and helpers for the protocol between the client and the server.
// The sizes here must be the same as in server.py.
// All numbers are little endian. We write them byte by byte with shifts,
// so we don't depend on struct padding or on the computer.
// Every read from a buffer checks the bounds first, and every string is
// checked before we write it.
#pragma once

#include <algorithm>
#include <array>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace protocol {

// types
using Byte     = std::uint8_t;
using Bytes    = std::vector<Byte>;
using ByteView = std::span<const Byte>;

// versions
const std::uint8_t  CLIENT_VERSION = 3;
const std::uint8_t  SERVER_VERSION = 3;

// general
const unsigned    BITS_PER_BYTE = 8;
const unsigned    BYTE_MASK     = 0xFFu;

// field sizes
const std::size_t CLIENT_ID_SIZE         = 16;
const std::size_t CLIENT_ID_HEX_LENGTH   = CLIENT_ID_SIZE * 2;   // 2 hex chars for a byte
const std::size_t VERSION_FIELD_SIZE     = 1;
const std::size_t CODE_FIELD_SIZE        = 2;
const std::size_t PAYLOAD_SIZE_FIELD_SIZE = 4;
const std::size_t CONTENT_SIZE_FIELD_SIZE = 4;
const std::size_t ORIG_SIZE_FIELD_SIZE   = 4;
const std::size_t PACKET_NUM_FIELD_SIZE  = 2;
const std::size_t CKSUM_FIELD_SIZE       = 4;
const std::size_t NAME_SIZE              = 255;  // with the '\0'
const std::size_t FILE_NAME_SIZE         = 255;  // with the '\0'
const std::size_t MAX_NAME_LENGTH        = NAME_SIZE - 1;
const std::size_t MAX_CLIENT_NAME_LENGTH = 100;            // limit from the assignment
const std::size_t MAX_FILE_NAME_LENGTH   = FILE_NAME_SIZE - 1;
// the server saves the file in "received_files/<32 hex>/<name>" and this path
// must be max 255 chars, so the name can be 255 - 15 - 32 - 1 = 207
const std::size_t SERVER_MAX_PATH_LENGTH = 255;
const std::size_t PATH_SEPARATOR_LENGTH  = 1;   // the '/' after the ID
// constexpr and not const, because we use its size() to calculate the next constant
inline constexpr std::string_view SERVER_STORAGE_PREFIX = "received_files/";
const std::size_t MAX_UPLOAD_NAME_LENGTH = SERVER_MAX_PATH_LENGTH - SERVER_STORAGE_PREFIX.size() -
                                           CLIENT_ID_HEX_LENGTH - PATH_SEPARATOR_LENGTH;
static_assert(MAX_UPLOAD_NAME_LENGTH == 207);
const std::size_t RSA_KEY_BITS           = 1024;
const std::size_t PUBLIC_KEY_SIZE        = 160;  // RSA 1024 public key
const std::size_t ENCRYPTED_AES_KEY_SIZE = RSA_KEY_BITS / 8;  // 128
const std::size_t AES_KEY_SIZE           = 32;   // AES-256
const std::size_t AES_BLOCK_SIZE         = 16;

using ClientId = std::array<Byte, CLIENT_ID_SIZE>;

// header sizes
// request: ClientID(16) | Version(1) | Code(2) | PayloadSize(4)
const std::size_t REQUEST_HEADER_SIZE =
    CLIENT_ID_SIZE + VERSION_FIELD_SIZE + CODE_FIELD_SIZE + PAYLOAD_SIZE_FIELD_SIZE;  // 23
// response: Version(1) | Code(2) | PayloadSize(4)
const std::size_t RESPONSE_HEADER_SIZE =
    VERSION_FIELD_SIZE + CODE_FIELD_SIZE + PAYLOAD_SIZE_FIELD_SIZE;                   // 7
// where every field is in the response header
const std::size_t RESPONSE_VERSION_OFFSET      = 0;
const std::size_t RESPONSE_CODE_OFFSET         = RESPONSE_VERSION_OFFSET + VERSION_FIELD_SIZE;
const std::size_t RESPONSE_PAYLOAD_SIZE_OFFSET = RESPONSE_CODE_OFFSET + CODE_FIELD_SIZE;

// start of 828: ContentSize(4) | OrigFileSize(4) | PacketNum(2) | TotalPackets(2) | FileName(255)
const std::size_t SEND_FILE_PREFIX_SIZE = CONTENT_SIZE_FIELD_SIZE + ORIG_SIZE_FIELD_SIZE +
                                                     2 * PACKET_NUM_FIELD_SIZE + FILE_NAME_SIZE;  // 267
// 1603: ClientID(16) | ContentSize(4) | FileName(255) | Cksum(4)
const std::size_t CRC_RESPONSE_SIZE =
    CLIENT_ID_SIZE + CONTENT_SIZE_FIELD_SIZE + FILE_NAME_SIZE + CKSUM_FIELD_SIZE;    // 279
// 1602 and 1605: ClientID(16) | EncryptedAESKey(128)
const std::size_t KEY_RESPONSE_SIZE = CLIENT_ID_SIZE + ENCRYPTED_AES_KEY_SIZE;  // 144

// limits
const std::uint32_t MAX_FILE_SIZE      = 64u * 1024u * 1024u;  // same as the server
const std::size_t   PACKET_CONTENT_SIZE = 64u * 1024u;         // encrypted data in one packet
const int           MAX_CRC_RETRIES    = 3;                    // 901 3 times, then 902
const int           MAX_ERROR_RETRIES  = 3;  // how many times to try again after an error
// the biggest response payload we accept from the server
const std::size_t   MAX_RESPONSE_PAYLOAD = CRC_RESPONSE_SIZE;

static_assert(PACKET_CONTENT_SIZE % AES_BLOCK_SIZE == 0, "packet content must be whole AES blocks");
// the number of packets of the biggest file must fit in 2 bytes
static_assert((MAX_FILE_SIZE / AES_BLOCK_SIZE + 1) * AES_BLOCK_SIZE / PACKET_CONTENT_SIZE + 1
                  <= std::numeric_limits<std::uint16_t>::max(),
              "MAX_FILE_SIZE / PACKET_CONTENT_SIZE would overflow the TotalPackets field");

// request codes of the client
enum class RequestCode : std::uint16_t {
    Register       = 825,
    SendPublicKey  = 826,
    Reconnect      = 827,
    SendFile       = 828,
    CrcOk          = 900,
    CrcRetry       = 901,
    CrcFailAbort   = 902,
};

// response codes of the server
enum class ResponseCode : std::uint16_t {
    RegisterOk        = 1600,
    RegisterFailed    = 1601,
    PublicKeyReceived = 1602,
    FileReceivedCrc   = 1603,
    MessageAck        = 1604,
    ReconnectOk       = 1605,
    ReconnectDenied   = 1606,
    GeneralError      = 1607,
};

// the payload size the server must send for every response code.
// nullopt means the code is unknown
[[nodiscard]] constexpr std::optional<std::size_t> expected_payload_size(std::uint16_t code) noexcept {
    switch (static_cast<ResponseCode>(code)) {
        case ResponseCode::RegisterOk:        return CLIENT_ID_SIZE;
        case ResponseCode::RegisterFailed:    return 0;
        case ResponseCode::PublicKeyReceived: return KEY_RESPONSE_SIZE;
        case ResponseCode::FileReceivedCrc:   return CRC_RESPONSE_SIZE;
        case ResponseCode::MessageAck:        return CLIENT_ID_SIZE;
        case ResponseCode::ReconnectOk:       return KEY_RESPONSE_SIZE;
        case ResponseCode::ReconnectDenied:   return CLIENT_ID_SIZE;
        case ResponseCode::GeneralError:      return 0;
    }
    return std::nullopt;
}

// error in the data of the protocol
class ProtocolError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

// little endian read and write
template <typename T>
concept WireInt = std::same_as<T, std::uint8_t> || std::same_as<T, std::uint16_t> ||
                  std::same_as<T, std::uint32_t>;

// add value to the end of out, in little endian
template <WireInt T>
void write_le(Bytes& out, T value) {
    for (std::size_t i = 0; i < sizeof(T); ++i) {
        out.push_back(static_cast<Byte>((value >> (BITS_PER_BYTE * i)) & BYTE_MASK));
    }
}

// read a little endian number from offset. throws if it is out of the buffer
template <WireInt T>
[[nodiscard]] T read_le(ByteView in, std::size_t offset) {
    if (offset > in.size() || in.size() - offset < sizeof(T)) {  // written like this to avoid overflow
        throw ProtocolError("read_le: field exceeds buffer bounds");
    }
    T value = 0;
    for (std::size_t i = 0; i < sizeof(T); ++i) {
        value = static_cast<T>(value | (static_cast<T>(in[offset + i]) << (BITS_PER_BYTE * i)));
    }
    return value;
}

// returns a part of the buffer, with bounds check
[[nodiscard]] inline ByteView slice(ByteView in, std::size_t offset, std::size_t length) {
    if (offset > in.size() || in.size() - offset < length) {
        throw ProtocolError("slice: range exceeds buffer bounds");
    }
    return in.subspan(offset, length);
}

inline void append(Bytes& out, ByteView data) {
    out.insert(out.end(), data.begin(), data.end());
}

// checking strings
[[nodiscard]] constexpr bool is_printable_ascii(char c) noexcept {
    return c >= ' ' && c <= '~';   // from space to '~' in the ASCII table
}

// client name: 1 to 100 printable ASCII chars, not only spaces
[[nodiscard]] inline bool is_valid_name(std::string_view name) noexcept {
    static_assert(MAX_CLIENT_NAME_LENGTH <= MAX_NAME_LENGTH);
    if (name.empty() || name.size() > MAX_CLIENT_NAME_LENGTH) return false;
    if (!std::all_of(name.begin(), name.end(), is_printable_ascii)) return false;
    return std::any_of(name.begin(), name.end(), [](char c) { return c != ' '; });
}

// file name: same rules as validate_file_name() in server.py,
// so we find a bad name here and don't send it to the server
[[nodiscard]] inline bool is_valid_file_name(std::string_view name) noexcept {
    auto is_alnum = [](char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
    };
    auto is_allowed = [&](char c) {
        return is_alnum(c) || c == ' ' || c == '_' || c == '.' || c == '(' || c == ')' || c == '-';
    };
    if (name.empty() || name.size() > MAX_UPLOAD_NAME_LENGTH) return false;
    if (!is_alnum(name.front())) return false;
    if (!std::all_of(name.begin(), name.end(), is_allowed)) return false;
    if (name.back() == '.' || name.back() == ' ') return false;

    // names that windows doesn't allow (CON, NUL, COM1 ...), checked before the first '.'
    const std::size_t NUMBERED_DEVICE_LENGTH = 4;   // COM1-COM9 and LPT1-LPT9
    const std::size_t DEVICE_DIGIT_INDEX = NUMBERED_DEVICE_LENGTH - 1;
    std::string stem(name.substr(0, name.find('.')));
    std::transform(stem.begin(), stem.end(), stem.begin(),
                   [](char c) { return (c >= 'a' && c <= 'z') ? static_cast<char>(c - 'a' + 'A') : c; });
    if (stem == "CON" || stem == "PRN" || stem == "AUX" || stem == "NUL") return false;
    if (stem.size() == NUMBERED_DEVICE_LENGTH && (stem.starts_with("COM") || stem.starts_with("LPT")) &&
        stem[DEVICE_DIGIT_INDEX] >= '1' && stem[DEVICE_DIGIT_INDEX] <= '9') {
        return false;
    }
    return true;
}

// strings with a fixed size
// write text to a field of field_size bytes: the text, '\0' and then zeros.
// throws if the text is too long or has '\0' inside it
inline void write_fixed_string(Bytes& out, std::string_view text, std::size_t field_size) {
    if (field_size == 0 || text.size() >= field_size) {
        throw ProtocolError("write_fixed_string: string too long for field");
    }
    if (text.find('\0') != std::string_view::npos) {
        throw ProtocolError("write_fixed_string: embedded NUL");
    }
    out.insert(out.end(), text.begin(), text.end());
    out.insert(out.end(), field_size - text.size(), Byte{0});
}

// read a string from a fixed field. the '\0' must be inside the field,
// and what comes after it is ignored
[[nodiscard]] inline std::string read_fixed_string(ByteView field) {
    const auto nul = std::find(field.begin(), field.end(), Byte{0});
    if (nul == field.end()) {
        throw ProtocolError("read_fixed_string: missing NUL terminator");
    }
    return std::string(field.begin(), nul);
}

// headers
// build a full request: header + payload
[[nodiscard]] inline Bytes build_request(const ClientId& client_id, RequestCode code, ByteView payload) {
    if (payload.size() > std::numeric_limits<std::uint32_t>::max()) {
        throw ProtocolError("build_request: payload too large");
    }
    Bytes out;
    out.reserve(REQUEST_HEADER_SIZE + payload.size());
    append(out, client_id);
    write_le<std::uint8_t>(out, CLIENT_VERSION);
    write_le<std::uint16_t>(out, static_cast<std::uint16_t>(code));
    write_le<std::uint32_t>(out, static_cast<std::uint32_t>(payload.size()));
    append(out, payload);
    return out;
}

// the header of a response from the server
struct ResponseHeader {
    std::uint8_t  version{};
    std::uint16_t code{};
    std::uint32_t payload_size{};
};

// read and check the 7 byte header before we read the payload:
// version must be 3, the code must be known and the size must be right
[[nodiscard]] inline ResponseHeader parse_response_header(ByteView raw) {
    if (raw.size() != RESPONSE_HEADER_SIZE) {
        throw ProtocolError("response header has wrong size");
    }
    ResponseHeader h;
    h.version      = read_le<std::uint8_t>(raw, RESPONSE_VERSION_OFFSET);
    h.code         = read_le<std::uint16_t>(raw, RESPONSE_CODE_OFFSET);
    h.payload_size = read_le<std::uint32_t>(raw, RESPONSE_PAYLOAD_SIZE_OFFSET);

    if (h.version != SERVER_VERSION) {
        throw ProtocolError("unsupported server version " + std::to_string(h.version));
    }
    const auto expected = expected_payload_size(h.code);
    if (!expected) {
        throw ProtocolError("unknown response code " + std::to_string(h.code));
    }
    if (h.payload_size != *expected) {
        throw ProtocolError("response " + std::to_string(h.code) + ": payload size " +
                            std::to_string(h.payload_size) + ", expected " + std::to_string(*expected));
    }
    return h;
}

// copy the 16 byte client ID from a buffer
[[nodiscard]] inline ClientId read_client_id(ByteView in, std::size_t offset) {
    const ByteView src = slice(in, offset, CLIENT_ID_SIZE);
    ClientId id{};
    std::copy(src.begin(), src.end(), id.begin());
    return id;
}

}  // namespace protocol

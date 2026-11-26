// ClientInfo.cpp
// Reading and writing me.info and priv.key (the rules are in ClientInfo.h)
#include "ClientInfo.h"

#include "Config.h"   // for executable_directory() and path_to_utf8()

#include <algorithm>
#include <array>
#include <iterator>
#include <fstream>
#include <system_error>
#include <utility>
#include <vector>

namespace fs = std::filesystem;

namespace clientinfo {

namespace {

const char BASE64_ALPHABET[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const char BASE64_PAD = '=';
const unsigned BASE64_BITS_PER_CHAR = 6;
const std::uint32_t BASE64_CHAR_MASK = 0x3F;   // 6 bits
const std::size_t BASE64_MAX_PADDING = 2;
const char HEX_DIGITS[] = "0123456789abcdef";
const unsigned HEX_BITS_PER_DIGIT = 4;
const unsigned HEX_DIGIT_MASK = 0x0F;
const std::size_t HEX_CHARS_PER_BYTE = 2;
const int  HEX_LETTER_VALUE = 10;              // 'a' is 10
const int  INVALID_SEXTET = -1;
// lines of me.info
const std::size_t ME_INFO_MIN_LINES = 2;
const std::size_t ME_INFO_MAX_LINES = 3;
const std::size_t NAME_LINE = 0;
const std::size_t ID_LINE   = 1;
const std::size_t KEY_LINE  = 2;
using protocol::BITS_PER_BYTE;
using protocol::BYTE_MASK;
const char* const TEMP_SUFFIX = ".tmp";

[[noreturn]] void fail(const std::string& what) { throw ClientInfoError(what); }

// value of one base64 char, or -1
[[nodiscard]] int base64_value(char c) noexcept {
    // the value is the place of the char in BASE64_ALPHABET
    const auto begin = std::begin(BASE64_ALPHABET);
    const auto end = std::end(BASE64_ALPHABET) - 1;   // without the '\0' at the end
    const auto it = std::find(begin, end, c);
    return (it == end) ? INVALID_SEXTET : static_cast<int>(it - begin);
}

// value of one hex char, or -1
[[nodiscard]] int hex_value(char c) noexcept {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + HEX_LETTER_VALUE;
    if (c >= 'A' && c <= 'F') return c - 'A' + HEX_LETTER_VALUE;
    return INVALID_SEXTET;
}

// read all the file, but first check that it is not bigger than max_size
[[nodiscard]] std::string read_small_file(const fs::path& path, std::uintmax_t max_size) {
    const std::string shown = config::path_to_utf8(path);
    std::error_code ec;
    if (!fs::is_regular_file(path, ec) || ec) fail(shown + " is missing or is not a regular file");
    const std::uintmax_t size = fs::file_size(path, ec);
    if (ec) fail("cannot read the size of " + shown + ": " + ec.message());
    if (size == 0) fail(shown + " is empty");
    if (size > max_size) {
        fail(shown + " is too large (" + std::to_string(size) + " bytes, limit " +
             std::to_string(max_size) + ")");
    }
    std::ifstream in(path, std::ios::binary);
    if (!in) fail("cannot open " + shown);
    std::string text(static_cast<std::size_t>(size), '\0');   // max_size at most
    in.read(text.data(), static_cast<std::streamsize>(text.size()));
    if (in.gcount() != static_cast<std::streamsize>(text.size())) {
        fail("could not read all of " + shown + " (file changed while reading?)");
    }
    return text;
}

// split the text to lines. removes the '\r' (windows) and the empty
// line at the end if the file ends with a newline
[[nodiscard]] std::vector<std::string> split_lines(const std::string& text) {
    std::vector<std::string> lines;
    std::size_t start = 0;
    while (start <= text.size()) {
        const std::size_t nl = text.find('\n', start);
        const std::size_t end = (nl == std::string::npos) ? text.size() : nl;
        std::string line = text.substr(start, end - start);
        if (!line.empty() && line.back() == '\r') line.pop_back();
        lines.push_back(std::move(line));
        if (nl == std::string::npos) break;
        start = nl + 1;
    }
    if (lines.size() > 1 && lines.back().empty()) lines.pop_back();
    return lines;
}

// write to <path>.tmp and then rename it to <path>
void write_atomically(const fs::path& path, const std::string& content) {
    const std::string shown = config::path_to_utf8(path);
    fs::path temp = path;
    temp += TEMP_SUFFIX;
    {
        std::ofstream out(temp, std::ios::binary | std::ios::trunc);
        if (!out) fail("cannot create " + config::path_to_utf8(temp));
        out.write(content.data(), static_cast<std::streamsize>(content.size()));
        out.flush();
        if (!out) {
            out.close();
            std::error_code ignored;
            fs::remove(temp, ignored);
            fail("cannot write " + config::path_to_utf8(temp) + " (disk full?)");
        }
    }
    std::error_code ec;
    fs::rename(temp, path, ec);   // replaces the old file if there is one
    if (ec) {
        std::error_code ignored;
        fs::remove(temp, ignored);
        fail("cannot replace " + shown + ": " + ec.message());
    }
}

// throws if the name is not ok
void validate_name(std::string_view name, const std::string& source) {
    if (!protocol::is_valid_name(name)) {
        fail(source + ": the name must be 1-" + std::to_string(protocol::MAX_CLIENT_NAME_LENGTH) +
             " printable ASCII characters");
    }
}

// base64 to the bytes of the key, with size check
[[nodiscard]] protocol::Bytes decode_key(std::string_view base64, const std::string& source) {
    if (base64.size() > MAX_PRIVATE_KEY_BASE64) fail(source + ": private key is too long");
    auto key = base64_decode(base64);
    if (!key || key->empty()) fail(source + ": private key is not valid Base64");
    return std::move(*key);
}

}  // namespace

// ===== base64 and hex =====
std::string base64_encode(protocol::ByteView data) {
    std::string out;
    out.reserve((data.size() + BASE64_GROUP_BYTES - 1) / BASE64_GROUP_BYTES * BASE64_GROUP_CHARS);
    for (std::size_t i = 0; i < data.size(); i += BASE64_GROUP_BYTES) {
        // the last group can have only 1 or 2 bytes
        const std::size_t count = std::min(BASE64_GROUP_BYTES, data.size() - i);
        std::uint32_t v = 0;
        for (std::size_t k = 0; k < BASE64_GROUP_BYTES; ++k) {
            v <<= BITS_PER_BYTE;
            if (k < count) v |= data[i + k];
        }
        // n bytes give n + 1 chars, the rest is '='
        for (std::size_t k = 0; k < BASE64_GROUP_CHARS; ++k) {
            if (k <= count) {
                const auto shift = static_cast<unsigned>(BASE64_BITS_PER_CHAR * (BASE64_GROUP_CHARS - 1 - k));
                out.push_back(BASE64_ALPHABET[(v >> shift) & BASE64_CHAR_MASK]);
            } else {
                out.push_back(BASE64_PAD);
            }
        }
    }
    return out;
}

std::optional<protocol::Bytes> base64_decode(std::string_view text) {
    if (text.empty() || text.size() % BASE64_GROUP_CHARS != 0) return std::nullopt;
    std::size_t padding = 0;
    while (padding < BASE64_MAX_PADDING && text[text.size() - 1 - padding] == BASE64_PAD) ++padding;

    protocol::Bytes out;
    out.reserve(text.size() / BASE64_GROUP_CHARS * BASE64_GROUP_BYTES);
    for (std::size_t i = 0; i < text.size(); i += BASE64_GROUP_CHARS) {
        const bool last = (i + BASE64_GROUP_CHARS == text.size());
        std::array<int, BASE64_GROUP_CHARS> s{};
        for (std::size_t k = 0; k < BASE64_GROUP_CHARS; ++k) {
            const char c = text[i + k];
            const bool pad_slot = last && k >= BASE64_GROUP_CHARS - padding;
            if (pad_slot) {
                if (c != BASE64_PAD) return std::nullopt;
                s[k] = 0;
            } else {
                s[k] = base64_value(c);            // '=' in other places is not allowed
                if (s[k] == INVALID_SEXTET) return std::nullopt;
            }
        }
        std::uint32_t v = 0;
        for (const int sextet : s) {
            v = (v << BASE64_BITS_PER_CHAR) | static_cast<std::uint32_t>(sextet);
        }
        // every '=' means one byte less in the last group
        const std::size_t count = BASE64_GROUP_BYTES - (last ? padding : 0);
        for (std::size_t k = 0; k < count; ++k) {
            const auto shift = static_cast<unsigned>(BITS_PER_BYTE * (BASE64_GROUP_BYTES - 1 - k));
            out.push_back(static_cast<protocol::Byte>((v >> shift) & BYTE_MASK));
        }
        // the bits that are not used must be 0, so a key has only one base64 form
        if (last && padding > 0) {
            const std::uint32_t unused_bits = (std::uint32_t{1} << (BITS_PER_BYTE * padding)) - 1;
            if ((v & unused_bits) != 0) return std::nullopt;
        }
    }
    return out;
}

std::string client_id_to_hex(const protocol::ClientId& id) {
    std::string out;
    out.reserve(CLIENT_ID_HEX_LENGTH);
    for (const protocol::Byte b : id) {
        out.push_back(HEX_DIGITS[(b >> HEX_BITS_PER_DIGIT) & HEX_DIGIT_MASK]);
        out.push_back(HEX_DIGITS[b & HEX_DIGIT_MASK]);
    }
    return out;
}

std::optional<protocol::ClientId> client_id_from_hex(std::string_view hex) noexcept {
    if (hex.size() != CLIENT_ID_HEX_LENGTH) return std::nullopt;
    protocol::ClientId id{};
    for (std::size_t i = 0; i < id.size(); ++i) {
        const int hi = hex_value(hex[HEX_CHARS_PER_BYTE * i]);
        const int lo = hex_value(hex[HEX_CHARS_PER_BYTE * i + 1]);
        if (hi < 0 || lo < 0) return std::nullopt;
        id[i] = static_cast<protocol::Byte>((hi << HEX_BITS_PER_DIGIT) | lo);
    }
    return id;
}

// ===== ClientInfoStore =====
ClientInfoStore::ClientInfoStore(fs::path directory)
    : me_info_(directory / ME_INFO_FILE_NAME), priv_key_(directory / PRIV_KEY_FILE_NAME) {}

ClientInfoStore::ClientInfoStore() : ClientInfoStore(config::executable_directory()) {}

bool ClientInfoStore::is_registered() const {
    std::error_code ec;
    return fs::exists(me_info_, ec) && !ec;
}

// read me.info, and priv.key if it exists
ClientInfo ClientInfoStore::load() const {
    const std::string me_name = ME_INFO_FILE_NAME;
    const std::vector<std::string> lines = split_lines(read_small_file(me_info_, MAX_ME_INFO_FILE_SIZE));
    if (lines.size() < ME_INFO_MIN_LINES || lines.size() > ME_INFO_MAX_LINES) {
        fail(me_name + ": expected 2 or 3 lines (name, unique ID, private key), found " +
             std::to_string(lines.size()));
    }

    ClientInfo info;
    info.name = lines[NAME_LINE];
    validate_name(info.name, me_name + " line 1");

    const auto id = client_id_from_hex(lines[ID_LINE]);
    if (!id) fail(me_name + " line 2: the unique ID must be exactly 32 hex digits");
    info.client_id = *id;

    std::optional<protocol::Bytes> from_me_info;
    if (lines.size() > KEY_LINE) from_me_info = decode_key(lines[KEY_LINE], me_name + " line 3");

    std::optional<protocol::Bytes> from_priv_key;
    std::error_code ec;
    if (fs::exists(priv_key_, ec) && !ec) {
        const std::vector<std::string> key_lines =
            split_lines(read_small_file(priv_key_, MAX_PRIV_KEY_FILE_SIZE));
        if (key_lines.size() != 1) fail(std::string(PRIV_KEY_FILE_NAME) + ": expected exactly one line");
        from_priv_key = decode_key(key_lines[0], PRIV_KEY_FILE_NAME);
    }

    if (from_priv_key && from_me_info && *from_priv_key != *from_me_info) {
        fail(std::string(PRIV_KEY_FILE_NAME) + " and " + me_name +
             " line 3 contain different private keys");
    }
    if (from_priv_key) {
        info.private_key = std::move(*from_priv_key);   // priv.key comes first
    } else if (from_me_info) {
        info.private_key = std::move(*from_me_info);
    }
    return info;
}

void ClientInfoStore::save_registration(std::string_view name, const protocol::ClientId& id) const {
    validate_name(name, "save_registration");
    // an old priv.key doesn't belong to the new ID,
    // so we delete it before we write the new me.info
    std::error_code ec;
    fs::remove(priv_key_, ec);
    if (ec) fail("cannot remove stale " + config::path_to_utf8(priv_key_) + ": " + ec.message());

    write_atomically(me_info_, std::string(name) + "\n" + client_id_to_hex(id) + "\n");
}

void ClientInfoStore::save_private_key(const ClientInfo& info) const {
    validate_name(info.name, "save_private_key");
    if (info.private_key.empty() || info.private_key.size() > MAX_PRIVATE_KEY_BYTES) {
        fail("save_private_key: private key is empty or too large");
    }
    const std::string key64 = base64_encode(info.private_key);
    write_atomically(priv_key_, key64 + "\n");
    write_atomically(me_info_, info.name + "\n" + client_id_to_hex(info.client_id) + "\n" + key64 + "\n");
}

}  // namespace clientinfo

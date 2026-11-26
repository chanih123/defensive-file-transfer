// ClientInfo.h
// Saves and loads the details of the client. The files are in the exe folder:
//
//   me.info   line 1: client name (1-100 printable ASCII)
//             line 2: client ID, 32 hex chars (16 bytes)
//             line 3: RSA private key in base64 (after the key exchange)
//   priv.key  the same private key in base64 (we use this one on reconnect)
//
// Someone can change or break these files, so we check every line:
//   - size limit before reading the files
//   - only 2 or 3 lines
//   - the name has the same rules as in transfer.json, the ID is 32 hex chars
//   - strict base64 with a size limit on the key
//   - if the key is in priv.key and in line 3, it must be the same key
//
// We write to a temp file and then rename it, so we never have half a file.
// Here we only save the bytes of the key. Crypto checks that the key is ok.
#pragma once

#include "Protocol.h"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>

namespace clientinfo {

const char* const    ME_INFO_FILE_NAME      = "me.info";
const char* const    PRIV_KEY_FILE_NAME     = "priv.key";
const std::size_t    CLIENT_ID_HEX_LENGTH   = protocol::CLIENT_ID_HEX_LENGTH;   // 32
// base64 turns every 3 bytes into 4 chars
const std::size_t    BASE64_GROUP_BYTES     = 3;
const std::size_t    BASE64_GROUP_CHARS     = 4;
const std::size_t    MAX_PRIVATE_KEY_BYTES  = 2048;   // a 1024 bit key is about 635 bytes
const std::size_t    MAX_PRIVATE_KEY_BASE64 =
    (MAX_PRIVATE_KEY_BYTES + BASE64_GROUP_BYTES - 1) / BASE64_GROUP_BYTES * BASE64_GROUP_CHARS;
const std::uintmax_t MAX_ME_INFO_FILE_SIZE  = 8 * 1024;
const std::uintmax_t MAX_PRIV_KEY_FILE_SIZE = 4 * 1024;

// error in me.info or priv.key
class ClientInfoError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

// the details of the client from me.info
struct ClientInfo {
    std::string        name;
    protocol::ClientId client_id{};
    protocol::Bytes    private_key;   // empty if we don't have a key yet

    [[nodiscard]] bool has_private_key() const noexcept { return !private_key.empty(); }
};

// reads and writes me.info and priv.key in one folder
class ClientInfoStore {
public:
    // the files are in directory (usually the exe folder)
    explicit ClientInfoStore(std::filesystem::path directory);

    // uses the exe folder
    ClientInfoStore();

    // true if me.info exists, so the client is already registered
    [[nodiscard]] bool is_registered() const;

    // load and check me.info and priv.key. throws ClientInfoError
    [[nodiscard]] ClientInfo load() const;

    // after 1600: write the name and the ID (2 lines),
    // and delete an old priv.key if there is one
    void save_registration(std::string_view name, const protocol::ClientId& id) const;

    // after we made the RSA keys: write priv.key and then me.info with 3 lines
    void save_private_key(const ClientInfo& info) const;

    [[nodiscard]] const std::filesystem::path& me_info_path() const noexcept { return me_info_; }
    [[nodiscard]] const std::filesystem::path& priv_key_path() const noexcept { return priv_key_; }

private:
    std::filesystem::path me_info_;
    std::filesystem::path priv_key_;
};

// base64 and hex helpers
[[nodiscard]] std::string base64_encode(protocol::ByteView data);
// strict decode, returns nullopt if the text is not exactly right
[[nodiscard]] std::optional<protocol::Bytes> base64_decode(std::string_view text);

[[nodiscard]] std::string client_id_to_hex(const protocol::ClientId& id);
// must be exactly 32 hex chars, otherwise nullopt
[[nodiscard]] std::optional<protocol::ClientId> client_id_from_hex(std::string_view hex) noexcept;

}  // namespace clientinfo

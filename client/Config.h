// Config.h
// Reads transfer.json from the exe folder and checks it.
// Example of the file:
//
//     {
//       "server": { "ip": "127.0.0.1", "port": 1369, "client": "MyComputer" },
//       "files":  [ "c:\doc\file02.docx", "c:\openu\report.pdf" ]
//     }
//
// We can't use a JSON library in the assignment, so there is a small JSON
// parser here. The file is not trusted, so the parser has limits on the size,
// the depth, the strings and the arrays, and it checks every field
// (IPv4, port 1-65535, client name 1-100 chars, the file list).
//
// Backslashes: in the example of the assignment the paths have one backslash
// ("c:\doc\file02.docx"), which is not real JSON. So a backslash is just a
// normal char, except for \\ and \" . This way both kinds of paths work.
//
// Every problem throws ConfigError with a message (with line and column).
#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace config {

const char* const    TRANSFER_FILE_NAME   = "transfer.json";
const std::uintmax_t MAX_CONFIG_FILE_SIZE = 64 * 1024;  // bytes
const std::size_t    MAX_JSON_DEPTH       = 16;
const std::size_t    MAX_STRING_BYTES     = 4096;       // for one string
const std::size_t    MAX_ARRAY_ITEMS      = 1024;
const std::size_t    MAX_OBJECT_MEMBERS   = 64;
const std::size_t    MAX_FILES            = 256;        // max files in "files"
const std::uint64_t  MIN_PORT             = 1;
const std::uint64_t  MAX_PORT             = 65535;

// error in transfer.json
class ConfigError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

// the data from transfer.json after we checked it
struct TransferConfig {
    std::string                        server_ip;     // for example "127.0.0.1"
    std::uint16_t                      server_port{}; // 1-65535
    std::string                        client_name;   // 1-100 printable ASCII
    std::vector<std::filesystem::path> files;         // full paths
};

// the folder of the exe (not the current folder)
[[nodiscard]] std::filesystem::path executable_directory();

// checks an IPv4 address: 4 numbers 0-255, no leading zeros
[[nodiscard]] bool is_valid_ipv4(std::string_view text) noexcept;

// parse the JSON text. relative paths in "files" are from base_dir
[[nodiscard]] TransferConfig parse_transfer_config(std::string_view json_text,
                                                   const std::filesystem::path& base_dir);

// read and parse a file (with size limit)
[[nodiscard]] TransferConfig load_transfer_config(const std::filesystem::path& file_path);

// read and parse transfer.json from the exe folder
[[nodiscard]] TransferConfig load_transfer_config();

// path to a UTF-8 string for printing, doesn't throw
[[nodiscard]] std::string path_to_utf8(const std::filesystem::path& path);

}  // namespace config

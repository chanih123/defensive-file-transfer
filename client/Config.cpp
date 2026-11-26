// Config.cpp
// Reading transfer.json. The rules are explained in Config.h
#include "Config.h"

#include "Protocol.h"

#include <algorithm>
#include <fstream>
#include <set>
#include <system_error>
#include <utility>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace fs = std::filesystem;

namespace config {

// ===== small JSON parser (only used in this file) =====
namespace {

const std::size_t MAX_NUMBER_DIGITS = 10;   // so the number can't overflow
const std::size_t MAX_UTF8_SEQUENCE = 4;
const unsigned    DECIMAL_BASE      = 10;
const int         IPV4_PARTS        = 4;
const unsigned    IPV4_MAX_PART     = 255;
const std::size_t IPV4_MAX_DIGITS   = 3;

// one value from the JSON (string, number, array, object ...)
struct JsonValue {
    enum class Type { Null, Bool, Number, String, Array, Object };

    Type                   type = Type::Null;
    bool                   boolean = false;
    std::uint64_t          number = 0;   // only positive whole numbers
    std::string            text;         // for String
    std::vector<JsonValue> items;        // for Array
    std::vector<std::string> keys;       // for Object, keys[i] goes with values[i]
    std::vector<JsonValue> values;       // for Object

    [[nodiscard]] const JsonValue* find(std::string_view key) const {
        for (std::size_t i = 0; i < keys.size(); ++i) {
            if (keys[i] == key) return &values[i];
        }
        return nullptr;
    }
};

[[nodiscard]] const char* type_name(JsonValue::Type t) noexcept {
    switch (t) {
        case JsonValue::Type::Null:   return "null";
        case JsonValue::Type::Bool:   return "boolean";
        case JsonValue::Type::Number: return "number";
        case JsonValue::Type::String: return "string";
        case JsonValue::Type::Array:  return "array";
        case JsonValue::Type::Object: return "object";
    }
    return "unknown";
}

// checks that the string is real UTF-8
[[nodiscard]] bool is_valid_utf8(std::string_view s) noexcept {
    std::size_t i = 0;
    while (i < s.size()) {
        const auto c = static_cast<unsigned char>(s[i]);
        std::size_t len = 0;
        std::uint32_t cp = 0;
        if (c < 0x80)                { ++i; continue; }
        else if ((c & 0xE0) == 0xC0) { len = 2; cp = c & 0x1Fu; }
        else if ((c & 0xF0) == 0xE0) { len = 3; cp = c & 0x0Fu; }
        else if ((c & 0xF8) == 0xF0) { len = 4; cp = c & 0x07u; }
        else return false;
        if (len > MAX_UTF8_SEQUENCE || s.size() - i < len) return false;
        for (std::size_t k = 1; k < len; ++k) {
            const auto cc = static_cast<unsigned char>(s[i + k]);
            if ((cc & 0xC0) != 0x80) return false;
            cp = (cp << 6) | (cc & 0x3Fu);
        }
        const bool overlong = (len == 2 && cp < 0x80) || (len == 3 && cp < 0x800) ||
                              (len == 4 && cp < 0x10000);
        if (overlong || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) return false;
        i += len;
    }
    return true;
}

// parses the JSON text char by char
class JsonParser {
public:
    explicit JsonParser(std::string_view text) noexcept : text_(text) {}

    JsonValue parse_document() {
        skip_utf8_bom();
        skip_whitespace();
        JsonValue root = parse_value(0);
        skip_whitespace();
        if (!at_end()) fail("unexpected data after the end of the JSON document");
        return root;
    }

private:
    std::string_view text_;
    std::size_t      pos_ = 0;

    [[noreturn]] void fail(const std::string& what) const {
        // find the line and column, so the message is easy to understand
        std::size_t line = 1, column = 1;
        const std::size_t limit = std::min(pos_, text_.size());
        for (std::size_t i = 0; i < limit; ++i) {
            if (text_[i] == '\n') { ++line; column = 1; } else { ++column; }
        }
        throw ConfigError(std::string(TRANSFER_FILE_NAME) + " line " + std::to_string(line) +
                          ", column " + std::to_string(column) + ": " + what);
    }

    [[nodiscard]] bool at_end() const noexcept { return pos_ >= text_.size(); }
    [[nodiscard]] char peek() const noexcept { return at_end() ? '\0' : text_[pos_]; }

    void expect(char c) {
        if (at_end() || text_[pos_] != c) fail(std::string("expected '") + c + "'");
        ++pos_;
    }

    void skip_utf8_bom() noexcept {  // notepad sometimes saves with a BOM
        if (text_.size() >= 3 && text_.substr(0, 3) == "\xEF\xBB\xBF") pos_ = 3;
    }

    void skip_whitespace() noexcept {
        while (!at_end()) {
            const char c = text_[pos_];
            if (c != ' ' && c != '\t' && c != '\r' && c != '\n') break;
            ++pos_;
        }
    }

    JsonValue parse_value(std::size_t depth) {
        if (depth > MAX_JSON_DEPTH) fail("JSON nested too deeply");
        if (at_end()) fail("unexpected end of file, expected a value");
        const char c = peek();
        if (c == '{') return parse_object(depth);
        if (c == '[') return parse_array(depth);
        if (c == '"') {
            JsonValue v;
            v.type = JsonValue::Type::String;
            v.text = parse_string();
            return v;
        }
        if (c >= '0' && c <= '9') return parse_number();
        if (c == '-') fail("negative numbers are not allowed");
        if (c == 't') return parse_literal("true");
        if (c == 'f') return parse_literal("false");
        if (c == 'n') return parse_literal("null");
        fail("unexpected character, expected a value");
    }

    JsonValue parse_object(std::size_t depth) {
        expect('{');
        JsonValue obj;
        obj.type = JsonValue::Type::Object;
        skip_whitespace();
        if (peek() == '}') { ++pos_; return obj; }
        while (true) {
            skip_whitespace();
            if (peek() != '"') fail("expected a quoted key");
            std::string key = parse_string();
            if (obj.find(key) != nullptr) fail("duplicate key \"" + key + "\"");
            if (obj.keys.size() >= MAX_OBJECT_MEMBERS) fail("too many object members");
            skip_whitespace();
            expect(':');
            skip_whitespace();
            obj.values.push_back(parse_value(depth + 1));
            obj.keys.push_back(std::move(key));
            skip_whitespace();
            if (peek() == ',') { ++pos_; continue; }   // after ',' a key must come
            if (peek() == '}') { ++pos_; return obj; }
            fail("expected ',' or '}'");
        }
    }

    JsonValue parse_array(std::size_t depth) {
        expect('[');
        JsonValue arr;
        arr.type = JsonValue::Type::Array;
        skip_whitespace();
        if (peek() == ']') { ++pos_; return arr; }
        while (true) {
            skip_whitespace();
            if (arr.items.size() >= MAX_ARRAY_ITEMS) fail("too many array items");
            arr.items.push_back(parse_value(depth + 1));
            skip_whitespace();
            if (peek() == ',') { ++pos_; continue; }
            if (peek() == ']') { ++pos_; return arr; }
            fail("expected ',' or ']'");
        }
    }

    // a backslash is a normal char, except \\ and \" (see Config.h)
    std::string parse_string() {
        expect('"');
        std::string out;
        while (true) {
            if (at_end()) fail("unterminated string");
            const char c = text_[pos_++];
            if (c == '"') break;
            if (static_cast<unsigned char>(c) < ' ') fail("control character inside a string");
            if (c == '\\' && !at_end() && (text_[pos_] == '\\' || text_[pos_] == '"')) {
                out.push_back(text_[pos_++]);
            } else {
                out.push_back(c);
            }
            if (out.size() > MAX_STRING_BYTES) fail("string too long");
        }
        if (!is_valid_utf8(out)) fail("string is not valid UTF-8");
        return out;
    }

    JsonValue parse_number() {
        const std::size_t start = pos_;
        while (!at_end() && peek() >= '0' && peek() <= '9') ++pos_;
        const std::size_t digits = pos_ - start;
        if (digits > 1 && text_[start] == '0') fail("numbers may not have leading zeros");
        if (digits > MAX_NUMBER_DIGITS) fail("number too large");
        if (peek() == '.' || peek() == 'e' || peek() == 'E') fail("only whole numbers are allowed");
        JsonValue v;
        v.type = JsonValue::Type::Number;
        for (std::size_t i = start; i < pos_; ++i) {
            v.number = v.number * DECIMAL_BASE + static_cast<std::uint64_t>(text_[i] - '0');
        }
        return v;
    }

    JsonValue parse_literal(std::string_view word) {
        if (text_.substr(pos_, word.size()) != word) fail("invalid literal");
        pos_ += word.size();
        JsonValue v;
        if (word == "null") return v;
        v.type = JsonValue::Type::Bool;
        v.boolean = (word == "true");
        return v;
    }
};

// ===== helpers for the fields =====

// returns the field, or throws if it is missing or has the wrong type
const JsonValue& require(const JsonValue& obj, std::string_view key,
                         JsonValue::Type type, std::string_view where) {
    const JsonValue* v = obj.find(key);
    if (v == nullptr) {
        throw ConfigError(std::string(TRANSFER_FILE_NAME) + ": missing \"" + std::string(key) +
                          "\" in " + std::string(where));
    }
    if (v->type != type) {
        throw ConfigError(std::string(TRANSFER_FILE_NAME) + ": \"" + std::string(key) +
                          "\" must be of type " + type_name(type) + ", found " + type_name(v->type));
    }
    return *v;
}

[[noreturn]] void invalid(const std::string& what) {
    throw ConfigError(std::string(TRANSFER_FILE_NAME) + ": " + what);
}

[[nodiscard]] fs::path utf8_to_path(const std::string& utf8) {
    return fs::path(std::u8string(utf8.begin(), utf8.end()));
}

[[nodiscard]] std::string ascii_lower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](char c) { return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c; });
    return s;
}

}  // namespace

// ===== functions from Config.h =====
std::string path_to_utf8(const fs::path& path) {
    try {
        const std::u8string u8 = path.u8string();
        return std::string(u8.begin(), u8.end());
    } catch (...) {
        return "<unprintable path>";
    }
}

bool is_valid_ipv4(std::string_view text) noexcept {
    int parts = 0;
    std::size_t i = 0;
    while (true) {
        const std::size_t start = i;
        unsigned value = 0;
        while (i < text.size() && text[i] >= '0' && text[i] <= '9') {
            value = value * DECIMAL_BASE + static_cast<unsigned>(text[i] - '0');
            if (i - start >= IPV4_MAX_DIGITS || value > IPV4_MAX_PART) return false;
            ++i;
        }
        const std::size_t len = i - start;
        if (len == 0 || (len > 1 && text[start] == '0')) return false;
        if (++parts == IPV4_PARTS) return i == text.size();
        if (i >= text.size() || text[i] != '.') return false;
        ++i;
    }
}

fs::path executable_directory() {
#ifdef _WIN32
    const std::size_t MAX_WIDE_PATH = 32768;   // the longest path in windows
    std::wstring buffer(MAX_PATH, L'\0');
    while (true) {
        const DWORD written = GetModuleFileNameW(nullptr, buffer.data(),
                                                 static_cast<DWORD>(buffer.size()));
        if (written == 0) {
            throw ConfigError("cannot determine the executable path (error " +
                              std::to_string(GetLastError()) + ")");
        }
        if (written < buffer.size()) {   // the path fit in the buffer
            buffer.resize(written);
            break;
        }
        if (buffer.size() >= MAX_WIDE_PATH) throw ConfigError("executable path is too long");
        buffer.resize(std::min(buffer.size() * 2, MAX_WIDE_PATH));
    }
    return fs::path(buffer).parent_path();
#else
    std::error_code ec;
    const fs::path exe = fs::read_symlink("/proc/self/exe", ec);
    if (ec) throw ConfigError("cannot determine the executable path: " + ec.message());
    return exe.parent_path();
#endif
}

TransferConfig parse_transfer_config(std::string_view json_text, const fs::path& base_dir) {
    const JsonValue root = JsonParser(json_text).parse_document();
    if (root.type != JsonValue::Type::Object) invalid("the top level must be a JSON object");

    TransferConfig cfg;
    const JsonValue& server = require(root, "server", JsonValue::Type::Object, "the top level");

    // ip
    cfg.server_ip = require(server, "ip", JsonValue::Type::String, "\"server\"").text;
    if (!is_valid_ipv4(cfg.server_ip)) {
        invalid("\"ip\" must be a dotted IPv4 address such as 127.0.0.1, got \"" +
                cfg.server_ip + "\"");
    }

    // port
    const std::uint64_t port = require(server, "port", JsonValue::Type::Number, "\"server\"").number;
    if (port < MIN_PORT || port > MAX_PORT) {
        invalid("\"port\" must be between 1 and 65535, got " + std::to_string(port));
    }
    cfg.server_port = static_cast<std::uint16_t>(port);   // we checked the range before

    // client name - can be inside "server" (like in the example) or outside
    const JsonValue* in_server = server.find("client");
    const JsonValue* at_top = root.find("client");
    if (in_server != nullptr && at_top != nullptr) {
        invalid("\"client\" appears both inside \"server\" and at the top level");
    }
    const JsonValue& owner = (in_server != nullptr) ? server : root;
    cfg.client_name = require(owner, "client", JsonValue::Type::String, "\"server\"").text;
    if (!protocol::is_valid_name(cfg.client_name)) {
        invalid("\"client\" must be 1-" + std::to_string(protocol::MAX_CLIENT_NAME_LENGTH) +
                " printable ASCII characters");
    }

    // files
    const JsonValue& files = require(root, "files", JsonValue::Type::Array, "the top level");
    if (files.items.empty()) invalid("\"files\" must list at least one file");
    if (files.items.size() > MAX_FILES) {
        invalid("\"files\" lists more than " + std::to_string(MAX_FILES) + " files");
    }

    std::set<std::string> seen_names;   // the server saves by name, so two files can't have the same name
    for (std::size_t i = 0; i < files.items.size(); ++i) {
        const JsonValue& item = files.items[i];
        const std::string where = "\"files\"[" + std::to_string(i) + "]";
        if (item.type != JsonValue::Type::String || item.text.empty()) {
            invalid(where + " must be a non-empty string");
        }
        fs::path path = utf8_to_path(item.text);
        if (path.is_relative()) path = base_dir / path;
        path = path.lexically_normal();

        const std::string name = path_to_utf8(path.filename());
        if (name.empty() || name == "." || name == "..") {
            invalid(where + ": \"" + item.text + "\" does not end with a file name");
        }
        const bool ascii = std::all_of(name.begin(), name.end(),
                                       [](char c) { return static_cast<unsigned char>(c) < 0x80; });
        if (!ascii || !protocol::is_valid_file_name(name)) {
            invalid(where + ": file name \"" + name + "\" is not allowed (use 1-" +
                    std::to_string(protocol::MAX_UPLOAD_NAME_LENGTH) +
                    " chars: letters, digits, space, _ - . ( ), starting with a letter/digit)");
        }
        if (!seen_names.insert(ascii_lower(name)).second) {
            invalid(where + ": another file with the name \"" + name + "\" is already listed");
        }
        cfg.files.push_back(std::move(path));
    }
    return cfg;
}

TransferConfig load_transfer_config(const fs::path& file_path) {
    const std::string shown = path_to_utf8(file_path);
    std::error_code ec;
    if (!fs::exists(file_path, ec) || ec) throw ConfigError("cannot find " + shown);
    if (!fs::is_regular_file(file_path, ec) || ec) throw ConfigError(shown + " is not a regular file");
    const std::uintmax_t size = fs::file_size(file_path, ec);
    if (ec) throw ConfigError("cannot read the size of " + shown + ": " + ec.message());
    if (size == 0) throw ConfigError(shown + " is empty");
    if (size > MAX_CONFIG_FILE_SIZE) {
        throw ConfigError(shown + " is too large (limit " + std::to_string(MAX_CONFIG_FILE_SIZE) +
                          " bytes)");
    }

    std::ifstream in(file_path, std::ios::binary);
    if (!in) throw ConfigError("cannot open " + shown);
    std::string text(static_cast<std::size_t>(size), '\0');   // size is max 64KB, we checked it
    in.read(text.data(), static_cast<std::streamsize>(text.size()));
    if (in.gcount() != static_cast<std::streamsize>(text.size())) {
        throw ConfigError("could not read all of " + shown + " (file changed while reading?)");
    }
    return parse_transfer_config(text, file_path.parent_path());
}

TransferConfig load_transfer_config() {
    return load_transfer_config(executable_directory() / TRANSFER_FILE_NAME);
}

}  // namespace config

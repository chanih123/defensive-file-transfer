// Client.cpp
// The main logic of the client (see Client.h)
#include "Client.h"

#include "Cksum.h"

#include <algorithm>
#include <chrono>
#include <fstream>
#include <ostream>
#include <system_error>
#include <thread>
#include <utility>

namespace fs = std::filesystem;
using protocol::RequestCode;
using protocol::ResponseCode;

namespace client {

namespace {

const std::chrono::milliseconds RETRY_DELAY{1000};
const int TOTAL_ATTEMPTS = 1 + protocol::MAX_ERROR_RETRIES;   // the first time + 3 more

// where the fields are in 1603: ClientID(16) | ContentSize(4) | FileName(255) | Cksum(4)
const std::size_t CRC_RESP_SIZE_OFFSET = protocol::CLIENT_ID_SIZE;
const std::size_t CRC_RESP_NAME_OFFSET = CRC_RESP_SIZE_OFFSET + protocol::CONTENT_SIZE_FIELD_SIZE;
const std::size_t CRC_RESP_CKSUM_OFFSET = CRC_RESP_NAME_OFFSET + protocol::FILE_NAME_SIZE;

[[nodiscard]] std::string code_text(std::uint16_t code) { return std::to_string(code); }

[[nodiscard]] bool is_accepted(ResponseCode code, std::initializer_list<ResponseCode> accepted) {
    return std::find(accepted.begin(), accepted.end(), code) != accepted.end();
}

}  // namespace

Client::Client(config::TransferConfig config, clientinfo::ClientInfoStore store, std::ostream& out)
    : config_(std::move(config)), store_(std::move(store)), out_(out) {}

// ===== run =====
bool Client::run() {
    out_ << "[client] version " << unsigned{protocol::CLIENT_VERSION} << ", server "
         << config_.server_ip << ":" << config_.server_port << ", " << config_.files.size()
         << " file(s) to send\n";

    establish_session();

    std::size_t sent = 0;
    for (const fs::path& path : config_.files) {
        try {
            if (send_file(path)) ++sent;
        } catch (const FileError& e) {
            out_ << "[client] ERROR: " << e.what() << " - skipping this file\n";
        }
    }
    connection_.close();
    out_ << "[client] done: " << sent << " of " << config_.files.size()
         << " file(s) sent and verified\n";
    return sent == config_.files.size();
}

// ===== register, reconnect and keys =====
// register or reconnect, so at the end we have an AES key
void Client::establish_session() {
    if (!store_.is_registered()) {
        out_ << "[client] " << clientinfo::ME_INFO_FILE_NAME << " not found - registering as a new client\n";
        register_new_client();
        return;
    }

    clientinfo::ClientInfo info;
    try {
        info = store_.load();
    } catch (const clientinfo::ClientInfoError& e) {
        throw FatalError(std::string("cannot use ") + clientinfo::ME_INFO_FILE_NAME + ": " + e.what() +
                         " (the client never re-registers while me.info exists; fix or delete it)");
    }
    name_ = info.name;
    client_id_ = info.client_id;
    out_ << "[client] found " << clientinfo::ME_INFO_FILE_NAME << ": name \"" << name_ << "\", ID "
         << clientinfo::client_id_to_hex(client_id_) << "\n";
    if (name_ != config_.client_name) {
        out_ << "[client] note: transfer.json says \"" << config_.client_name
             << "\" - using the registered name from me.info\n";
    }

    if (!info.has_private_key()) {
        out_ << "[client] no private key saved yet - completing the key exchange\n";
        exchange_keys();
        return;
    }
    try {
        rsa_ = crypto::RsaPrivateKey::from_der(info.private_key);
    } catch (const crypto::CryptoError& e) {
        throw FatalError(std::string("the private key in ") + clientinfo::PRIV_KEY_FILE_NAME +
                         " is invalid: " + e.what());
    }
    if (!reconnect()) {
        out_ << "[client] reconnect rejected (1606) - registering again as a new client\n";
        register_new_client();
    }
}

void Client::register_new_client() {
    name_ = config_.client_name;
    rsa_.reset();
    aes_.reset();
    const net::Response r = transact("registration", RequestCode::Register, name_field(),
                                     {ResponseCode::RegisterOk});
    client_id_ = protocol::read_client_id(r.payload, 0);
    out_ << "[client] registered \"" << name_ << "\" (1600), ID " << clientinfo::client_id_to_hex(client_id_)
         << "\n";
    try {
        store_.save_registration(name_, client_id_);
    } catch (const clientinfo::ClientInfoError& e) {
        throw FatalError(std::string("cannot save me.info: ") + e.what());
    }
    exchange_keys();
}

// make RSA keys, send the public key and get the AES key (826)
void Client::exchange_keys() {
    out_ << "[client] generating RSA-1024 key pair\n";
    try {
        rsa_ = crypto::RsaPrivateKey::generate();
        // save the private key before we send the public key,
        // so we never have a public key on the server without the private key here
        store_.save_private_key(clientinfo::ClientInfo{name_, client_id_, rsa_->private_der()});
    } catch (const crypto::CryptoError& e) {
        throw FatalError(std::string("RSA key generation failed: ") + e.what());
    } catch (const clientinfo::ClientInfoError& e) {
        throw FatalError(std::string("cannot save the private key: ") + e.what());
    }
    out_ << "[client] private key saved to " << clientinfo::PRIV_KEY_FILE_NAME << " and "
         << clientinfo::ME_INFO_FILE_NAME << "; sending public key (826)\n";

    protocol::Bytes payload = name_field();
    protocol::append(payload, rsa_->public_der());
    const net::Response r = transact("sending the public key", RequestCode::SendPublicKey, payload,
                                     {ResponseCode::PublicKeyReceived},
                                     [this](const net::Response& resp) { expect_own_client_id(resp); });
    out_ << "[client] server accepted the public key (1602)\n";
    receive_aes_key(r);
}

bool Client::reconnect() {
    out_ << "[client] reconnecting (827)\n";
    const net::Response r = transact(
        "reconnect", RequestCode::Reconnect, name_field(),
        {ResponseCode::ReconnectOk, ResponseCode::ReconnectDenied},
        [this](const net::Response& resp) { expect_own_client_id(resp); });
    if (r.code() == ResponseCode::ReconnectDenied) return false;
    out_ << "[client] reconnect accepted (1605)\n";
    receive_aes_key(r);
    return true;
}

void Client::receive_aes_key(const net::Response& response) {
    const protocol::ByteView encrypted =
        protocol::slice(response.payload, protocol::CLIENT_ID_SIZE, protocol::ENCRYPTED_AES_KEY_SIZE);
    try {
        aes_ = rsa_->decrypt_aes_key(encrypted);
    } catch (const crypto::CryptoError& e) {
        throw FatalError(std::string("cannot decrypt the AES key from the server: ") + e.what() +
                         " (does priv.key belong to this client?)");
    }
    out_ << "[client] AES-256 key received and decrypted\n";
}

// ===== files =====
protocol::Bytes Client::read_file(const fs::path& path) const {
    const std::string shown = config::path_to_utf8(path);
    std::error_code ec;
    if (!fs::is_regular_file(path, ec) || ec) throw FileError("file not found: " + shown);
    const std::uintmax_t size = fs::file_size(path, ec);
    if (ec) throw FileError("cannot read the size of " + shown + ": " + ec.message());
    if (size > protocol::MAX_FILE_SIZE) {
        throw FileError(shown + " is too large (" + std::to_string(size) + " bytes, limit " +
                        std::to_string(protocol::MAX_FILE_SIZE) + ")");
    }
    std::ifstream in(path, std::ios::binary);
    if (!in) throw FileError("cannot open " + shown);
    protocol::Bytes data(static_cast<std::size_t>(size));   // max 64MB, we checked it before
    in.read(reinterpret_cast<char*>(data.data()), static_cast<std::streamsize>(data.size()));
    if (in.gcount() != static_cast<std::streamsize>(data.size())) {
        throw FileError("could not read all of " + shown + " (file changed while reading?)");
    }
    return data;
}

// send one file and check the CRC
bool Client::send_file(const fs::path& path) {
    const std::string file_name = config::path_to_utf8(path.filename());   // Config already checked the name
    const protocol::Bytes plain = read_file(path);
    const std::uint32_t local_crc = cksum::calculate(plain);
    protocol::Bytes cipher;
    try {
        cipher = crypto::aes_cbc_encrypt(*aes_, plain);
    } catch (const crypto::CryptoError& e) {
        throw FatalError(std::string("file encryption failed: ") + e.what());
    }

    const std::size_t total_packets =
        (cipher.size() + protocol::PACKET_CONTENT_SIZE - 1) / protocol::PACKET_CONTENT_SIZE;
    // the sizes fit in the fields because the file is max 64MB (see static_assert in Protocol.h)
    const auto orig_size = static_cast<std::uint32_t>(plain.size());
    const auto content_size = static_cast<std::uint32_t>(cipher.size());
    const auto packets = static_cast<std::uint16_t>(total_packets);

    out_ << "[client] sending \"" << file_name << "\": " << plain.size() << " bytes, encrypted "
         << cipher.size() << " bytes, " << packets << " packet(s), local cksum " << local_crc << "\n";

    // one message = all the 828 packets and the 1603 answer. on error we send all of it again
    const Exchange send_all_packets = [&]() {
        ensure_connected();
        for (std::size_t i = 0; i < total_packets; ++i) {
            const std::size_t offset = i * protocol::PACKET_CONTENT_SIZE;
            const std::size_t len = std::min(protocol::PACKET_CONTENT_SIZE, cipher.size() - offset);
            protocol::Bytes payload;
            payload.reserve(protocol::SEND_FILE_PREFIX_SIZE + len);
            protocol::write_le<std::uint32_t>(payload, content_size);   // size of all the encrypted file
            protocol::write_le<std::uint32_t>(payload, orig_size);
            protocol::write_le<std::uint16_t>(payload, static_cast<std::uint16_t>(i + 1));
            protocol::write_le<std::uint16_t>(payload, packets);
            protocol::write_fixed_string(payload, file_name, protocol::FILE_NAME_SIZE);
            protocol::append(payload, protocol::slice(cipher, offset, len));
            connection_.send_request(client_id_, RequestCode::SendFile, payload);
        }
        return connection_.receive_response();
    };
    const Validator check_1603 = [&](const net::Response& r) {
        expect_own_client_id(r);
        if (protocol::read_le<std::uint32_t>(r.payload, CRC_RESP_SIZE_OFFSET) != content_size) {
            throw protocol::ProtocolError("1603 reports a different encrypted size");
        }
        const std::string echoed = protocol::read_fixed_string(
            protocol::slice(r.payload, CRC_RESP_NAME_OFFSET, protocol::FILE_NAME_SIZE));
        if (echoed != file_name) throw protocol::ProtocolError("1603 is for a different file: \"" + echoed + "\"");
    };

    for (int mismatches = 0;;) {
        const net::Response r =
            with_retries("sending \"" + file_name + "\"", send_all_packets, {ResponseCode::FileReceivedCrc}, check_1603);
        const std::uint32_t server_crc = protocol::read_le<std::uint32_t>(r.payload, CRC_RESP_CKSUM_OFFSET);
        out_ << "[client] server received \"" << file_name << "\" (1603), server cksum " << server_crc
             << ", local cksum " << local_crc << "\n";

        if (server_crc == local_crc) {
            send_crc_verdict(RequestCode::CrcOk, file_name);
            out_ << "[client] CRC OK - \"" << file_name << "\" verified (900 -> 1604)\n";
            return true;
        }
        ++mismatches;
        if (mismatches <= protocol::MAX_CRC_RETRIES) {
            out_ << "[client] CRC mismatch - sending 901 and re-sending the file (" << mismatches << "/"
                 << protocol::MAX_CRC_RETRIES << ")\n";
            try {
                ensure_connected();
                connection_.send_request(client_id_, RequestCode::CrcRetry,
                                         file_name_field(file_name));   // the server doesn't answer 901
            } catch (const net::ConnectionError& e) {
                out_ << "[client] could not send 901 (" << e.what() << "); re-sending anyway\n";
            }
            continue;
        }
        send_crc_verdict(RequestCode::CrcFailAbort, file_name);
        out_ << "[client] CRC mismatch for the 4th time - gave up on \"" << file_name << "\" (902 -> 1604)\n";
        return false;
    }
}

void Client::send_crc_verdict(RequestCode code, const std::string& file_name) {
    (void)transact(code == RequestCode::CrcOk ? "confirming the CRC (900)" : "aborting the file (902)", code,
                   file_name_field(file_name), {ResponseCode::MessageAck},
                   [this](const net::Response& r) { expect_own_client_id(r); });
}

// ===== sending with retries =====
void Client::ensure_connected() {
    if (!connection_.is_connected()) {
        out_ << "[client] connecting to " << config_.server_ip << ":" << config_.server_port << "\n";
        connection_.connect(config_.server_ip, config_.server_port);
    }
}

// try up to 4 times, and print the error message after each fail
net::Response Client::with_retries(std::string_view what, const Exchange& exchange,
                                   std::initializer_list<ResponseCode> accepted, const Validator& validate) {
    std::string last_problem;
    for (int attempt = 1; attempt <= TOTAL_ATTEMPTS; ++attempt) {
        if (attempt > 1) {
            std::this_thread::sleep_for(RETRY_DELAY);
            out_ << "[client] retrying " << what << " (" << attempt - 1 << "/" << protocol::MAX_ERROR_RETRIES
                 << ")\n";
        }
        try {
            net::Response r = exchange();
            if (is_accepted(r.code(), accepted)) {
                if (validate) validate(r);
                return r;
            }
            last_problem = "the server answered " + code_text(r.header.code);
        } catch (const net::ConnectionError& e) {
            last_problem = std::string("connection problem: ") + e.what();
        } catch (const protocol::ProtocolError& e) {
            connection_.close();   // we can't trust this connection anymore
            last_problem = std::string("invalid response: ") + e.what();
        }
        out_ << SERVER_ERROR_MESSAGE << " (" << what << ": " << last_problem << ")\n";
    }
    throw FatalError(std::string(what) + " failed " + std::to_string(TOTAL_ATTEMPTS) +
                     " times; last problem: " + last_problem);
}

// send one request and wait for the answer, with retries
net::Response Client::transact(std::string_view what, RequestCode code, protocol::ByteView payload,
                               std::initializer_list<ResponseCode> accepted, const Validator& validate) {
    return with_retries(
        what,
        [&]() {
            ensure_connected();
            connection_.send_request(client_id_, code, payload);
            return connection_.receive_response();
        },
        accepted, validate);
}

void Client::expect_own_client_id(const net::Response& response) const {
    if (protocol::read_client_id(response.payload, 0) != client_id_) {
        throw protocol::ProtocolError("response carries a different Client ID");
    }
}

protocol::Bytes Client::name_field() const {
    protocol::Bytes field;
    protocol::write_fixed_string(field, name_, protocol::NAME_SIZE);
    return field;
}

protocol::Bytes Client::file_name_field(const std::string& file_name) {
    protocol::Bytes field;
    protocol::write_fixed_string(field, file_name, protocol::FILE_NAME_SIZE);
    return field;
}

}  // namespace client

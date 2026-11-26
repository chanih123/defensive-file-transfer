// Client.h
// The main logic of the client, by the flow charts of the assignment:
//
//  1. connecting
//     - no me.info  -> register (825 -> 1600), save me.info, make RSA keys,
//                      save priv.key, send the public key (826 -> 1602)
//                      and decrypt the AES key
//     - me.info exists -> reconnect (827 -> 1605) with the key from priv.key.
//                      if we get 1606 we register again as a new client
//       (if me.info has no key, for example the program stopped between
//        1600 and 826, we send 826 again instead of 827)
//  2. for every file in transfer.json: calculate the CRC, encrypt with AES,
//     send in 828 packets and compare with the CRC in 1603.
//     same -> 900. different -> 901 and send again (up to 3 times),
//     and after the 4th time -> 902
//  3. errors: if the server answers with an error (or the connection fails)
//     we print "server responded with an error" and send again, up to 3
//     more times. after that we stop with FatalError
//
// We check every response: the code, the size, that the client ID is ours,
// and the file name and size in 1603.
#pragma once

#include "ClientInfo.h"
#include "Config.h"
#include "Connection.h"
#include "Crypto.h"
#include "Protocol.h"

#include <filesystem>
#include <functional>
#include <initializer_list>
#include <iosfwd>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>

namespace client {

// error we can't continue after. main() prints "Fatal: ..." and exits
class FatalError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

// one file failed (not found, too big ...). we print it and go to the next file
class FileError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

const std::string_view SERVER_ERROR_MESSAGE = "server responded with an error";

// the client - connects to the server and sends the files
class Client {
public:
    Client(config::TransferConfig config, clientinfo::ClientInfoStore store, std::ostream& out);

    // runs everything. returns true if all the files were sent and the CRC was ok.
    // throws FatalError if we can't continue
    bool run();

private:
    using Validator = std::function<void(const net::Response&)>;
    using Exchange = std::function<net::Response()>;

    // connecting
    void establish_session();
    void register_new_client();
    void exchange_keys();
    [[nodiscard]] bool reconnect();   // false if the server sent 1606
    void receive_aes_key(const net::Response& response);

    // files
    [[nodiscard]] bool send_file(const std::filesystem::path& path);
    [[nodiscard]] protocol::Bytes read_file(const std::filesystem::path& path) const;
    void send_crc_verdict(protocol::RequestCode code, const std::string& file_name);

    // sending messages, with retries
    void ensure_connected();
    net::Response with_retries(std::string_view what, const Exchange& exchange,
                               std::initializer_list<protocol::ResponseCode> accepted,
                               const Validator& validate = {});
    net::Response transact(std::string_view what, protocol::RequestCode code,
                           protocol::ByteView payload,
                           std::initializer_list<protocol::ResponseCode> accepted,
                           const Validator& validate = {});
    void expect_own_client_id(const net::Response& response) const;

    [[nodiscard]] protocol::Bytes name_field() const;
    [[nodiscard]] static protocol::Bytes file_name_field(const std::string& file_name);

    config::TransferConfig              config_;
    clientinfo::ClientInfoStore         store_;
    std::ostream&                       out_;
    net::Connection                     connection_;
    std::string                         name_;
    protocol::ClientId                  client_id_{};
    std::optional<crypto::RsaPrivateKey> rsa_;
    std::optional<crypto::AesKey>       aes_;
};

}  // namespace client

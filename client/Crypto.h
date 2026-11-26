// Crypto.h
// Small wrapper around CryptoPP, only for what the protocol needs:
//
//   RSA 1024 - make the keys, export the public key (160 bytes),
//              save and load the private key, and decrypt the AES key
//              from the server (RSA OAEP with SHA1, like PKCS1_OAEP in python)
//   AES 256  - CBC with IV of zeros (from the assignment) and PKCS7 padding,
//              to encrypt the file before we send it
//
// Checks:
//   - every CryptoPP exception becomes a CryptoError
//   - a private key we load must be 1024 bits, pass the CryptoPP checks,
//     have no extra bytes after it, and give a 160 byte public key
//   - the sizes of the RSA data and of the AES key are checked
//   - secret keys are kept in SecByteBlock, it clears the memory at the end
#pragma once

#include "Protocol.h"

#include <cryptopp/rsa.h>
#include <cryptopp/secblock.h>

#include <stdexcept>

namespace crypto {

// error from the encryption code
class CryptoError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

// AES 256 key, the memory is cleared when it is destroyed
class AesKey {
public:
    // throws CryptoError if the key is not 32 bytes
    explicit AesKey(protocol::ByteView key);

    [[nodiscard]] const CryptoPP::byte* data() const noexcept { return key_.data(); }
    [[nodiscard]] std::size_t size() const noexcept { return key_.size(); }

private:
    CryptoPP::SecByteBlock key_;
};

// the RSA keys of the client (the public key is inside the private key)
class RsaPrivateKey {
public:
    // make new random 1024 bit keys
    [[nodiscard]] static RsaPrivateKey generate();

    // load a key that was saved with private_der(), and check it
    [[nodiscard]] static RsaPrivateKey from_der(protocol::ByteView der);

    // the private key as bytes (DER), this is what we save in priv.key
    [[nodiscard]] protocol::Bytes private_der() const;

    // the public key as bytes, always 160 bytes
    [[nodiscard]] protocol::Bytes public_der() const;

    // decrypt the AES key from 1602 or 1605.
    // the input must be 128 bytes and the result must be 32 bytes
    [[nodiscard]] AesKey decrypt_aes_key(protocol::ByteView ciphertext) const;

private:
    explicit RsaPrivateKey(CryptoPP::RSA::PrivateKey key) : key_(std::move(key)) {}
    static void validate(const CryptoPP::RSA::PrivateKey& key);

    CryptoPP::RSA::PrivateKey key_;
};

// encrypt with AES CBC, IV of zeros and PKCS7 padding.
// the result size is always (size / 16 + 1) * 16
[[nodiscard]] protocol::Bytes aes_cbc_encrypt(const AesKey& key, protocol::ByteView plaintext);

// the size after encryption of plain_size bytes
[[nodiscard]] constexpr std::uint64_t aes_cbc_encrypted_size(std::uint64_t plain_size) noexcept {
    return (plain_size / protocol::AES_BLOCK_SIZE + 1) * protocol::AES_BLOCK_SIZE;
}

}  // namespace crypto

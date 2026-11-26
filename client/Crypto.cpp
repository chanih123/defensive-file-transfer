// Crypto.cpp
// The encryption functions (see Crypto.h)
#include "Crypto.h"

#include <cryptopp/aes.h>
#include <cryptopp/filters.h>
#include <cryptopp/modes.h>
#include <cryptopp/osrng.h>
#include <cryptopp/queue.h>

#include <string>
#include <utility>

namespace crypto {

namespace {

// level 3 is the full check of the key in CryptoPP (also checks that p and q are prime)
const unsigned KEY_VALIDATION_LEVEL = 3;

// runs fn and changes CryptoPP exceptions to CryptoError
template <typename Fn>
auto guarded(const char* what, Fn&& fn) -> decltype(fn()) {
    try {
        return fn();
    } catch (const CryptoError&) {
        throw;
    } catch (const CryptoPP::Exception& e) {
        throw CryptoError(std::string(what) + ": " + e.what());
    }
}

// copy all the bytes from the queue
[[nodiscard]] protocol::Bytes queue_to_bytes(CryptoPP::ByteQueue& queue) {
    protocol::Bytes out(static_cast<std::size_t>(queue.MaxRetrievable()));
    const std::size_t got = queue.Get(out.data(), out.size());
    if (got != out.size()) throw CryptoError("internal error: short read from key buffer");
    return out;
}

}  // namespace

// ===== AesKey =====
AesKey::AesKey(protocol::ByteView key) {
    if (key.size() != protocol::AES_KEY_SIZE) {
        throw CryptoError("AES key must be " + std::to_string(protocol::AES_KEY_SIZE) +
                          " bytes, got " + std::to_string(key.size()));
    }
    key_.Assign(key.data(), key.size());
}

// ===== RsaPrivateKey =====
// the key must pass the CryptoPP check and be 1024 bits
void RsaPrivateKey::validate(const CryptoPP::RSA::PrivateKey& key) {
    CryptoPP::AutoSeededRandomPool rng;
    if (!key.Validate(rng, KEY_VALIDATION_LEVEL)) {
        throw CryptoError("RSA private key failed validation");
    }
    const unsigned bits = key.GetModulus().BitCount();
    if (bits != protocol::RSA_KEY_BITS) {
        throw CryptoError("RSA key must be " + std::to_string(protocol::RSA_KEY_BITS) +
                          " bits, got " + std::to_string(bits));
    }
}

RsaPrivateKey RsaPrivateKey::generate() {
    return guarded("RSA key generation", [] {
        CryptoPP::AutoSeededRandomPool rng;
        CryptoPP::RSA::PrivateKey key;
        // CryptoPP uses e = 17, so the public key is 160 bytes
        key.GenerateRandomWithKeySize(rng, static_cast<unsigned>(protocol::RSA_KEY_BITS));
        validate(key);
        RsaPrivateKey result(std::move(key));
        (void)result.public_der();   // throws if the public key is not 160 bytes
        return result;
    });
}

RsaPrivateKey RsaPrivateKey::from_der(protocol::ByteView der) {
    if (der.empty()) throw CryptoError("private key is empty");
    return guarded("loading the RSA private key", [&] {
        CryptoPP::ByteQueue queue;
        queue.Put(der.data(), der.size());
        queue.MessageEnd();

        CryptoPP::RSA::PrivateKey key;
        key.Load(queue);                                   // throws if the key is broken
        if (queue.MaxRetrievable() != 0) {
            throw CryptoError("unexpected data after the private key");
        }
        validate(key);
        RsaPrivateKey result(std::move(key));
        (void)result.public_der();   // the matching public key must be 160 bytes
        return result;
    });
}

protocol::Bytes RsaPrivateKey::private_der() const {
    return guarded("exporting the RSA private key", [&] {
        CryptoPP::ByteQueue queue;
        key_.Save(queue);   // PKCS8 format
        return queue_to_bytes(queue);
    });
}

protocol::Bytes RsaPrivateKey::public_der() const {
    return guarded("exporting the RSA public key", [&] {
        CryptoPP::RSA::PublicKey pub(key_);
        CryptoPP::ByteQueue queue;
        pub.Save(queue);    // X.509 format
        protocol::Bytes der = queue_to_bytes(queue);
        if (der.size() != protocol::PUBLIC_KEY_SIZE) {
            throw CryptoError("public key is " + std::to_string(der.size()) + " bytes, protocol requires " +
                              std::to_string(protocol::PUBLIC_KEY_SIZE));
        }
        return der;
    });
}

AesKey RsaPrivateKey::decrypt_aes_key(protocol::ByteView ciphertext) const {
    return guarded("decrypting the AES key", [&] {
        CryptoPP::RSAES_OAEP_SHA_Decryptor decryptor(key_);
        if (ciphertext.size() != protocol::ENCRYPTED_AES_KEY_SIZE ||
            ciphertext.size() != decryptor.FixedCiphertextLength()) {
            throw CryptoError("encrypted AES key must be " +
                              std::to_string(protocol::ENCRYPTED_AES_KEY_SIZE) + " bytes, got " +
                              std::to_string(ciphertext.size()));
        }
        CryptoPP::AutoSeededRandomPool rng;
        CryptoPP::SecByteBlock plain(decryptor.MaxPlaintextLength(ciphertext.size()));
        const CryptoPP::DecodingResult result =
            decryptor.Decrypt(rng, ciphertext.data(), ciphertext.size(), plain);
        if (!result.isValidCoding) {
            throw CryptoError("RSA-OAEP decryption failed (wrong key or corrupted data)");
        }
        if (result.messageLength != protocol::AES_KEY_SIZE) {
            throw CryptoError("decrypted AES key has " + std::to_string(result.messageLength) +
                              " bytes, expected " + std::to_string(protocol::AES_KEY_SIZE));
        }
        return AesKey(protocol::ByteView(plain.data(), result.messageLength));
    });
}

// ===== AES =====
protocol::Bytes aes_cbc_encrypt(const AesKey& key, protocol::ByteView plaintext) {
    return guarded("AES encryption", [&] {
        const CryptoPP::byte iv[protocol::AES_BLOCK_SIZE] = {};   // IV of zeros, like in the assignment
        CryptoPP::CBC_Mode<CryptoPP::AES>::Encryption encryptor;
        encryptor.SetKeyWithIV(key.data(), key.size(), iv, sizeof(iv));

        protocol::Bytes out;
        out.reserve(static_cast<std::size_t>(aes_cbc_encrypted_size(plaintext.size())));
        CryptoPP::StreamTransformationFilter filter(
            encryptor, new CryptoPP::VectorSink(out),
            CryptoPP::BlockPaddingSchemeDef::PKCS_PADDING);
        filter.Put(plaintext.data(), plaintext.size());
        filter.MessageEnd();

        if (out.size() != aes_cbc_encrypted_size(plaintext.size())) {
            throw CryptoError("unexpected AES ciphertext size");
        }
        return out;
    });
}

}  // namespace crypto

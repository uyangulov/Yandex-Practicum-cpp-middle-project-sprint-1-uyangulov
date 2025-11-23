#include "crypto_guard_ctx.h"
#include <iostream>
#include <openssl/evp.h>
#include <print>
#include <stdexcept>
#include <string>
#include <vector>

struct AesCipherParams
{
    static const size_t KEY_SIZE = 32;             // AES-256 key size
    static const size_t IV_SIZE = 16;              // AES block size (IV length)
    const EVP_CIPHER *cipher = EVP_aes_256_cbc();  // Cipher algorithm

    int encrypt;  // 1 for encryption, 0 for decryption
    std::array<unsigned char, KEY_SIZE> key;  // Encryption key
    std::array<unsigned char, IV_SIZE> iv;    // Initialization vector
};

namespace CryptoGuard
{

class CryptoGuardCtx::Impl
{
public:
    void EncryptFile(std::iostream &inStream, std::iostream &outStream,
                     std::string_view password);
    void DecryptFile(std::iostream &inStream, std::iostream &outStream,
                     std::string_view password);
    void ProcessFile(std::iostream &inStream, std::iostream &outStream,
                     std::string_view password, int dir);
    std::string CalculateChecksum(std::iostream &inStream);

    AesCipherParams CreateCipherParamsFromPassword(std::string_view password)
    {
        AesCipherParams params;
        constexpr std::array<unsigned char, 8> salt = {'1', '2', '3', '4',
                                                       '5', '6', '7', '8'};

        int result = EVP_BytesToKey(
            params.cipher, EVP_sha256(), salt.data(),
            reinterpret_cast<const unsigned char *>(password.data()),
            password.size(), 1, params.key.data(), params.iv.data());

        if (result == 0)
        {
            throw std::runtime_error{"Failed to create a key from password"};
        }
        return params;
    }

private:
};  // namespace CryptoGuard

using EvpCipherCtxPtr =
    std::unique_ptr<EVP_CIPHER_CTX, void (*)(EVP_CIPHER_CTX *)>;

inline EvpCipherCtxPtr MakeEvpCipherCtx()
{
    return EvpCipherCtxPtr(EVP_CIPHER_CTX_new(), &EVP_CIPHER_CTX_free);
}

void CryptoGuardCtx::Impl::DecryptFile(std::iostream &inStream,
                                       std::iostream &outStream,
                                       std::string_view password)
{
    ProcessFile(inStream, outStream, password, 0);
}

void CryptoGuardCtx::Impl::EncryptFile(std::iostream &inStream,
                                       std::iostream &outStream,
                                       std::string_view password)
{
    ProcessFile(inStream, outStream, password, 1);
}

std::string CryptoGuardCtx::Impl::CalculateChecksum(std::iostream &inStream)
{
    return std::string("not implemented");
}

void CryptoGuardCtx::Impl::ProcessFile(std::iostream &inStream,
                                       std::iostream &outStream,
                                       std::string_view password, int dir)
{
    auto params = CreateCipherParamsFromPassword(password);
    params.encrypt = dir;
    int outLen;

    auto ctx = MakeEvpCipherCtx();

    EVP_CipherInit_ex(ctx.get(), params.cipher, nullptr, params.key.data(),
                      params.iv.data(), params.encrypt);

    std::vector<unsigned char> outBuf(16 + EVP_MAX_BLOCK_LENGTH);
    std::vector<unsigned char> inBuf{std::istreambuf_iterator<char>(inStream),
                                     std::istreambuf_iterator<char>()};

    EVP_CipherUpdate(ctx.get(), outBuf.data(), &outLen, inBuf.data(),
                     inBuf.size());

    EVP_CipherFinal_ex(ctx.get(), outBuf.data(), &outLen);

    std::copy(outBuf.begin(), outBuf.end(),
              std::ostreambuf_iterator<char>(outStream));
};

CryptoGuardCtx::CryptoGuardCtx() : pImpl_(std::make_unique<Impl>()) {}
CryptoGuardCtx::~CryptoGuardCtx() {}

// API
void CryptoGuardCtx::EncryptFile(std::iostream &inStream,
                                 std::iostream &outStream,
                                 std::string_view password)
{
    pImpl_->EncryptFile(inStream, outStream, password);
}

void CryptoGuardCtx::DecryptFile(std::iostream &inStream,
                                 std::iostream &outStream,
                                 std::string_view password)
{
    pImpl_->DecryptFile(inStream, outStream, password);
}

std::string CryptoGuardCtx::CalculateChecksum(std::iostream &inStream)
{
    return pImpl_->CalculateChecksum(inStream);
}

}  // namespace CryptoGuard
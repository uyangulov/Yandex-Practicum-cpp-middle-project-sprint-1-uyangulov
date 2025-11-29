#include "crypto_guard_ctx.h"
#include "errors.h"
#include <algorithm>
#include <cassert>
#include <iostream>
#include <memory>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <ostream>
#include <print>
#include <stdexcept>
#include <string>
#include <string_view>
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
    void EncryptFile(std::istream &inStream, std::ostream &outStream,
                     std::string_view password) const;
    void DecryptFile(std::istream &inStream, std::ostream &outStream,
                     std::string_view password) const;
    void ProcessFile(std::istream &inStream, std::ostream &outStream,
                     std::string_view password, int dir) const;
    std::string CalculateChecksum(std::iostream &inStream) const;

    AesCipherParams
    CreateCipherParamsFromPassword(std::string_view password) const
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

void CryptoGuardCtx::Impl::DecryptFile(std::istream &inStream,
                                       std::ostream &outStream,
                                       std::string_view password) const
{
    ProcessFile(inStream, outStream, password, 0);
}

void CryptoGuardCtx::Impl::EncryptFile(std::istream &inStream,
                                       std::ostream &outStream,
                                       std::string_view password) const
{
    ProcessFile(inStream, outStream, password, 1);
}

using EvpMdCtxPtr = std::unique_ptr<EVP_MD_CTX, void (*)(EVP_MD_CTX *)>;

inline EvpMdCtxPtr MakeEvpMdCtxPtr()
{
    return EvpMdCtxPtr(EVP_MD_CTX_new(), &EVP_MD_CTX_free);
}

std::string
CryptoGuardCtx::Impl::CalculateChecksum(std::iostream &inStream) const
{
    auto ctx_ptr = MakeEvpMdCtxPtr();
    const char *digestName = "sha256";
    auto md = EVP_get_digestbyname(digestName);
    int ret = EVP_DigestInit_ex2(ctx_ptr.get(), md, NULL);
    unsigned long err_code;
    if (!ret)
    {
        err_code = ERR_get_error();
        char *err_str = ERR_error_string(err_code, nullptr);
        throw DigestInitFailed(err_str);
    }

    std::vector<char> buffer(8192);
    while (inStream)
    {
        inStream.read(buffer.data(), buffer.size());
        std::streamsize read_bytes = inStream.gcount();
        if (read_bytes <= 0)
            continue;
        int ret = EVP_DigestUpdate(ctx_ptr.get(), buffer.data(), read_bytes);
        if (!ret)
        {
            err_code = ERR_get_error();
            char *err_str = ERR_error_string(err_code, nullptr);
            throw DigestUpdateFailed(err_str);
        }
    }

    unsigned char md_value[EVP_MAX_MD_SIZE];
    unsigned int md_len;
    ret = EVP_DigestFinal_ex(ctx_ptr.get(), md_value, &md_len);
    if (!ret)
    {
        err_code = ERR_get_error();
        char *err_str = ERR_error_string(err_code, nullptr);
        throw DigestFinalizeFailed(err_str);
    }

    std::string hex_str;
    hex_str.reserve(md_len * 2);
    static constexpr char hex_chars[] = "0123456789abcdef";
    for (unsigned int i = 0; i < md_len; ++i)
    {
        hex_str.push_back(hex_chars[(md_value[i] >> 4) & 0xF]);
        hex_str.push_back(hex_chars[md_value[i] & 0xF]);
    }
    return hex_str;
}

void CryptoGuardCtx::Impl::ProcessFile(std::istream &inStream,
                                       std::ostream &outStream,
                                       std::string_view password, int dir) const
{
    auto params = CreateCipherParamsFromPassword(password);
    params.encrypt = dir;
    int outLen;
    auto p = MakeEvpCipherCtx();
    unsigned long err_code;
    int ret =
        EVP_CipherInit_ex(p.get(), params.cipher, nullptr, params.key.data(),
                          params.iv.data(), params.encrypt);
    if (!ret)
    {
        err_code = ERR_get_error();
        char *err_str = ERR_error_string(err_code, nullptr);
        throw CipherInitFailed(err_str);
    }
    constexpr size_t bufferSize = 8192;
    std::vector<unsigned char> inBuffer(bufferSize);
    std::vector<unsigned char> outBuffer(bufferSize + EVP_MAX_BLOCK_LENGTH);

    while (inStream)
    {
        inStream.read(reinterpret_cast<char *>(inBuffer.data()), bufferSize);
        std::streamsize bytesRead = inStream.gcount();
        if (bytesRead <= 0)
            break;
        int outLen = 0;
        ret = EVP_CipherUpdate(p.get(), outBuffer.data(), &outLen,
                               inBuffer.data(), static_cast<int>(bytesRead));
        if (!ret)
        {
            err_code = ERR_get_error();
            char *err_str = ERR_error_string(err_code, nullptr);
            throw CipherUpdateFailed("Cipher Update Failed");
        }
        outStream.write(reinterpret_cast<char *>(outBuffer.data()), outLen);
    }

    int finalLen = 0;
    ret = EVP_CipherFinal_ex(p.get(), outBuffer.data(), &finalLen);
    if (!ret)
    {
        err_code = ERR_get_error();
        char *err_str = ERR_error_string(err_code, nullptr);
        throw CipherFinalizeFailed(err_str);
    }
    outStream.write(reinterpret_cast<char *>(outBuffer.data()), finalLen);
};

CryptoGuardCtx::CryptoGuardCtx() : pImpl_(std::make_unique<Impl>()) {}
CryptoGuardCtx::~CryptoGuardCtx() {}

void CryptoGuardCtx::EncryptFile(std::istream &inStream,
                                 std::ostream &outStream,
                                 std::string_view password) const
{
    pImpl_->EncryptFile(inStream, outStream, password);
}

void CryptoGuardCtx::DecryptFile(std::istream &inStream,
                                 std::ostream &outStream,
                                 std::string_view password) const
{
    pImpl_->DecryptFile(inStream, outStream, password);
}

std::string CryptoGuardCtx::CalculateChecksum(std::iostream &inStream) const
{
    return pImpl_->CalculateChecksum(inStream);
}

}  // namespace CryptoGuard
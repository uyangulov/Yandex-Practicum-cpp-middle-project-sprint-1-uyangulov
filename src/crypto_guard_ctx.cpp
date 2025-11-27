#include "crypto_guard_ctx.h"
#include "errors.h"
#include <algorithm>
#include <cassert>
#include <iostream>
#include <memory>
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
                     std::string_view password);
    void DecryptFile(std::istream &inStream, std::ostream &outStream,
                     std::string_view password);
    void ProcessFile(std::istream &inStream, std::ostream &outStream,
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

void CryptoGuardCtx::Impl::DecryptFile(std::istream &inStream,
                                       std::ostream &outStream,
                                       std::string_view password)
{
    ProcessFile(inStream, outStream, password, 0);
}

void CryptoGuardCtx::Impl::EncryptFile(std::istream &inStream,
                                       std::ostream &outStream,
                                       std::string_view password)
{
    ProcessFile(inStream, outStream, password, 1);
}

using EvpMdCtxPtr = std::unique_ptr<EVP_MD_CTX, void (*)(EVP_MD_CTX *)>;

inline EvpMdCtxPtr MakeEvpMdCtxPtr()
{
    return EvpMdCtxPtr(EVP_MD_CTX_new(), &EVP_MD_CTX_free);
}

std::string CryptoGuardCtx::Impl::CalculateChecksum(std::iostream &inStream)
{
    auto ctx_ptr = MakeEvpMdCtxPtr();
    const char *digestName = "sha256";
    auto md = EVP_get_digestbyname(digestName);
    int ret = EVP_DigestInit_ex2(ctx_ptr.get(), md, NULL);
    if (!ret)
        throw std::runtime_error("Message digest initialization failed.");

    std::vector<char> buffer(8192);
    while (inStream)
    {
        inStream.read(buffer.data(), buffer.size());
        std::streamsize read_bytes = inStream.gcount();
        std::cout << "read_bytes: " << read_bytes << std::endl;
        if (read_bytes <= 0)
            continue;
        int ret = EVP_DigestUpdate(ctx_ptr.get(), buffer.data(), read_bytes);
        if (!ret)
            throw std::runtime_error("Message digest update failed.");
    }

    unsigned char md_value[EVP_MAX_MD_SIZE];
    unsigned int md_len;
    // TODO: verify md_len is always 32
    ret = EVP_DigestFinal_ex(ctx_ptr.get(), md_value, &md_len);
    if (!ret)
        throw std::runtime_error("Message digest finalization failed");

    std::cout << "md_len" << md_len << std::endl;
    assert(md_len == 32);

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
                                       std::string_view password, int dir)
{
    auto params = CreateCipherParamsFromPassword(password);
    params.encrypt = dir;
    int outLen;

    std::cout << "PASSWORD: " << password << std::endl;

    auto p = MakeEvpCipherCtx();

    int ret =
        EVP_CipherInit_ex(p.get(), params.cipher, nullptr, params.key.data(),
                          params.iv.data(), params.encrypt);
    if (!ret)
        throw std::runtime_error("Cipher Init Failed");

    // TODO: can we get rid of allocs at all???
    constexpr size_t bufferSize = 8192;
    std::vector<unsigned char> inBuffer(bufferSize);

    // TODO: why exactly this constant
    std::vector<unsigned char> outBuffer(bufferSize + EVP_MAX_BLOCK_LENGTH);

    while (inStream)
    {
        // TODO: can we assume fail
        // Exception guarantees ???
        inStream.read(reinterpret_cast<char *>(inBuffer.data()), bufferSize);
        std::streamsize bytesRead = inStream.gcount();

        std::cout << "bytesRead " << bytesRead << std::endl;

        if (bytesRead <= 0)
            break;

        int outLen = 0;

        ret = EVP_CipherUpdate(p.get(), outBuffer.data(), &outLen,
                               inBuffer.data(), static_cast<int>(bytesRead));
        if (!ret)
            throw std::runtime_error("Cipher Update Failed");

        std::cout << "outLen " << outLen << std::endl;

        // Can this fail ??
        // Exception guarantees ??
        outStream.write(reinterpret_cast<char *>(outBuffer.data()), outLen);
    }

    int finalLen = 0;
    ret = EVP_CipherFinal_ex(p.get(), outBuffer.data(), &finalLen);

    if (!ret)
        // TODO: custom error type
        throw CipherFinalizeFailed();

    std::cout << "finalLen " << finalLen << std::endl;
    // TODO: can this fail???
    outStream.write(reinterpret_cast<char *>(outBuffer.data()), finalLen);
};

CryptoGuardCtx::CryptoGuardCtx() : pImpl_(std::make_unique<Impl>()) {}
CryptoGuardCtx::~CryptoGuardCtx() {}

// API
void CryptoGuardCtx::EncryptFile(std::istream &inStream,
                                 std::ostream &outStream,
                                 std::string_view password)
{
    pImpl_->EncryptFile(inStream, outStream, password);
}

void CryptoGuardCtx::DecryptFile(std::istream &inStream,
                                 std::ostream &outStream,
                                 std::string_view password)
{
    pImpl_->DecryptFile(inStream, outStream, password);
}

std::string CryptoGuardCtx::CalculateChecksum(std::iostream &inStream)
{
    return pImpl_->CalculateChecksum(inStream);
}

}  // namespace CryptoGuard
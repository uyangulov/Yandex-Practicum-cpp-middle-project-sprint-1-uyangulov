#include "crypto_guard_ctx.h"
#include <gtest/gtest.h>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>

TEST(CryptoGuard, Init) { ASSERT_NO_THROW(CryptoGuard::CryptoGuardCtx ctx); }

TEST(CryptoGuard, Encrypt)
{
    CryptoGuard::CryptoGuardCtx ctx;
    std::string input = "01234567";
    std::string dummy_password = "123";

    std::stringstream iss(std::ios::in | std::ios::out | std::ios::binary);
    std::stringstream oss(std::ios::in | std::ios::out | std::ios::binary);

    iss.write(input.data(), input.size());
    iss.seekg(0);

    ASSERT_NO_THROW(ctx.EncryptFile(iss, oss, dummy_password));
}

TEST(CryptoGuard, EncryptEmptyInput)
{
    CryptoGuard::CryptoGuardCtx ctx;
    std::string input = "";
    std::string dummy_password = "123";

    std::stringstream iss(std::ios::in | std::ios::out | std::ios::binary);
    std::stringstream oss(std::ios::in | std::ios::out | std::ios::binary);

    iss.write(input.data(), input.size());
    iss.seekg(0);
    ASSERT_NO_THROW(ctx.EncryptFile(iss, oss, dummy_password));
}

TEST(CryptoGuard, EncryptThenDecryptEmpty)
{
    CryptoGuard::CryptoGuardCtx ctx;
    std::string input = "";
    std::string dummy_password = "123";

    std::stringstream iss(std::ios::in | std::ios::out | std::ios::binary);
    std::stringstream oss(std::ios::in | std::ios::out | std::ios::binary);
    std::stringstream rss(std::ios::in | std::ios::out | std::ios::binary);

    iss.write(input.data(), input.size());
    iss.seekg(0);
    ASSERT_NO_THROW(ctx.EncryptFile(iss, oss, dummy_password));
    oss.seekg(0);
    ASSERT_NO_THROW(ctx.DecryptFile(oss, rss, dummy_password));
    std::string result = rss.str();
    ASSERT_EQ(result, input);
}

TEST(CryptoGuard, Decrypt)
{
    CryptoGuard::CryptoGuardCtx ctx;
    std::string input = "012345678";
    std::string dummy_password = "123";

    std::stringstream iss(std::ios::in | std::ios::out | std::ios::binary);
    std::stringstream oss(std::ios::in | std::ios::out | std::ios::binary);
    std::stringstream rss(std::ios::in | std::ios::out | std::ios::binary);

    iss.write(input.data(), input.size());
    ASSERT_NO_THROW(ctx.EncryptFile(iss, oss, dummy_password));
    ctx.DecryptFile(oss, rss, dummy_password);
    std::string result = rss.str();
    ASSERT_EQ(result, input);
}

TEST(CryptoGuard, DecryptIncorrectPassword)
{
    CryptoGuard::CryptoGuardCtx ctx;
    std::string input = "012345678";
    std::string dummy_password = "123";

    std::stringstream iss(std::ios::in | std::ios::out | std::ios::binary);
    std::stringstream oss(std::ios::in | std::ios::out | std::ios::binary);
    std::stringstream rss(std::ios::in | std::ios::out | std::ios::binary);

    iss.write(input.data(), input.size());
    EXPECT_NO_THROW(ctx.EncryptFile(iss, oss, dummy_password));
    EXPECT_THROW(ctx.DecryptFile(oss, rss, "THIS_PASSWORD_IS_NOT_CORRECT"),
                 std::runtime_error);
}

TEST(CryptoGuard, DecryptCorruptCipherText)
{
    CryptoGuard::CryptoGuardCtx ctx;
    std::string input = "012345678";
    std::string dummy_password = "123";

    std::stringstream iss(std::ios::in | std::ios::out | std::ios::binary);
    std::stringstream oss(std::ios::in | std::ios::out | std::ios::binary);
    std::stringstream rss(std::ios::in | std::ios::out | std::ios::binary);

    iss.write(input.data(), input.size());
    EXPECT_NO_THROW(ctx.EncryptFile(iss, oss, dummy_password));
    oss << "THIS CORRUPTS DATA SO BAD...";
    EXPECT_THROW(ctx.DecryptFile(oss, rss, dummy_password), std::runtime_error);
}

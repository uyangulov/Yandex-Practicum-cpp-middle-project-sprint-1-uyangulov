#include "crypto_guard_ctx.h"
#include <gtest/gtest.h>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>

TEST(TestComponentName, SimpleCheck) { EXPECT_EQ(1 + 1, 2); }

TEST(CryptoGuard, Init)
{
    CryptoGuard::CryptoGuardCtx ctx;
    ASSERT_TRUE(true);
}

// TODO: compare not by string but by char vecs
TEST(CryptoGuard, Encrypt)
{
    CryptoGuard::CryptoGuardCtx ctx;
    std::string input = "01234567";
    std::string dummy_password = "123";

    std::stringstream iss(std::ios::in | std::ios::out | std::ios::binary);
    std::stringstream oss(std::ios::in | std::ios::out | std::ios::binary);

    iss.write(input.data(), input.size());
    iss.seekg(0);

    EXPECT_NO_THROW(ctx.EncryptFile(iss, oss, dummy_password));

    std::string encrypted = oss.str();
    ASSERT_EQ(encrypted, "\xEE\x93z\xD5"
                         "8]4\xB6\xD6\x11J\x19o\xA8\x7F\x17");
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
    EXPECT_NO_THROW(ctx.EncryptFile(iss, oss, dummy_password));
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
    EXPECT_NO_THROW(ctx.EncryptFile(iss, oss, dummy_password));
    oss.seekg(0);
    ctx.DecryptFile(oss, rss, dummy_password);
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
    // TODO: do i really need to call these seekg?
    iss.seekg(0);
    EXPECT_NO_THROW(ctx.EncryptFile(iss, oss, dummy_password));
    oss.seekg(0);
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
    iss.seekg(0);
    EXPECT_NO_THROW(ctx.EncryptFile(iss, oss, dummy_password));
    oss.seekg(0);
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
    iss.seekg(0);
    EXPECT_NO_THROW(ctx.EncryptFile(iss, oss, dummy_password));
    oss.seekg(0);
    oss << "THIS CORRUPTS DATA SO BAD...";
    EXPECT_THROW(ctx.DecryptFile(oss, rss, dummy_password), std::runtime_error);
}

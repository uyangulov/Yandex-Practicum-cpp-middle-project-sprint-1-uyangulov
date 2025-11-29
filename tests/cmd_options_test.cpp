#include "cmd_options.h"
#include "errors.h"
#include <cstdlib>
#include <gtest/gtest.h>
#include <string>
#include <vector>

// Helper to convert vector<string> to char* argv[]
std::vector<char *> make_argv(const std::vector<std::string> &args)
{
    std::vector<char *> argv;
    for (const auto &arg : args)
    {
        argv.push_back(const_cast<char *>(arg.c_str()));
    }
    argv.push_back(nullptr);  // argv[argc] = nullptr
    return argv;
}

// Suppress std::exit in tests by overriding it
#define EXIT_FAILURE 1
#define EXIT_SUCCESS 0

namespace
{

class ProgramOptionsTest : public ::testing::Test
{
protected:
    void SetUp() override {}

    void TearDown() override {}
};

TEST_F(ProgramOptionsTest, EncryptCommand_Valid)
{
    std::vector<std::string> args = {"cryptoguard", "--command",  "encrypt",
                                     "--input",     "input.txt",  "--output",
                                     "output.txt",  "--password", "secret"};
    auto argv = make_argv(args);
    int argc = static_cast<int>(args.size());

    CryptoGuard::ProgramOptions opts;

    EXPECT_NO_THROW(opts.Parse(argc, argv.data()));
    EXPECT_EQ(opts.GetCommand(),
              CryptoGuard::ProgramOptions::COMMAND_TYPE::ENCRYPT);
    EXPECT_EQ(opts.GetInputFile(), "input.txt");
    EXPECT_EQ(opts.GetOutputFile(), "output.txt");
    EXPECT_EQ(opts.GetPassword(), "secret");
}

TEST_F(ProgramOptionsTest, DecryptCommand_Valid)
{
    std::vector<std::string> args = {"cryptoguard", "--command",  "decrypt",
                                     "--input",     "input.txt",  "--output",
                                     "output.txt",  "--password", "secret"};
    auto argv = make_argv(args);
    int argc = static_cast<int>(args.size());

    CryptoGuard::ProgramOptions opts;

    EXPECT_NO_THROW(opts.Parse(argc, argv.data()));
    EXPECT_EQ(opts.GetCommand(),
              CryptoGuard::ProgramOptions::COMMAND_TYPE::DECRYPT);
}

TEST_F(ProgramOptionsTest, ChecksumCommand_Valid)
{
    std::vector<std::string> args = {"cryptoguard", "--command", "checksum",
                                     "--input", "file.txt"};
    auto argv = make_argv(args);
    int argc = static_cast<int>(args.size());

    CryptoGuard::ProgramOptions opts;

    EXPECT_NO_THROW(opts.Parse(argc, argv.data()));
    EXPECT_EQ(opts.GetCommand(),
              CryptoGuard::ProgramOptions::COMMAND_TYPE::CHECKSUM);
}

TEST_F(ProgramOptionsTest, EncryptCommand_MissingOptions)
{
    std::vector<std::string> args = {"cryptoguard", "--command", "encrypt",
                                     "--input", "input.txt"};
    auto argv = make_argv(args);
    int argc = static_cast<int>(args.size());

    CryptoGuard::ProgramOptions opts;

    EXPECT_EXIT(opts.Parse(argc, argv.data()),
                ::testing::ExitedWithCode(EXIT_FAILURE), ".*");
}

TEST_F(ProgramOptionsTest, UnknownCommand)
{
    std::vector<std::string> args = {"cryptoguard", "--command", "unknown"};
    auto argv = make_argv(args);
    int argc = static_cast<int>(args.size());

    CryptoGuard::ProgramOptions opts;

    EXPECT_EXIT(opts.Parse(argc, argv.data()),
                ::testing::ExitedWithCode(EXIT_FAILURE), ".*");
}

TEST_F(ProgramOptionsTest, HelpFlag)
{
    std::vector<std::string> args = {"cryptoguard", "--help"};
    auto argv = make_argv(args);
    int argc = static_cast<int>(args.size());

    CryptoGuard::ProgramOptions opts;

    EXPECT_EXIT(opts.Parse(argc, argv.data()),
                ::testing::ExitedWithCode(EXIT_SUCCESS), ".*");
}

}  // namespace

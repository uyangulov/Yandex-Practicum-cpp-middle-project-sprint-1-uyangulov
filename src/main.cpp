#include "cmd_options.h"
#include "crypto_guard_ctx.h"
#include <algorithm>
#include <array>
#include <fstream>
#include <iostream>
#include <openssl/evp.h>
#include <print>
#include <stdexcept>
#include <string>
#include <string_view>

using COMMAND_TYPE = CryptoGuard::ProgramOptions::COMMAND_TYPE;

// TODO: const
std::string runCheckSum(const CryptoGuard::ProgramOptions &options,
                        CryptoGuard::CryptoGuardCtx &ctx)
{
    std::fstream inputfile;
    inputfile.open(options.GetInputFile());
    auto s = ctx.CalculateChecksum(inputfile);
    inputfile.close();
    return s;
}

void runEncrypt(const CryptoGuard::ProgramOptions &options,
                CryptoGuard::CryptoGuardCtx &ctx)
{
    std::fstream inputfile, outfile;
    inputfile.open(options.GetInputFile());
    outfile.open(options.GetOutputFile());
    ctx.EncryptFile(inputfile, outfile, options.GetPassword());
    inputfile.close();
    outfile.close();
}

void runDecrypt(const CryptoGuard::ProgramOptions &options,
                CryptoGuard::CryptoGuardCtx &ctx)
{
    std::fstream inputfile, outfile;
    inputfile.open(options.GetInputFile());
    outfile.open(options.GetOutputFile());
    ctx.DecryptFile(inputfile, outfile, options.GetPassword());
    inputfile.close();
    outfile.close();
}

int main(int argc, char *argv[])
{
    CryptoGuard::ProgramOptions options;
    options.Parse(argc, argv);

    std::cout << options.GetCommand() << std::endl;
    std::cout << options.GetInputFile() << std::endl;
    std::cout << options.GetOutputFile() << std::endl;

    CryptoGuard::CryptoGuardCtx cryptoCtx;
    switch (options.GetCommand())
    {
    case CryptoGuard::ProgramOptions::COMMAND_TYPE::CHECKSUM:
        runCheckSum(options, cryptoCtx);
        break;
    case CryptoGuard::ProgramOptions::COMMAND_TYPE::ENCRYPT:
        runEncrypt(options, cryptoCtx);
        break;
    case CryptoGuard::ProgramOptions::COMMAND_TYPE::DECRYPT:
        runDecrypt(options, cryptoCtx);
        break;
    }
}
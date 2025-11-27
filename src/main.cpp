#include "cmd_options.h"
#include "crypto_guard_ctx.h"
#include <algorithm>
#include <array>
#include <fstream>
#include <iostream>
#include <openssl/evp.h>
#include <ostream>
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
    if (!inputfile)
    {
        std::cerr << "ERROR: cannot open input file: " << options.GetInputFile()
                  << std::endl;
        // TODO: if here, do I need to close input file????
        return "";
    }
    auto s = ctx.CalculateChecksum(inputfile);
    inputfile.close();
    return s;
}

void runEncrypt(const CryptoGuard::ProgramOptions &options,
                CryptoGuard::CryptoGuardCtx &ctx)
{
    std::ifstream inputfile;

    inputfile.open(options.GetInputFile(), std::ios::binary);
    if (!inputfile)
    {
        std::cerr << "ERROR: cannot open input file: " << options.GetInputFile()
                  << std::endl;
        return;
    }

    std::ofstream outfile;
    outfile.open(options.GetOutputFile(), std::ios::binary);
    if (!outfile)
    {
        std::cerr << "ERROR: cannot open output file: "
                  << options.GetOutputFile() << std::endl;
        // TODO: if here, do I need to close input file????
        return;
    }

    ctx.EncryptFile(inputfile, outfile, options.GetPassword());
    inputfile.close();
    outfile.close();
}

void runDecrypt(const CryptoGuard::ProgramOptions &options,
                CryptoGuard::CryptoGuardCtx &ctx)
{
    std::ifstream inputfile;
    std::ofstream outfile;
    inputfile.open(options.GetInputFile(), std::ios::binary);
    outfile.open(options.GetOutputFile(), std::ios::binary);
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
        std::cout << "running checksum command" << std::endl;
        std::cout << "checksum " << runCheckSum(options, cryptoCtx)
                  << std::endl;
        break;
    case CryptoGuard::ProgramOptions::COMMAND_TYPE::ENCRYPT:
        std::cout << "running decrypt command" << std::endl;
        runEncrypt(options, cryptoCtx);
        break;
    case CryptoGuard::ProgramOptions::COMMAND_TYPE::DECRYPT:
        std::cout << "running decrypt command" << std::endl;
        runDecrypt(options, cryptoCtx);
        break;
    }
}
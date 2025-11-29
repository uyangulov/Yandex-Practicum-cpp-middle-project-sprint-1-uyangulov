#include "cmd_options.h"
#include "crypto_guard_ctx.h"
#include "errors.h"
#include <algorithm>
#include <array>
#include <fstream>
#include <ios>
#include <iostream>
#include <openssl/evp.h>
#include <ostream>
#include <print>
#include <stdexcept>
#include <string>
#include <string_view>

// TODO: better file management

// TODO: std::print instead of cout

// TODO: formatting

// TODO: std::string to string view?s

using COMMAND_TYPE = CryptoGuard::ProgramOptions::COMMAND_TYPE;

std::string runCheckSum(const CryptoGuard::ProgramOptions &options,
                        CryptoGuard::CryptoGuardCtx &ctx)
{
    std::fstream inputfile(options.GetInputFile(), std::ios::binary);
    if (!inputfile)
    {
        throw std::runtime_error("Cannot open input file: " +
                                 options.GetInputFile());
    }
    auto s = ctx.CalculateChecksum(inputfile);
    return s;
}

void runEncrypt(const CryptoGuard::ProgramOptions &options,
                CryptoGuard::CryptoGuardCtx &ctx)
{
    std::ifstream inputfile(options.GetInputFile(), std::ios::binary);
    if (!inputfile)
        throw std::runtime_error("Cannot open input file: " +
                                 options.GetInputFile());

    std::ofstream outfile(options.GetOutputFile(), std::ios::binary);
    if (!outfile)
        throw std::runtime_error("Cannot open input file: " +
                                 options.GetOutputFile());

    ctx.EncryptFile(inputfile, outfile, options.GetPassword());
}

void runDecrypt(const CryptoGuard::ProgramOptions &options,
                CryptoGuard::CryptoGuardCtx &ctx)
{
    std::ifstream inputfile(options.GetInputFile(), std::ios::binary);
    if (!inputfile)
        throw std::runtime_error("Cannot open input file: " +
                                 options.GetInputFile());
    std::ofstream outfile(options.GetOutputFile(), std::ios::binary);
    if (!outfile)
        throw std::runtime_error("Cannot open input file: " +
                                 options.GetOutputFile());
    ctx.DecryptFile(inputfile, outfile, options.GetPassword());
}

int main(int argc, char *argv[])
{
    try
    {
        CryptoGuard::ProgramOptions options;
        options.Parse(argc, argv);
        CryptoGuard::CryptoGuardCtx cryptoCtx;
        switch (options.GetCommand())
        {
        case CryptoGuard::ProgramOptions::COMMAND_TYPE::CHECKSUM:
            std::cout << runCheckSum(options, cryptoCtx) << std::endl;
            break;
        case CryptoGuard::ProgramOptions::COMMAND_TYPE::ENCRYPT:
            runEncrypt(options, cryptoCtx);
            break;
        case CryptoGuard::ProgramOptions::COMMAND_TYPE::DECRYPT:
            runDecrypt(options, cryptoCtx);
            break;
        }
    }
    catch (DigestError &e)
    {
        std::cerr << e.what() << std::endl;
        std::cerr << "Unable to calculate checksum" << std::endl;
        exit(EXIT_FAILURE);
    }
    catch (CipherError &e)
    {
        std::cerr << e.what() << std::endl;
        std::cerr << "Unable to encrypt/decrypt file" << std::endl;
        exit(EXIT_FAILURE);
    }
    catch (const std::exception &e)
    {
        std::cerr << "Fatal error: " << e.what() << std::endl;
        return EXIT_FAILURE;
    }
}

#include "cmd_options.h"
#include "crypto_guard_ctx.h"
#include "errors.h"
#include <fstream>
#include <ios>
#include <iostream>
#include <openssl/evp.h>
#include <ostream>
#include <string>

// TODO: std::print instead of cout

// TODO: formatting

// TODO: std::string to string view?

// TODO: errors on encrypting the same file

using COMMAND_TYPE = CryptoGuard::ProgramOptions::COMMAND_TYPE;

static void PrintHelp()
{
    std::cout << "CryptoGuard\n"
              << "\nUsage:\n"
              << "--command <encrypt|decrypt|checksum> [options]\n\n"
              << "Options:\n"
              << "  --command <cmd>     Command to execute.\n"
              << "  --input <file>      Input file.\n"
              << "  --output <file>     Output file.\n"
              << "  --help              Show this help.\n\n";
}

static std::string runCheckSum(const CryptoGuard::ProgramOptions &options,
                               CryptoGuard::CryptoGuardCtx &ctx)
{
    std::ifstream inputfile(options.GetInputFile(), std::ios::binary);
    if (!inputfile)
        throw CryptoGuard::IoError("Cannot open input file: " +
                                   options.GetInputFile());
    auto s = ctx.CalculateChecksum(inputfile);
    return s;
}

static void runEncrypt(const CryptoGuard::ProgramOptions &options,
                       CryptoGuard::CryptoGuardCtx &ctx)
{

    if (options.GetInputFile() == options.GetOutputFile())
    {
        throw CryptoGuard::IoError("Input and output files cannot be the same");
    }
    std::ifstream inputfile(options.GetInputFile(), std::ios::binary);
    if (!inputfile)
        throw CryptoGuard::IoError("Cannot open input file: " +
                                   options.GetInputFile());

    std::ofstream outfile(options.GetOutputFile(), std::ios::binary);
    if (!outfile)
        throw CryptoGuard::IoError("Cannot open output file: " +
                                   options.GetOutputFile());

    ctx.EncryptFile(inputfile, outfile, options.GetPassword());
}

static void runDecrypt(const CryptoGuard::ProgramOptions &options,
                       CryptoGuard::CryptoGuardCtx &ctx)
{
    if (options.GetInputFile() == options.GetOutputFile())
    {
        throw CryptoGuard::IoError("Input and output files cannot be the same");
    }
    std::ifstream inputfile(options.GetInputFile(), std::ios::binary);
    if (!inputfile)
        throw CryptoGuard::IoError("Cannot open input file: " +
                                   options.GetInputFile());

    std::ofstream outfile(options.GetOutputFile(), std::ios::binary);
    if (!outfile)
        throw CryptoGuard::IoError("Cannot open output file: " +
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
    catch (const CryptoGuard::HelpRequested &)
    {
        PrintHelp();
        return EXIT_SUCCESS;
    }
    catch (const CryptoGuard::ParseError &e)
    {
        std::cerr << "Argument error: " << e.what() << "\n\n";
        PrintHelp();
        return EXIT_FAILURE;
    }
    catch (const CryptoGuard::IoError &e)
    {
        std::cerr << "I/O error: " << e.what() << std::endl;
        return EXIT_FAILURE;
    }
    catch (const CryptoGuard::ChecksumError &e)
    {
        std::cerr << e.what() << std::endl;
        std::cerr << "Unable to calculate checksum" << std::endl;
        return EXIT_FAILURE;
    }
    catch (const CryptoGuard::CryptoError &e)
    {
        std::cerr << e.what() << std::endl;
        std::cerr << "Unable to encrypt/decrypt file" << std::endl;
        return EXIT_FAILURE;
    }
    catch (const std::exception &e)
    {
        std::cerr << "Fatal error: " << e.what() << std::endl;
        return EXIT_FAILURE;
    }

    return EXIT_SUCCESS;
}

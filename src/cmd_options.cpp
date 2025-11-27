#include "cmd_options.h"
#include <boost/program_options/value_semantic.hpp>
#include <cstdlib>
#include <iostream>

namespace CryptoGuard
{

ProgramOptions::ProgramOptions() : desc_("Allowed options")
{
    desc_.add_options()("help,h", "Print this help message.")(
        "command", po::value(&command_),
        "Command to execute. Possible values: encrypt, decrypt, checksum")(
        "password,p", po::value(&password_),
        "password")("input,i", po::value(&inputFile_), "input file")(
        "output,o", po::value(&outputFile_), "output file");
}

ProgramOptions::~ProgramOptions() = default;

// TODO static??
// TODO program name??
void PrintHelp()
{
    std::cout
        << "CryptoGuard\n"
        << "\nUsage:\n"
        << "  cryptoguard --command <encrypt|decrypt|checksum> [options]\n\n"
        << "Options:\n"
        << "  --command <cmd>     Command to execute.\n"
        << "  --input <file>      Input file.\n"
        << "  --output <file>     Output file.\n"
        << "  --help              Show this help.\n\n";
}

void ProgramOptions::Parse(int argc, char *argv[])
{
    try
    {
        po::store(po::command_line_parser(argc, argv).options(desc_).run(), vm);
        po::notify(vm);
    }
    catch (const boost::program_options::error &ex)
    {
        PrintHelp();
        exit(EXIT_FAILURE);
    }
    catch (const std::out_of_range &e)
    {
        PrintHelp();
        exit(EXIT_FAILURE);
    }

    if (vm.contains("help"))
    {
        PrintHelp();
        exit(EXIT_SUCCESS);
    }
    if (argc == 1 || !vm.contains("command"))
    {
        PrintHelp();
        exit(EXIT_FAILURE);
    }

    auto cmd = GetCommand();

    switch (cmd)
    {
    case CryptoGuard::ProgramOptions::COMMAND_TYPE::ENCRYPT:
    {
        if (!vm.contains("input") || !vm.contains("output") ||
            !vm.contains("password"))
        {
            std::cerr << "Error: encrypt requires --input, --output, and "
                         "--password.\n";
            exit(EXIT_FAILURE);
        }
        break;
    }

    case CryptoGuard::ProgramOptions::COMMAND_TYPE::DECRYPT:
    {
        if (!vm.contains("input") || !vm.contains("output") ||
            !vm.contains("password"))
        {
            std::cerr << "Error: decrypt requires --input, --output, and "
                         "--password.\n";
            exit(EXIT_FAILURE);
        }
        break;
    }

    case CryptoGuard::ProgramOptions::COMMAND_TYPE::CHECKSUM:
    {
        if (!vm.contains("input"))
        {
            std::cerr << "Error: checksum requires --input.\n";
            exit(EXIT_FAILURE);
        }

        if (vm.contains("output"))
        {
            std::cerr << "Error: checksum does not accept --output.\n";
            exit(EXIT_FAILURE);
        }

        if (vm.contains("password"))
        {
            std::cerr << "Error: checksum does not accept --password.\n";
            exit(EXIT_FAILURE);
        }

        break;
    }

    default:
        std::cerr << "Error: unknown command.\n";
        exit(EXIT_FAILURE);
    }
}

}  // namespace CryptoGuard

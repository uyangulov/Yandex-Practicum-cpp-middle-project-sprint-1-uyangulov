#include "cmd_options.h"
#include "errors.h"
#include <boost/program_options/value_semantic.hpp>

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

void ProgramOptions::Parse(int argc, char *argv[])
{
    try
    {
        po::store(po::command_line_parser(argc, argv).options(desc_).run(), vm);
        po::notify(vm);
    }
    catch (const boost::program_options::error &e)
    {
        throw CryptoGuard::ParseError(e.what());
    }
    catch (const std::out_of_range &e)
    {
        throw CryptoGuard::ParseError(e.what());
    }

    if (vm.contains("help"))
    {
        throw CryptoGuard::HelpRequested("Help requested");
    }
    if (argc == 1 || !vm.contains("command"))
    {
        throw CryptoGuard::ParseError("Missing required --command argument");
    }

    auto cmd = GetCommand();

    switch (cmd)
    {
    case CryptoGuard::ProgramOptions::COMMAND_TYPE::ENCRYPT:
        if (!vm.contains("input") || !vm.contains("output") ||
            !vm.contains("password"))
            throw CryptoGuard::ParseError(
                "encrypt requires --input, --output, and --password");
        break;

    case CryptoGuard::ProgramOptions::COMMAND_TYPE::DECRYPT:
        if (!vm.contains("input") || !vm.contains("output") ||
            !vm.contains("password"))
            throw CryptoGuard::ParseError(
                "decrypt requires --input, --output, and --password");
        break;

    case COMMAND_TYPE::CHECKSUM:
        if (!vm.contains("input"))
            throw CryptoGuard::ParseError("checksum requires --input");

        if (vm.contains("output"))
            throw CryptoGuard::ParseError("checksum does not accept --output");

        if (vm.contains("password"))
            throw CryptoGuard::ParseError(
                "checksum does not accept --password");

        break;

    default:
        throw CryptoGuard::ParseError("Unknown command");
    }
}

}  // namespace CryptoGuard

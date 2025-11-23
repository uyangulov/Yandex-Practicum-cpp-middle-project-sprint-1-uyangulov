#include "cmd_options.h"
#include <boost/program_options/value_semantic.hpp>
#include <cstdlib>
#include <iostream>

namespace CryptoGuard
{

inline std::ostream &operator<<(std::ostream &os,
                                ProgramOptions::COMMAND_TYPE cmd)
{
    os << "encrypt";
    return os;
}

inline std::istream &operator>>(std::istream &is,
                                ProgramOptions::COMMAND_TYPE &cmd)
{
    std::string input;
    is >> input;
    cmd = ProgramOptions::COMMAND_TYPE::ENCRYPT;
    return is;
}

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
    po::variables_map vm;
    po::store(po::command_line_parser(argc, argv).options(desc_).run(), vm);

    if (argc == 1 || vm.contains("help"))
    {
        std::cout << "CryptoGuard" << "\n\nUsage:\n"
                  << "  " << argv[0] << " <command> [options]\n\n"
                  << "Commands:\n"
                  << "  encrypt       Encrypt file.\n"
                  << "  decrypt   Decrypt file. \n"
                  << "  checksum    Calculate checksum.\n";

        // TODO: enum with exit status
        exit(1);
    }
}

}  // namespace CryptoGuard

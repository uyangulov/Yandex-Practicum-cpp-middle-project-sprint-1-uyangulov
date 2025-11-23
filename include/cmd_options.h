#pragma once

#include <boost/program_options.hpp>
#include <string>
#include <unordered_map>

namespace po = boost::program_options;

namespace CryptoGuard
{

class ProgramOptions
{
public:
    ProgramOptions();
    ~ProgramOptions();

    enum class COMMAND_TYPE
    {
        ENCRYPT,
        DECRYPT,
        CHECKSUM,
    };

    void Parse(int argc, char *argv[]);

    COMMAND_TYPE GetCommand() const { return command_; }
    std::string GetInputFile() const { return inputFile_; }
    std::string GetOutputFile() const { return outputFile_; }
    std::string GetPassword() const { return password_; }

private:
    inline static std::unordered_map<std::string_view, COMMAND_TYPE>
        commandMapping_ = {
            {"encrypt", ProgramOptions::COMMAND_TYPE::ENCRYPT},
            {"decrypt", ProgramOptions::COMMAND_TYPE::DECRYPT},
            {"checksum", ProgramOptions::COMMAND_TYPE::CHECKSUM},
    };

    COMMAND_TYPE command_;
    std::string inputFile_;
    std::string outputFile_;
    std::string password_;

    // TODO: vm destroyed?
    po::variables_map vm;

    friend std::istream &operator>>(std::istream &is, COMMAND_TYPE &cmd);

    friend std::ostream &operator<<(std::ostream &os,
                                    ProgramOptions::COMMAND_TYPE cmd);

    boost::program_options::options_description desc_;
};

inline std::ostream &operator<<(std::ostream &os,
                                ProgramOptions::COMMAND_TYPE cmd)
{
    switch (cmd)
    {
    case ProgramOptions::COMMAND_TYPE::ENCRYPT:
        os << "encrypt";
        break;
    case ProgramOptions::COMMAND_TYPE::DECRYPT:
        os << "decrypt";
        break;
    case ProgramOptions::COMMAND_TYPE::CHECKSUM:
        os << "checksum";
        break;
    }
    return os;
}

inline std::istream &operator>>(std::istream &is,
                                ProgramOptions::COMMAND_TYPE &cmd)
{
    std::string input;
    is >> input;
    cmd = ProgramOptions::commandMapping_.at(input);
    return is;
}

}  // namespace CryptoGuard

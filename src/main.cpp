#include "cmd_options.h"
#include "crypto_guard_ctx.h"
#include <algorithm>
#include <array>
#include <iostream>
#include <openssl/evp.h>
#include <print>
#include <stdexcept>
#include <string>

using COMMAND_TYPE = CryptoGuard::ProgramOptions::COMMAND_TYPE;

int main(int argc, char *argv[])
{
    CryptoGuard::ProgramOptions options;
    options.Parse(argc, argv);

    std::cout << options.GetCommand() << std::endl;
    std::cout << options.GetInputFile() << std::endl;
    std::cout << options.GetOutputFile() << std::endl;
    CryptoGuard::CryptoGuardCtx cryptoCtx;
}
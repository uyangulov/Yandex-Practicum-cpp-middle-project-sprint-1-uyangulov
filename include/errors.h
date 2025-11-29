#include <stdexcept>

namespace CryptoGuard
{

class CryptoError : public std::runtime_error
{
public:
    using std::runtime_error::runtime_error;
};

class ChecksumError : public std::runtime_error
{
public:
    using std::runtime_error::runtime_error;
};

struct HelpRequested : public std::runtime_error
{
    using std::runtime_error::runtime_error;
};

struct ParseError : public std::runtime_error
{
    using std::runtime_error::runtime_error;
};

struct IoError : public std::runtime_error
{
    using std::runtime_error::runtime_error;
};

}  // namespace CryptoGuard

#include <stdexcept>

class Error : public std::runtime_error
{
public:
    using std::runtime_error::runtime_error;
};

class CipherFinalizeFailed : public Error
{
public:
    explicit CipherFinalizeFailed() : Error("Cipher Finalize Failed") {}
};

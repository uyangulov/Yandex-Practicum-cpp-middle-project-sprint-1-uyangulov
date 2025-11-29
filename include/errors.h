#include <stdexcept>

class CipherError : public std::runtime_error
{
public:
    using std::runtime_error::runtime_error;
};

class CipherFinalizeFailed : public CipherError
{
public:
    explicit CipherFinalizeFailed(const std::string &s) : CipherError(s) {}
    CipherFinalizeFailed() : CipherError("Cipher Finalize Failed") {}
};

class CipherInitFailed : public CipherError
{
public:
    explicit CipherInitFailed(const std::string &s) : CipherError(s) {}
    CipherInitFailed() : CipherError("Cipher Init Failed") {}
};

class CipherUpdateFailed : public CipherError
{
public:
    explicit CipherUpdateFailed(const std::string &s) : CipherError(s) {}
    CipherUpdateFailed() : CipherError("Cipher Init Failed") {}
};

class DigestError : public std::runtime_error
{
public:
    using std::runtime_error::runtime_error;
};

class DigestFinalizeFailed : public DigestError
{
public:
    explicit DigestFinalizeFailed(const std::string &s) : DigestError(s) {}
    DigestFinalizeFailed() : DigestError("Digest Finalize Failed") {}
};

class DigestInitFailed : public DigestError
{
public:
    explicit DigestInitFailed(const std::string &s) : DigestError(s) {}
    DigestInitFailed() : DigestError("Digest Init Failed") {}
};

class DigestUpdateFailed : public DigestError
{
public:
    explicit DigestUpdateFailed(const std::string &s) : DigestError(s) {}
    DigestUpdateFailed() : DigestError("Digest Init Failed") {}
};
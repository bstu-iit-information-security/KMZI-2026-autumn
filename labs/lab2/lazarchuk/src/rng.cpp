#include "rng.hpp"

#include <sys/random.h>

#include <cerrno>
#include <cstdlib>

namespace rng {
void random_bytes(uint8_t* buf, size_t n) {
    size_t off = 0;
    while (off < n) {
        ssize_t r = getrandom(buf + off, n - off, 0);
        if (r < 0) {
            if (errno == EINTR) continue;
            std::abort();  // нет источника энтропии - продолжать небезопасно
        }
        off += static_cast<size_t>(r);
    }
}
}  // namespace rng

#include "rsa_oaep.hpp"

#include <cstring>

#include "ct.hpp"
#include "rsa_core.hpp"

namespace rsa_oaep {

bool encrypt(const nt::KeyPair& key, const uint8_t* msg, size_t mlen, const uint8_t* label,
             size_t llen, uint8_t cipher[oaep::K]) {
    if (key.k != oaep::K) return false;
    uint8_t em[oaep::K];
    if (!oaep::encode(msg, mlen, label, llen, em)) return false;
    bool ok = rsa::encrypt_bytes(key.n, key.e, em, oaep::K, cipher);
    ct::secure_zero(em, sizeof em);
    return ok;
}

int decrypt(const nt::KeyPair& key, const uint8_t cipher[oaep::K], const uint8_t* label, size_t llen,
            uint8_t out[oaep::MAX_MSG], size_t* outlen) {
    uint8_t em[oaep::K];
    // Проверка c < N - публичная; при провале всё равно прогоняем decode на нулевом EM,
    // чтобы время ответа не отличалось от остальных ошибок.
    const bool ok = (key.k == oaep::K) && rsa::decrypt_crt_bytes(key, cipher, oaep::K, em);
    if (!ok) std::memset(em, 0, sizeof em);
    int st = oaep::decode(em, label, llen, out, outlen);
    ct::secure_zero(em, sizeof em);
    return st & static_cast<int>(ok);
}

}  // namespace rsa_oaep

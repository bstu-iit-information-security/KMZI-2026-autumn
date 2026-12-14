// Фасад: RSA-OAEP = OAEP (модуль 3) + сырое RSA-CRT (модуль 2) над ключами из модуля 1.
#pragma once
#include <cstddef>
#include <cstdint>

#include "numtheory.hpp"
#include "oaep.hpp"

namespace rsa_oaep {

// cipher[oaep::K] = RSA_enc( OAEP_encode(msg) ). false, если сообщение слишком длинное.
bool encrypt(const nt::KeyPair& key, const uint8_t* msg, size_t mlen, const uint8_t* label,
             size_t llen, uint8_t cipher[oaep::K]);

// OAEP_decode( RSA_dec_CRT(ct) ). 1 - успех, 0 - любая ошибка (без различения причин).
int decrypt(const nt::KeyPair& key, const uint8_t cipher[oaep::K], const uint8_t* label, size_t llen,
            uint8_t out[oaep::MAX_MSG], size_t* outlen);

}  // namespace rsa_oaep

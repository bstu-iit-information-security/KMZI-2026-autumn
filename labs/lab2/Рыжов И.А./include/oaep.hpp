#pragma once

#include <cstddef>
#include <cstdint>

// OAEP (PKCS#1 v2.1) с MGF1-SHA384 для 4096-битного модуля.
// Все буферы — статические массивы фиксированного размера, куча не
// используется. Деинкапсуляция не делает ранних выходов: ошибки собираются
// в маску, длина сообщения и его содержимое извлекаются безусловно.
class Oaep {
public:
    static constexpr int kHashLen = 48;
    static constexpr int kModulusBytes = 512;
    static constexpr int kMaxMessage = kModulusBytes - 2 * kHashLen - 2;  // 414
    static constexpr int kDbLen = kModulusBytes - kHashLen - 1;           // 463

    static bool encode(const uint8_t* message, std::size_t message_len,
                       const uint8_t* label, std::size_t label_len,
                       uint8_t em[kModulusBytes]);

    static bool encode_with_seed(const uint8_t* message, std::size_t message_len,
                                 const uint8_t* label, std::size_t label_len,
                                 const uint8_t seed[kHashLen],
                                 uint8_t em[kModulusBytes]);

    static bool decode(const uint8_t em[kModulusBytes],
                       const uint8_t* label, std::size_t label_len,
                       uint8_t message[kMaxMessage],
                       std::size_t& message_len);
};

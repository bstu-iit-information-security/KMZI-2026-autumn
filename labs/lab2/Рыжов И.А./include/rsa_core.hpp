#pragma once

#include "rsa_math.hpp"

// Вычислительное ядро RSA. Шифрование — прямое возведение в степень по
// открытому модулю, расшифрование — CRT (алгоритм Гарнера) с двумя
// возведениями в степень половинной длины.
class RsaCore {
public:
    static bool encrypt(Bn& cipher, const Bn& message, const Bn& exponent, const Bn& modulus);
    static bool decrypt(Bn& message, const Bn& cipher, const RsaKey& key);
};

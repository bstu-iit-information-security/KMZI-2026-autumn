// Демонстрация: генерация ключа 4096 бит -> RSA-OAEP(SHA-256) шифрование -> расшифрование (CRT).
#include <chrono>
#include <cstdio>
#include <cstring>

#include "rsa_oaep.hpp"

static void hex_prefix(const char* name, const uint8_t* p, size_t n, size_t show) {
    std::printf("%s (%zu байт): ", name, n);
    for (size_t i = 0; i < show && i < n; ++i) std::printf("%02x", p[i]);
    std::printf("...\n");
}

int main() {
    nt::Ctx ctx;
    nt::KeyPair key;

    auto t0 = std::chrono::steady_clock::now();
    nt::generate_keypair(4096, 65537, key, ctx);
    auto t1 = std::chrono::steady_clock::now();
    std::printf("Ключ сгенерирован за %.2f с: N = %d бит, p = %d бит, q = %d бит, e = 65537\n",
                std::chrono::duration<double>(t1 - t0).count(), key.n.bits(), key.p.bits(),
                key.q.bits());

    const char* text = "Привет! Это сообщение зашифровано RSA-4096 + OAEP(SHA-256).";
    const uint8_t* msg = reinterpret_cast<const uint8_t*>(text);
    const size_t mlen = std::strlen(text);

    uint8_t c1[oaep::K], c2[oaep::K];
    rsa_oaep::encrypt(key, msg, mlen, nullptr, 0, c1);
    rsa_oaep::encrypt(key, msg, mlen, nullptr, 0, c2);
    hex_prefix("Шифротекст #1", c1, sizeof c1, 24);
    hex_prefix("Шифротекст #2", c2, sizeof c2, 24);
    std::printf("Одинаковое сообщение -> разные шифротексты (вероятностная схема): %s\n",
                std::memcmp(c1, c2, sizeof c1) != 0 ? "да" : "НЕТ");

    uint8_t out[oaep::MAX_MSG];
    size_t outlen = 0;
    int ok = rsa_oaep::decrypt(key, c1, nullptr, 0, out, &outlen);
    std::printf("Расшифрование: статус=%d, длина=%zu, текст=\"%.*s\"\n", ok, outlen,
                static_cast<int>(outlen), reinterpret_cast<const char*>(out));

    c1[100] ^= 0x01;  // портим шифротекст
    ok = rsa_oaep::decrypt(key, c1, nullptr, 0, out, &outlen);
    std::printf("Повреждённый шифротекст: статус=%d, длина=%zu\n", ok, outlen);
    return 0;
}

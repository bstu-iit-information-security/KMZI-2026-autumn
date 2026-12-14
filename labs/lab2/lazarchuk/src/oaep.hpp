// МОДУЛЬ 3. OAEP (PKCS#1 v2.1 / RFC 8017) на SHA-256 + Constant-time защита.
// Вариант 5: N = 4096 бит (k = 512 байт), Hash = SHA-256 (hLen = 32),
// задача: безусловное сравнение lHash с XOR-аккумулятором.
//
// Память: только статические/стековые массивы фиксированного размера,
// ни одного std::vector / new / malloc в этом модуле.
#pragma once
#include <cstddef>
#include <cstdint>

namespace oaep {

constexpr size_t K       = 512;                 // длина модуля в байтах (4096 бит)
constexpr size_t HLEN    = 32;                  // SHA-256
constexpr size_t DB_LEN  = K - HLEN - 1;        // 479
constexpr size_t MAX_MSG = K - 2 * HLEN - 2;    // 446
constexpr size_t PSM_LEN = DB_LEN - HLEN;       // 447 = |PS| + 1 + |M| (область после lHash)

// MGF1 на SHA-256: out = Hash(z||C0) || Hash(z||C1) || ... (первые outlen байт)
void mgf1(const uint8_t* z, size_t zlen, uint8_t* out, size_t outlen);

// Упаковка OAEP. false, если mlen > MAX_MSG. seed берётся из getrandom().
bool encode(const uint8_t* msg, size_t mlen, const uint8_t* label, size_t llen, uint8_t em[K]);

// То же с заданным seed (для тестов с известным ответом).
bool encode_with_seed(const uint8_t* msg, size_t mlen, const uint8_t* label, size_t llen,
                      const uint8_t seed[HLEN], uint8_t em[K]);

// Низкоуровневый шаг (шаги 5-7): замаскировать готовый DB и seed. Нужен тестам,
// чтобы собирать заведомо некорректные контейнеры.
void mask_and_pack(const uint8_t db[DB_LEN], const uint8_t seed[HLEN], uint8_t em[K]);

// Constant-time распаковка. Все проверки выполняются до конца без раннего выхода,
// ошибки копятся в маске. Возвращает 1 (успех) или 0 (ошибка) - единственным
// return в конце. При ошибке out обнуляется, *outlen = 0.
// out - буфер ровно MAX_MSG байт; в нём значимы первые *outlen байт.
int decode(const uint8_t em[K], const uint8_t* label, size_t llen, uint8_t out[MAX_MSG],
           size_t* outlen);

}  // namespace oaep

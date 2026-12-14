#include "oaep.hpp"

#include <cstring>

#include "ct.hpp"
#include "rng.hpp"
#include "sha256.hpp"

namespace oaep {

void mgf1(const uint8_t* z, size_t zlen, uint8_t* out, size_t outlen) {
    Sha256 base;
    base.update(z, zlen);  // Hash(Z||C): префикс Z считаем один раз
    uint8_t digest[HLEN];
    size_t done = 0;
    for (uint32_t counter = 0; done < outlen; ++counter) {
        Sha256 s = base;
        const uint8_t c[4] = {uint8_t(counter >> 24), uint8_t(counter >> 16),
                              uint8_t(counter >> 8), uint8_t(counter)};
        s.update(c, 4);
        s.final(digest);
        size_t take = outlen - done < HLEN ? outlen - done : HLEN;
        std::memcpy(out + done, digest, take);
        done += take;
    }
    ct::secure_zero(digest, sizeof digest);
}

void mask_and_pack(const uint8_t db[DB_LEN], const uint8_t seed[HLEN], uint8_t em[K]) {
    uint8_t mask[DB_LEN];
    uint8_t* masked_seed = em + 1;
    uint8_t* masked_db = em + 1 + HLEN;

    mgf1(seed, HLEN, mask, DB_LEN);                       // dbMask = MGF(seed, k-hLen-1)
    for (size_t i = 0; i < DB_LEN; ++i) masked_db[i] = db[i] ^ mask[i];

    mgf1(masked_db, DB_LEN, mask, HLEN);                  // seedMask = MGF(maskedDB, hLen)
    for (size_t i = 0; i < HLEN; ++i) masked_seed[i] = seed[i] ^ mask[i];

    em[0] = 0x00;                                         // EM = 0x00 || maskedSeed || maskedDB
    ct::secure_zero(mask, sizeof mask);
}

bool encode_with_seed(const uint8_t* msg, size_t mlen, const uint8_t* label, size_t llen,
                      const uint8_t seed[HLEN], uint8_t em[K]) {
    if (mlen > MAX_MSG) return false;
    uint8_t db[DB_LEN];
    sha256(label, llen, db);                              // lHash
    const size_t ps_len = MAX_MSG - mlen;                 // k - mLen - 2hLen - 2
    std::memset(db + HLEN, 0x00, ps_len);                 // PS
    db[HLEN + ps_len] = 0x01;                             // разделитель
    if (mlen) std::memcpy(db + HLEN + ps_len + 1, msg, mlen);
    mask_and_pack(db, seed, em);
    ct::secure_zero(db, sizeof db);
    return true;
}

bool encode(const uint8_t* msg, size_t mlen, const uint8_t* label, size_t llen, uint8_t em[K]) {
    uint8_t seed[HLEN];
    rng::random_bytes(seed, HLEN);
    bool ok = encode_with_seed(msg, mlen, label, llen, seed, em);
    ct::secure_zero(seed, sizeof seed);
    return ok;
}

int decode(const uint8_t em[K], const uint8_t* label, size_t llen, uint8_t out[MAX_MSG],
           size_t* outlen) {
    uint8_t lhash[HLEN];
    uint8_t seed[HLEN];
    uint8_t db[DB_LEN];
    uint8_t mask[DB_LEN];
    uint8_t t[PSM_LEN];

    sha256(label, llen, lhash);

    const uint8_t* masked_seed = em + 1;
    const uint8_t* masked_db = em + 1 + HLEN;

    // Снятие масок. Всегда выполняется полностью, независимо от содержимого EM.
    mgf1(masked_db, DB_LEN, mask, HLEN);
    for (size_t i = 0; i < HLEN; ++i) seed[i] = masked_seed[i] ^ mask[i];
    mgf1(seed, HLEN, mask, DB_LEN);
    for (size_t i = 0; i < DB_LEN; ++i) db[i] = masked_db[i] ^ mask[i];

    // --- накопитель ошибок: 0xFFFFFFFF, если найдено хоть одно нарушение ---
    // 1) первый байт EM обязан быть 0x00
    uint32_t bad = ct::nonzero_mask(em[0]);

    // 2) lHash' == lHash: безусловное сравнение XOR-аккумулятором (все 32 байта,
    //    независимо от того, где найдено первое различие)
    bad |= ct::nonzero_mask(ct::xor_accumulate(lhash, db, HLEN));

    // 3) PS = 0x00...00, затем 0x01. Проходим ВСЮ область, без break.
    const uint8_t* ps_m = db + HLEN;
    uint32_t found = 0;   // 0xFFFFFFFF после того, как встретили первый 0x01
    uint32_t idx = 0;     // позиция первого 0x01 в ps_m
    for (uint32_t i = 0; i < PSM_LEN; ++i) {
        const uint32_t b = ps_m[i];
        const uint32_t is1 = ct::eq_mask(b, 0x01);
        const uint32_t is0 = ct::eq_mask(b, 0x00);
        const uint32_t first = is1 & ~found;
        idx = ct::select32(first, i, idx);
        bad |= ~found & ~is0 & ~is1;   // до разделителя встретился байт != 0x00
        found |= is1;
    }
    bad |= ~found;                     // разделитель 0x01 отсутствует

    // --- безопасное извлечение сообщения (без индексации по секретному idx) ---
    // Барабанный сдвиг влево на (idx+1) байт: 9 фиксированных проходов по всему буферу.
    std::memcpy(t, ps_m, PSM_LEN);
    const uint32_t shift = idx + 1;
    for (uint32_t bit = 0; bit < 9; ++bit) {
        const uint32_t m = ct::nonzero_mask((shift >> bit) & 1u);
        const uint32_t step = 1u << bit;
        for (uint32_t i = 0; i < PSM_LEN; ++i) {
            const uint32_t src = i + step;                       // i, step - публичны
            const uint8_t v = (src < PSM_LEN) ? t[src] : 0;      // ветвление по публичным данным
            t[i] = ct::select8(m, v, t[i]);
        }
    }
    // длина сообщения: PSM_LEN - idx - 1;  при ошибке -> 0
    const uint32_t mlen = ct::select32(bad, 0u, PSM_LEN - idx - 1);
    for (uint32_t i = 0; i < MAX_MSG; ++i) {
        const uint32_t keep = ct::lt_mask(i, mlen) & ~bad;
        out[i] = static_cast<uint8_t>(t[i] & keep);
    }
    *outlen = mlen;

    // зачистка промежуточных секретов
    ct::secure_zero(seed, sizeof seed);
    ct::secure_zero(db, sizeof db);
    ct::secure_zero(mask, sizeof mask);
    ct::secure_zero(t, sizeof t);
    ct::secure_zero(lhash, sizeof lhash);

    return static_cast<int>(~bad & 1u);  // единственная точка выхода
}

}  // namespace oaep

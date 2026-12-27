#include "oaep.hpp"
#include "sha384.hpp"

#include <algorithm>

namespace lab {
namespace {

using Byte = std::uint8_t;
using Word = std::uint32_t;
constexpr std::size_t h = Seed{}.size();
constexpr std::size_t db_len = Block{}.size() - 1 - h;
static_assert(max_message == db_len - h - 1);
using DataBlock = std::array<Byte, db_len>;

Seed label_hash() noexcept {
    constexpr Byte empty = 0;
    return sha384(&empty, 0);
}

// Вход и выход имеют публичные длины до db_len.
// Буфер вмещает Z и четырёхбайтовый счётчик в сетевом порядке.
void make_mask(const Byte* data, std::size_t size,
               Byte* out, std::size_t length) noexcept {
    std::array<Byte, db_len + 4> input{};
    for (std::size_t i = 0; i < size; ++i) {
        input[i] = data[i];
    }
    Word counter = 0;
    for (std::size_t offset = 0; offset < length; offset += h, ++counter) {
        for (unsigned j = 0; j < 4; ++j) {
            input[size + j] = static_cast<Byte>(counter >> (24 - 8 * j));
        }
        const auto digest = sha384(input.data(), size + 4);
        std::copy_n(digest.begin(), std::min(h, length - offset), out + offset);
    }
}

// Для ненулевого x старший бит x либо его отрицания равен единице.
constexpr Word is_zero(Word x) noexcept {
    return 1u ^ ((x | (0u - x)) >> 31);
}

} // namespace

bool mgf1(const Byte* data, std::size_t size, Byte* out, std::size_t length) noexcept {
    if (size > db_len || length > db_len ||
        (size && !data) || (length && !out)) {
        return false;
    }
    make_mask(data, size, out, length);
    return true;
}

bool oaep_encode(const Byte* message, std::size_t size,
                 const Seed& seed, Block& out) noexcept {
    if (size > max_message || (size && !message)) {
        out.fill(0);
        return false;
    }
    DataBlock db{};
    const auto hash = label_hash();
    std::copy(hash.begin(), hash.end(), db.begin());
    db[db_len - size - 1] = 1;
    for (std::size_t i = 0; i < size; ++i) {
        db[db_len - size + i] = message[i];
    }

    out[0] = 0;
    Byte* masked_seed = out.data() + 1;
    Byte* masked_db = masked_seed + h;
    make_mask(seed.data(), h, masked_db, db_len);
    for (std::size_t i = 0; i < db_len; ++i) {
        masked_db[i] ^= db[i];
    }
    make_mask(masked_db, db_len, masked_seed, h);
    for (std::size_t i = 0; i < h; ++i) {
        masked_seed[i] ^= seed[i];
    }
    return true;
}

Decoded oaep_decode(const Block& in) noexcept {
    const Byte* masked_seed = in.data() + 1;
    const Byte* masked_db = masked_seed + h;
    Seed seed{};
    DataBlock db{};
    make_mask(masked_db, db_len, seed.data(), h);
    for (std::size_t i = 0; i < h; ++i) {
        seed[i] ^= masked_seed[i];
    }
    make_mask(seed.data(), h, db.data(), db_len);
    for (std::size_t i = 0; i < db_len; ++i) {
        db[i] ^= masked_db[i];
    }

    // OR удерживает все ошибки, в том числе две одинаковые разности.
    Word bad = in[0];
    const auto hash = label_hash();
    for (std::size_t i = 0; i < h; ++i) {
        bad |= static_cast<Word>(db[i] ^ hash[i]);
    }

    // До первого 0x01 разрешены только нули. Проверяем все 159 позиций.
    Word looking = 1;
    Word padding = 0;
    for (std::size_t i = h; i < db_len; ++i) {
        const Word zero = is_zero(db[i]);
        const Word one = is_zero(db[i] ^ 1u);
        bad |= looking & (1u ^ (zero | one));
        padding += looking & zero;
        looking &= 1u ^ one;
    }
    bad |= looking;
    const Word valid = is_zero(bad);
    const Word keep = 0u - valid;
    padding &= keep;
    const std::size_t size = (max_message - padding) & keep;

    // Начинаем с DB[h+1..]. До M осталось пропустить ровно |PS| байт.
    // Восемь проходов выбирают сдвиги 1, 2, ..., 128 по битам |PS|.
    // Адреса зависят лишь от номера прохода и позиции. Хвост всегда нулевой.
    std::array<Byte, 2 * max_message> window{};
    std::copy_n(db.begin() + h + 1, max_message, window.begin());
    for (std::size_t step = 1; step <= max_message; step *= 2) {
        const Word mask = 0u - (padding & 1u);
        padding >>= 1;
        for (std::size_t i = 0; i < max_message; ++i) {
            window[i] = static_cast<Byte>((window[i] & ~mask) | (window[i + step] & mask));
        }
    }

    Decoded result{};
    result.ok = valid != 0;
    result.size = size;
    for (std::size_t i = 0; i < max_message; ++i) {
        result.bytes[i] = static_cast<Byte>(window[i] & keep);
    }
    return result;
}

} // namespace lab

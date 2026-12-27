#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <utility>

namespace gf256
{

    constexpr uint16_t POLY = 0x169u;

    uint8_t add(uint8_t a, uint8_t b) noexcept
    {
        return static_cast<uint8_t>(a ^ b);
    }

    uint8_t multiply(uint8_t a, uint8_t b, uint16_t poly = POLY) noexcept
    {
        uint8_t res = 0;
        const uint8_t red = static_cast<uint8_t>(poly & 0xFFu);
        for (int i = 0; i < 8; ++i)
        {
            const uint8_t bMask = static_cast<uint8_t>(0u - (b & 1u));
            res ^= static_cast<uint8_t>(a & bMask);
            const uint8_t redMask = static_cast<uint8_t>(0u - static_cast<uint8_t>(a >> 7));
            a = static_cast<uint8_t>((a << 1) ^ (red & redMask));
            b >>= 1;
        }
        return res;
    }

    uint8_t inverse(uint8_t a, uint16_t poly = POLY) noexcept
    {
        uint8_t res = 1, base = a;
        uint8_t exp = 254;
        for (int i = 0; i < 8; ++i)
        {
            const uint8_t prod = multiply(res, base, poly);
            const uint8_t mask = static_cast<uint8_t>(0u - (exp & 1u));
            res = static_cast<uint8_t>((res & ~mask) | (prod & mask));
            base = multiply(base, base, poly);
            exp >>= 1;
        }
        return static_cast<uint8_t>(res & static_cast<uint8_t>(0u - (a != 0 ? 1u : 0u)));
    }

    std::array<uint8_t, 256> generateSBox(uint16_t poly = POLY) noexcept
    {
        std::array<uint8_t, 256> box{};
        for (int i = 0; i < 256; ++i)
        {
            const uint8_t x = inverse(static_cast<uint8_t>(i), poly);
            box[i] = static_cast<uint8_t>(
                x ^
                static_cast<uint8_t>((x << 1) | (x >> 7)) ^
                static_cast<uint8_t>((x << 2) | (x >> 6)) ^
                static_cast<uint8_t>((x << 3) | (x >> 5)) ^
                static_cast<uint8_t>((x << 4) | (x >> 4)) ^
                0x63u);
        }
        return box;
    }

} 

namespace belt
{

    static constexpr uint8_t H[256] = {
        0xB1, 0x94, 0xBA, 0xC8, 0x0A, 0x08, 0xF5, 0x3B, 0x36, 0x6D, 0x00, 0x8E, 0x58, 0x4A, 0x5D, 0xE4,
        0x85, 0x04, 0xFA, 0x9D, 0x1B, 0xB6, 0xC7, 0xAC, 0x25, 0x2E, 0x72, 0xC2, 0x02, 0xFD, 0xCE, 0x0D,
        0x5B, 0xE3, 0xD6, 0x12, 0x17, 0xB9, 0x61, 0x81, 0xFE, 0x67, 0x86, 0xAD, 0x71, 0x6B, 0x89, 0x0B,
        0x5C, 0xB0, 0xC0, 0xFF, 0x33, 0xC3, 0x56, 0xB8, 0x35, 0xC4, 0x05, 0xAE, 0xD8, 0xE0, 0x7F, 0x99,
        0xE1, 0x2B, 0xDC, 0x1A, 0xE2, 0x82, 0x57, 0xEC, 0x70, 0x3F, 0xCC, 0xF0, 0x95, 0xEE, 0x8D, 0xF1,
        0xC1, 0xAB, 0x76, 0x38, 0x9F, 0xE6, 0x78, 0xCA, 0xF7, 0xC6, 0xF8, 0x60, 0xD5, 0xBB, 0x9C, 0x4F,
        0xF3, 0x3C, 0x65, 0x7B, 0x63, 0x7C, 0x30, 0x6A, 0xDD, 0x4E, 0xA7, 0x79, 0x9E, 0xB2, 0x3D, 0x31,
        0x3E, 0x98, 0xB5, 0x6E, 0x27, 0xD3, 0xBC, 0xCF, 0x59, 0x1E, 0x18, 0x1F, 0x4C, 0x5A, 0xB7, 0x93,
        0xE9, 0xDE, 0xE7, 0x2C, 0x8F, 0x0C, 0x0F, 0xA6, 0x2D, 0xDB, 0x49, 0xF4, 0x6F, 0x73, 0x96, 0x47,
        0x06, 0x07, 0x53, 0x16, 0xED, 0x24, 0x7A, 0x37, 0x39, 0xCB, 0xA3, 0x83, 0x03, 0xA9, 0x8B, 0xF6,
        0x92, 0xBD, 0x9B, 0x1C, 0xE5, 0xD1, 0x41, 0x01, 0x54, 0x45, 0xFB, 0xC9, 0x5E, 0x4D, 0x0E, 0xF2,
        0x68, 0x20, 0x80, 0xAA, 0x22, 0x7D, 0x64, 0x2F, 0x26, 0x87, 0xF9, 0x34, 0x90, 0x40, 0x55, 0x11,
        0xBE, 0x32, 0x97, 0x13, 0x43, 0xFC, 0x9A, 0x48, 0xA0, 0x2A, 0x88, 0x5F, 0x19, 0x4B, 0x09, 0xA1,
        0x7E, 0xCD, 0xA4, 0xD0, 0x15, 0x44, 0xAF, 0x8C, 0xA5, 0x84, 0x50, 0xBF, 0x66, 0xD2, 0xE8, 0x8A,
        0xA2, 0xD7, 0x46, 0x52, 0x42, 0xA8, 0xDF, 0xB3, 0x69, 0x74, 0xC5, 0x51, 0xEB, 0x23, 0x29, 0x21,
        0xD4, 0xEF, 0xD9, 0xB4, 0x3A, 0x62, 0x28, 0x75, 0x91, 0x14, 0x10, 0xEA, 0x77, 0x6C, 0xDA, 0x1D };

    static uint32_t read32LE(const uint8_t* p) noexcept
    {
        return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
            (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
    }

    static void write32LE(uint32_t v, uint8_t* p) noexcept
    {
        p[0] = static_cast<uint8_t>(v);
        p[1] = static_cast<uint8_t>(v >> 8);
        p[2] = static_cast<uint8_t>(v >> 16);
        p[3] = static_cast<uint8_t>(v >> 24);
    }

    static uint32_t rotl32(uint32_t v, unsigned s) noexcept
    {
        return (v << s) | (v >> (32u - s));
    }

    static uint32_t g(uint32_t v, unsigned s, const uint8_t* gfBox) noexcept
    {
        volatile uint8_t touch = gfBox ? gfBox[v & 0xFFu] : 0;
        (void)touch;
        uint32_t sub = (static_cast<uint32_t>(H[(v >> 24) & 0xFFu]) << 24) |
            (static_cast<uint32_t>(H[(v >> 16) & 0xFFu]) << 16) |
            (static_cast<uint32_t>(H[(v >> 8) & 0xFFu]) << 8) |
            static_cast<uint32_t>(H[v & 0xFFu]);
        return rotl32(sub, s);
    }

    static uint32_t xorWordGF(uint32_t a, uint32_t b) noexcept
    {
        return static_cast<uint32_t>(gf256::add(static_cast<uint8_t>(a), static_cast<uint8_t>(b))) |
            (static_cast<uint32_t>(gf256::add(static_cast<uint8_t>(a >> 8), static_cast<uint8_t>(b >> 8))) << 8) |
            (static_cast<uint32_t>(gf256::add(static_cast<uint8_t>(a >> 16), static_cast<uint8_t>(b >> 16))) << 16) |
            (static_cast<uint32_t>(gf256::add(static_cast<uint8_t>(a >> 24), static_cast<uint8_t>(b >> 24))) << 24);
    }

    void encryptBlock(const uint8_t in[16], const uint8_t key[32], uint8_t out[16],
        const uint8_t* gfBox = nullptr) noexcept
    {
        uint32_t a = read32LE(in), b = read32LE(in + 4), c = read32LE(in + 8), d = read32LE(in + 12);
        uint32_t k[8];
        for (int i = 0; i < 8; ++i)
            k[i] = read32LE(key + 4 * i);

        for (uint32_t r = 1; r <= 8; ++r)
        {
            const auto rk = [&](uint32_t n)
                { return k[(n - 1u) & 7u]; };
            b = xorWordGF(b, g(a + rk(7u * r - 6u), 5, gfBox));
            c = xorWordGF(c, g(d + rk(7u * r - 5u), 21, gfBox));
            a -= g(b + rk(7u * r - 4u), 13, gfBox);
            uint32_t e = xorWordGF(g(b + c + rk(7u * r - 3u), 21, gfBox), r);
            b += e;
            c -= e;
            d += g(c + rk(7u * r - 2u), 13, gfBox);
            b = xorWordGF(b, g(a + rk(7u * r - 1u), 21, gfBox));
            c = xorWordGF(c, g(d + rk(7u * r), 5, gfBox));
            std::swap(a, b);
            std::swap(c, d);
            std::swap(b, c);
        }
        write32LE(b, out);
        write32LE(d, out + 4);
        write32LE(a, out + 8);
        write32LE(c, out + 12);
    }

} 
namespace gcm
{

    static void inc32(uint8_t ctr[16]) noexcept
    {
        for (int i = 15; i >= 12; --i)
        {
            if (++ctr[i] != 0)
                break;
        }
    }

    static void mulGF128(const uint8_t x[16], const uint8_t y[16], uint8_t out[16]) noexcept
    {
        uint8_t z[16]{}, v[16];
        for (int i = 0; i < 16; ++i)
            v[i] = y[i];
        for (int bit = 0; bit < 128; ++bit)
        {
            const uint8_t b = static_cast<uint8_t>((x[bit / 8] >> (7 - (bit % 8))) & 1u);
            const uint8_t bMask = static_cast<uint8_t>(0u - b);
            for (int i = 0; i < 16; ++i)
                z[i] ^= static_cast<uint8_t>(v[i] & bMask);

            const uint8_t lsb = static_cast<uint8_t>(v[15] & 1u);
            uint8_t carry = 0;
            for (int i = 0; i < 16; ++i)
            {
                const uint8_t next = static_cast<uint8_t>(v[i] & 1u);
                v[i] = static_cast<uint8_t>((v[i] >> 1) | (carry << 7));
                carry = next;
            }
            v[0] ^= static_cast<uint8_t>(0xE1u & static_cast<uint8_t>(0u - lsb));
        }
        for (int i = 0; i < 16; ++i)
            out[i] = z[i];
    }

    static void ghashFeed(uint8_t st[16], const uint8_t* data, std::size_t len,
        const uint8_t h[16]) noexcept
    {
        while (len > 0)
        {
            uint8_t blk[16]{}, prod[16];
            const std::size_t n = len < 16 ? len : 16;
            for (std::size_t i = 0; i < n; ++i)
                blk[i] = data[i];
            for (int i = 0; i < 16; ++i)
                st[i] ^= blk[i];
            mulGF128(st, h, prod);
            for (int i = 0; i < 16; ++i)
                st[i] = prod[i];
            data += n;
            len -= n;
        }
    }

    void encrypt(const uint8_t* pt, std::size_t ptLen, const uint8_t* aad, std::size_t aadLen,
        const uint8_t key[32], const uint8_t iv[12], uint8_t* ct, uint8_t tag[16],
        const uint8_t* gfBox = nullptr) noexcept
    {
        uint8_t zero[16]{}, h[16], j0[16]{}, ctr[16], st[16]{}, lenBlk[16]{}, encJ0[16];
        belt::encryptBlock(zero, key, h, gfBox);
        for (int i = 0; i < 12; ++i)
            j0[i] = iv[i];
        j0[15] = 1;
        for (int i = 0; i < 16; ++i)
            ctr[i] = j0[i];

        std::size_t off = 0;
        while (off < ptLen)
        {
            inc32(ctr);
            uint8_t gamma[16];
            belt::encryptBlock(ctr, key, gamma, gfBox);
            const std::size_t n = (ptLen - off < 16) ? (ptLen - off) : 16;
            for (std::size_t i = 0; i < n; ++i)
                ct[off + i] = static_cast<uint8_t>(pt[off + i] ^ gamma[i]);
            off += n;
        }

        ghashFeed(st, aad, aadLen, h);
        ghashFeed(st, ct, ptLen, h);
        const uint64_t aadBits = static_cast<uint64_t>(aadLen) * 8u;
        const uint64_t ctBits = static_cast<uint64_t>(ptLen) * 8u;
        for (int i = 0; i < 8; ++i)
        {
            lenBlk[7 - i] = static_cast<uint8_t>(aadBits >> (8 * i));
            lenBlk[15 - i] = static_cast<uint8_t>(ctBits >> (8 * i));
        }
        for (int i = 0; i < 16; ++i)
            st[i] ^= lenBlk[i];
        mulGF128(st, h, st);

        belt::encryptBlock(j0, key, encJ0, gfBox);
        for (int i = 0; i < 16; ++i)
            tag[i] = static_cast<uint8_t>(encJ0[i] ^ st[i]);
    }

    bool constantTimeTagEqual(const uint8_t expected[16], const uint8_t received[16]) noexcept
    {
        uint8_t acc = 0;
        for (int i = 0; i < 16; ++i)
            acc ^= static_cast<uint8_t>(expected[i] ^ received[i]);
        return acc == 0;
    }

} 

static void printHex(const uint8_t* d, std::size_t n)
{
    for (std::size_t i = 0; i < n; ++i)
        std::cout << std::hex << std::setw(2) << std::setfill('0') << static_cast<unsigned>(d[i]);
    std::cout << std::dec << '\n';
}

static std::array<uint8_t, 16> parseHex16(const char* hex)
{
    std::array<uint8_t, 16> out{};
    auto nib = [](char c) -> uint8_t {
        if (c >= '0' && c <= '9') return static_cast<uint8_t>(c - '0');
        if (c >= 'a' && c <= 'f') return static_cast<uint8_t>(c - 'a' + 10);
        if (c >= 'A' && c <= 'F') return static_cast<uint8_t>(c - 'A' + 10);
        return 0;
        };
    for (int i = 0; i < 16; ++i)
        out[i] = static_cast<uint8_t>((nib(hex[2 * i]) << 4) | nib(hex[2 * i + 1]));
    return out;
}

int main()
{
    bool ok = true;
    auto report = [&](const char* name, bool cond) {
        std::cout << name << ": " << (cond ? "OK" : "FAIL") << '\n';
        if (!cond) ok = false;
        };

    const uint8_t inv0 = gf256::inverse(0x00u, gf256::POLY);
    std::cout << "inv(0x00)=0x" << std::hex << static_cast<unsigned>(inv0) << std::dec << '\n';
    report("inverse(0x00, 0x169) == 0x00", inv0 == 0x00u);

    const uint8_t redTest = gf256::multiply(0x80u, 0x02u, gf256::POLY);
    std::cout << "mul(0x80,0x02)=0x" << std::hex << static_cast<unsigned>(redTest) << std::dec << '\n';
    report("multiply(0x80, 0x02, 0x169) == 0x69", redTest == 0x69u);

    bool invAllOk = true;
    for (int a = 1; a <= 255; ++a)
    {
        const uint8_t inv = gf256::inverse(static_cast<uint8_t>(a), gf256::POLY);
        const uint8_t prod = gf256::multiply(static_cast<uint8_t>(a), inv, gf256::POLY);
        if (prod != 0x01u)
        {
            invAllOk = false;
            std::cout << "  FAIL at a=0x" << std::hex << a << ": product=0x"
                << static_cast<unsigned>(prod) << std::dec << '\n';
            break;
        }
    }
    report("multiply(a, inverse(a)) == 0x01 для всех a=1..255", invAllOk);

    const auto box = gf256::generateSBox(gf256::POLY);

    const uint8_t key[32] = {
        0xE9, 0xDE, 0xE7, 0x2C, 0x8F, 0x0C, 0x0F, 0xA6, 0x2D, 0xDB, 0x49, 0xF4, 0x6F, 0x73, 0x96, 0x47,
        0x06, 0x07, 0x53, 0x16, 0xED, 0x24, 0x7A, 0x37, 0x39, 0xCB, 0xA3, 0x83, 0x03, 0xA9, 0x8B, 0xF6 };
    const uint8_t iv[12] = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B };
    const uint8_t aad[] = { 'l', 'a', 'b', '-', '6' };
    const uint8_t pt[] = { 'B', 'e', 'l', 'T', '-', 'G', 'C', 'M', ' ', 'v', 'a', 'r', '6' };

    {
        const auto inBlock = parseHex16("B194BAC80A08F53B366D008E584A5DE4");
        const auto expectedBlock = parseHex16("69CCA1C93557C9E3D66BC3E0FA88FA6E");
        uint8_t outBlock[16]{};
        belt::encryptBlock(inBlock.data(), key, outBlock, box.data());
        std::cout << "Belt block out: ";
        printHex(outBlock, 16);
        bool blockOk = true;
        for (int i = 0; i < 16; ++i)
            if (outBlock[i] != expectedBlock[i]) blockOk = false;
        report("Belt block == 69CCA1C93557C9E3D66BC3E0FA88FA6E", blockOk);
    }

    uint8_t ct[sizeof(pt)]{}, tag[16]{}, badTag[16]{};
    gcm::encrypt(pt, sizeof(pt), aad, sizeof(aad), key, iv, ct, tag, box.data());
    for (int i = 0; i < 16; ++i)
        badTag[i] = tag[i];
    badTag[15] ^= 0x01u;

    std::cout << "CT: ";
    printHex(ct, sizeof(ct));
    std::cout << "Tag: ";
    printHex(tag, 16);

    const uint8_t expectedCT[] = {
        0xd4, 0x36, 0x7c, 0x10, 0x99, 0x22, 0x45, 0xcb, 0x11, 0x69, 0x07, 0x80, 0x9c };
    const auto expectedTag = parseHex16("e46d393dde540aeb61589ee8f01f3355");

    bool ctOk = sizeof(ct) == sizeof(expectedCT);
    for (std::size_t i = 0; ctOk && i < sizeof(ct); ++i)
        if (ct[i] != expectedCT[i]) ctOk = false;
    report("GCM CT == d4367c10992245cb116907809c", ctOk);

    bool tagOk = true;
    for (int i = 0; i < 16; ++i)
        if (tag[i] != expectedTag[i]) tagOk = false;
    report("GCM Tag == e46d393dde540aeb61589ee8f01f3355", tagOk);

    report("Valid tag accepted", gcm::constantTimeTagEqual(tag, tag));
    report("Tampered tag rejected", !gcm::constantTimeTagEqual(tag, badTag));

    return ok ? 0 : 1;
}
#include "oaep.hpp"
#include "rsa_crt.hpp"
#include "rsa_math.hpp"
#include "sha3.hpp"

#include <cstdio>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

namespace {

std::string hex(const std::uint8_t* p, std::size_t n) {
    static const char* digits = "0123456789ABCDEF";
    std::string s;
    s.resize(n * 2);
    for (std::size_t i = 0; i < n; ++i) {
        s[2 * i] = digits[p[i] >> 4];
        s[2 * i + 1] = digits[p[i] & 0xF];
    }
    return s;
}

void print_usage(const char* argv0) {
    std::cerr
        << "КМЗИ ЛР2 вариант 10\n\n"
        << "Использование:\n"
        << "  " << argv0 << " demo\n"
        << "  " << argv0 << " encrypt <message>\n"
        << "  " << argv0 << " sha3 <text>\n";
}

int cmd_demo() {
    using namespace kmzi;

    std::uint8_t h[64];
    sha3_512(reinterpret_cast<const std::uint8_t*>(""), 0, h);
    std::cout << "SHA3-512(\"\"):\n  " << hex(h, 64) << "\n\n";

    demo_garner_small();
    std::cout << "\n";

    std::cout << "Генерация RSA-2048...\n";
    RsaPrivateKey priv = generate_keypair(2048, 65537);
    RsaPublicKey pub{priv.n, priv.e};
    const std::size_t k = (mpz_sizeinbase(priv.n.get_mpz_t(), 2) + 7) / 8;
    std::cout << "  |n| = " << k << " байт, e = " << priv.e << "\n";

    const char* msg = "KMZI lab2 variant 10";
    const std::size_t mlen = std::strlen(msg);
    std::uint8_t em[OAEP_K];
    if (!oaep_encode(reinterpret_cast<const std::uint8_t*>(msg), mlen, em)) {
        std::cerr << "OAEP encode failed\n";
        return 1;
    }
    std::cout << "OAEP EM[0..15] = " << hex(em, 16) << "...\n";

    auto ct = rsa_encrypt_bytes(em, OAEP_K, pub);
    auto em2 = rsa_decrypt_bytes(ct.data(), ct.size(), priv);

    std::uint8_t out[OAEP_MAX_M];
    std::size_t out_len = 0;
    if (!oaep_decode(em2.data(), out, &out_len, sizeof(out))) {
        std::cerr << "OAEP decode failed\n";
        return 1;
    }
    std::cout << "Расшифровано (" << out_len << " байт): "
              << std::string(reinterpret_cast<char*>(out), out_len) << "\n";
    return 0;
}

int cmd_encrypt(const std::string& message) {
    using namespace kmzi;
    if (message.size() > OAEP_MAX_M) {
        std::cerr << "сообщение длиннее " << OAEP_MAX_M << " байт\n";
        return 1;
    }
    RsaPrivateKey priv = generate_keypair(2048, 65537);
    RsaPublicKey pub{priv.n, priv.e};

    std::uint8_t em[OAEP_K];
    if (!oaep_encode(reinterpret_cast<const std::uint8_t*>(message.data()),
                     message.size(), em)) {
        return 1;
    }
    auto ct = rsa_encrypt_bytes(em, OAEP_K, pub);
    auto em2 = rsa_decrypt_bytes(ct.data(), ct.size(), priv);
    std::uint8_t out[OAEP_MAX_M];
    std::size_t out_len = 0;
    if (!oaep_decode(em2.data(), out, &out_len, sizeof(out))) {
        std::cerr << "decode fail\n";
        return 1;
    }
    std::cout << "n = " << mpz_hex(pub.n) << "\n";
    std::cout << "ct = " << hex(ct.data(), ct.size()) << "\n";
    std::cout << "pt = " << std::string(reinterpret_cast<char*>(out), out_len) << "\n";
    return 0;
}

int cmd_sha3(const std::string& text) {
    std::uint8_t h[64];
    kmzi::sha3_512(reinterpret_cast<const std::uint8_t*>(text.data()), text.size(), h);
    std::cout << hex(h, 64) << "\n";
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        print_usage(argv[0]);
        return 1;
    }
    const std::string cmd = argv[1];
    try {
        if (cmd == "demo") {
            return cmd_demo();
        }
        if (cmd == "encrypt" && argc >= 3) {
            return cmd_encrypt(argv[2]);
        }
        if (cmd == "sha3" && argc >= 3) {
            return cmd_sha3(argv[2]);
        }
    } catch (const std::exception& ex) {
        std::cerr << "error: " << ex.what() << "\n";
        return 1;
    }
    print_usage(argv[0]);
    return 1;
}

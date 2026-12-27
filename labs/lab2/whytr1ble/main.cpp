#include "rsa.hpp"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <exception>

namespace lab {
void self_test();
void benchmark();

namespace {
void help() {
    std::puts("RSA-2048 / OAEP SHA-384, вариант 2\n"
              "./lab2                      демонстрация с примером\n"
              "./lab2 demo \"текст\"        шифрование и расшифрование в памяти\n"
              "./lab2 stdin                до 158 байт из stdin, включая переводы строк\n"
              "./lab2 test                 самопроверка\n"
              "./lab2 bench                измерения времени и ускорения CRT\n"
              "Ключ создаётся заново для каждого запуска.");
}

int demo(const std::uint8_t* message, std::size_t length) {
    if (length > max_message) {
        std::fputs("Ошибка ввода. Максимум 158 байт.\n", stderr);
        return 2;
    }
    const Rsa rsa(generate_key());
    Block c{};
    if (!rsa.encrypt(message, length, c)) return 1;
    const auto decoded = rsa.decrypt(c);
    if (!decoded.ok || decoded.size != length ||
        !std::equal(decoded.bytes.begin(), decoded.bytes.begin() + length, message)) {
        std::fputs("Ошибка расшифрования.\n", stderr);
        return 1;
    }
    std::printf("RSA-2048, e=65537, OAEP SHA-384, CRT Гарнера\n"
                "Объём входа (байт): %zu. Шифротекст (байт): %zu (hex)\n", length, c.size());
    for (std::size_t i = 0; i < c.size(); ++i)
        std::printf("%02x%s", unsigned(c[i]), (i % 32 == 31 ? "\n" : ""));
    std::printf("Расшифровано (байт): %zu\n", decoded.size);
    std::fwrite(decoded.bytes.data(), 1, decoded.size, stdout);
    std::puts("\nСовпадение: да");
    return 0;
}
} // namespace
} // namespace lab

int main(int argc, char** argv) {
    using namespace lab;
    try {
        if (argc == 1 || (argc == 2 && !std::strcmp(argv[1], "demo")) ||
            (argc == 3 && !std::strcmp(argv[1], "demo"))) {
            const char* text = argc == 3 ? argv[2] : "БрГТУ, ИИ-27";
            return demo(reinterpret_cast<const std::uint8_t*>(text), std::strlen(text));
        }
        if (argc == 2 && !std::strcmp(argv[1], "stdin")) {
            std::array<std::uint8_t, max_message + 1> buf{};
            const auto read = std::fread(buf.data(), 1, buf.size(), stdin);
            if (std::ferror(stdin)) throw std::runtime_error("Ошибка ввода");
            return demo(buf.data(), read);
        }
        if (argc == 2 && !std::strcmp(argv[1], "test")) self_test();
        else if (argc == 2 && !std::strcmp(argv[1], "bench")) benchmark();
        else if (argc == 2 && !std::strcmp(argv[1], "--help")) help();
        else {
            help();
            return 2;
        }
        return 0;
    } catch (const std::exception& e) {
        std::fprintf(stderr, "Ошибка: %s\n", e.what());
        return 1;
    }
}

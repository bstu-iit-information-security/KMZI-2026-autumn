#include "rsa.hpp"

#include <algorithm>
#include <chrono>
#include <cinttypes>
#include <cstdio>
#include <linux/perf_event.h>
#include <sys/syscall.h>
#include <unistd.h>
#if defined(__x86_64__)
#include <x86intrin.h>
#endif

namespace lab {
namespace {
// Счётчик тактов только для своего потока в пользовательском режиме.
// При отсутствии аппаратного доступа явно обозначаем единицы замены.
class Counter {
    int fd_ = -1;
public:
    Counter() {
        perf_event_attr attr{};
        attr.type = PERF_TYPE_HARDWARE;
        attr.size = sizeof(attr);
        attr.config = PERF_COUNT_HW_CPU_CYCLES;
        attr.exclude_kernel = 1;
        attr.exclude_hv = 1;
        attr.pinned = 1;
        fd_ = int(::syscall(SYS_perf_event_open, &attr, 0, -1, -1, 0));
        Word v{};
        if (fd_ >= 0 && ::read(fd_, &v, sizeof(v)) != sizeof(v)) {
            ::close(fd_);
            fd_ = -1;
        }
    }

    ~Counter() { if (fd_ >= 0) ::close(fd_); }
    Counter(const Counter&) = delete;
    Counter& operator=(const Counter&) = delete;

    const char* unit() const {
        if (fd_ >= 0) return "CPU cycles (perf, user)";
#if defined(__x86_64__)
        return "тики TSC (аппаратный perf недоступен)";
#else
        return "нс steady_clock (аппаратный perf недоступен)";
#endif
    }

    Word now() const {
        if (fd_ >= 0) {
            Word v{};
            if (::read(fd_, &v, sizeof(v)) != sizeof(v))
                throw std::runtime_error("Сбой чтения perf");
            return v;
        }
#if defined(__x86_64__)
        _mm_lfence();
        const auto v = __rdtsc();
        _mm_lfence();
        return v;
#else
        using namespace std::chrono;
        return Word(duration_cast<nanoseconds>(steady_clock::now().time_since_epoch()).count());
#endif
    }
};

template<std::size_t N>
using Samples = std::array<Word, N>;

template<std::size_t N>
Word stats(const char* label, Samples<N> v) {
    std::sort(v.begin(), v.end());
    const Word med = v[N / 2];
    std::printf("%-15s %4zu %12" PRIu64 " %12" PRIu64 " %12" PRIu64 "\n",
                label, N, v[(N - 1) / 10], med, v[9 * (N - 1) / 10]);
    return med;
}

template<class F, class T>
Word measure(const Counter& counter, F action, const T& expected) {
    const Word start = counter.now();
    const auto value = action();
    const Word end = counter.now();
    if (!(value == expected) || end <= start)
        throw std::runtime_error("Неверный результат или сбой счётчика");
    return end - start;
}

// Сравнение выполняется уже за пределами измеряемого участка.
struct Answer {
    Decoded result;
    bool operator==(const Answer& other) const {
        return result.ok == other.result.ok && result.size == other.result.size &&
               result.bytes == other.result.bytes;
    }
};

template<std::size_t N, class F, class G>
void pairs(Samples<N>& a, Samples<N>& b, F left, G right) {
    for (unsigned i = 0; i < 5; ++i) {
        left();
        right();
    }
    for (std::size_t i = 0; i < N; ++i) {
        if (i & 1) {
            b[i] = right();
            a[i] = left();
        } else {
            a[i] = left();
            b[i] = right();
        }
    }
}
} // namespace

void benchmark() {
    const Rsa rsa(generate_key());
    const std::uint8_t message[] = {'R', 'S', 'A', 0, 1};
    Block good{};
    if (!rsa.encrypt(message, sizeof(message), good))
        throw std::runtime_error("Подготовка замера");
    Block bad = good;
    bad.back() ^= 1;
    const auto c = from_bytes<32>(good);
    const auto em = rsa.raw_crt(c);
    const auto em_good = to_bytes(em);
    const auto em_bad = to_bytes(rsa.raw_crt(from_bytes<32>(bad)));
    Answer success{}, failure{};
    success.result.ok = true;
    success.result.size = sizeof(message);
    std::copy_n(message, sizeof(message), success.result.bytes.begin());

    Counter counter;
    Samples<101> valid{}, invalid{};
    Samples<1001> pad_ok{}, pad_bad{};
    Samples<31> crt{}, basic{};
    pairs(valid, invalid,
        [&]{ return measure(counter, [&]{ return Answer{rsa.decrypt(good)}; }, success); },
        [&]{ return measure(counter, [&]{ return Answer{rsa.decrypt(bad)}; }, failure); });
    pairs(pad_ok, pad_bad,
        [&]{ return measure(counter, [&]{ return Answer{oaep_decode(em_good)}; }, success); },
        [&]{ return measure(counter, [&]{ return Answer{oaep_decode(em_bad)}; }, failure); });
    pairs(crt, basic,
        [&]{ return measure(counter, [&]{ return rsa.raw_crt(c); }, em); },
        [&]{ return measure(counter, [&]{ return rsa.direct_for_test(c); }, em); });

    std::printf("Единица: %s\n%-15s %4s %12s %12s %12s\n",
                counter.unit(), "operation", "n", "p10", "p50", "p90");
    stats("decrypt/valid", valid);
    stats("decrypt/bad", invalid);
    stats("OAEP/valid", pad_ok);
    stats("OAEP/bad", pad_bad);
    const Word fast = stats("RSA/CRT", crt);
    const Word slow = stats("RSA/direct", basic);
    std::printf("Ускорение CRT по медианам: %.3fx\n", double(slow) / double(fast));
    std::puts("Замеры не доказывают постоянное время.");
}
} // namespace lab

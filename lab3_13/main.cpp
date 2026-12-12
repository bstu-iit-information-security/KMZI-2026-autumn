
#include <iostream>
#include <iomanip>
#include <string>
#include <cstdint>
#include <boost/multiprecision/cpp_int.hpp>

using namespace std;
using namespace boost::multiprecision;

// Фиксированная арифметика на 256 бит без heap-аллокатора
using BigInt = number<
    cpp_int_backend<256, 256, signed_magnitude,
                    unchecked, void>
>;

// =====================================================
// МОДУЛЬ 1. АРИФМЕТИКА ЭЛЛИПТИЧЕСКИХ КРИВЫХ
// =====================================================

BigInt fromHex(const string& s) {
    BigInt x = 0;
    for (char c : s) {
        int v;
        if (c >= '0' && c <= '9') v = c - '0';
        else if (c >= 'a' && c <= 'f') v = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') v = c - 'A' + 10;
        else continue;
        x = x * 16 + v;
    }
    return x;
}

string toHex(BigInt x) {
    if (x == 0) return "0";
    string s;
    const char* digits = "0123456789ABCDEF";
    while (x > 0) {
        int v = static_cast<int>((x % 16).convert_to<unsigned>());
        s = digits[v] + s;
        x /= 16;
    }
    return s;
}

BigInt mod(BigInt x, const BigInt& m) {
    x %= m;
    if (x < 0) x += m;
    return x;
}

BigInt modPow(BigInt a, BigInt e, const BigInt& m) {
    BigInt result = 1;
    a = mod(a, m);

    while (e > 0) {
        if ((e & 1) != 0)
            result = mod(result * a, m);

        a = mod(a * a, m);
        e >>= 1;
    }
    return result;
}

BigInt inverse(const BigInt& a, const BigInt& m) {
    if (mod(a, m) == 0)
        throw runtime_error("Inverse does not exist");

    // Для простого модуля: малая теорема Ферма
    return modPow(mod(a, m), m - 2, m);
}

// Параметры эллиптической кривой
struct Curve {
    BigInt p, a, b, q;
    BigInt gx, gy;
};

// Проективная точка Якоби (X:Y:Z)
// x = X / Z^2, y = Y / Z^3
struct Point {
    BigInt X, Y, Z;

    Point() : X(0), Y(1), Z(0) {}

    Point(BigInt x, BigInt y, BigInt z)
        : X(x), Y(y), Z(z) {}
};

// Статический непрерывный пул точек
static Point pointPool[128];

Point infinity() {
    return Point(0, 1, 0);
}

bool isInfinity(const Point& P) {
    return P.Z == 0;
}

Point basePoint(const Curve& c) {
    return Point(c.gx, c.gy, 1);
}

// Удвоение точки в координатах Якоби
Point pointDouble(const Point& P, const Curve& c) {
    if (isInfinity(P) || P.Y == 0)
        return infinity();

    BigInt XX = mod(P.X * P.X, c.p);
    BigInt YY = mod(P.Y * P.Y, c.p);
    BigInt YYYY = mod(YY * YY, c.p);
    BigInt ZZ = mod(P.Z * P.Z, c.p);

    BigInt S = mod(4 * P.X * YY, c.p);

    BigInt M = mod(
        3 * XX + c.a * mod(ZZ * ZZ, c.p),
        c.p
    );

    BigInt X3 = mod(M * M - 2 * S, c.p);

    BigInt Y3 = mod(
        M * (S - X3) - 8 * YYYY,
        c.p
    );

    BigInt Z3 = mod(2 * P.Y * P.Z, c.p);

    return Point(X3, Y3, Z3);
}

// Сложение двух точек в координатах Якоби
Point pointAdd(const Point& P, const Point& Q,
               const Curve& c) {

    if (isInfinity(P)) return Q;
    if (isInfinity(Q)) return P;

    BigInt Z1Z1 = mod(P.Z * P.Z, c.p);
    BigInt Z2Z2 = mod(Q.Z * Q.Z, c.p);

    BigInt U1 = mod(P.X * Z2Z2, c.p);
    BigInt U2 = mod(Q.X * Z1Z1, c.p);

    BigInt S1 = mod(P.Y * Q.Z * Z2Z2, c.p);
    BigInt S2 = mod(Q.Y * P.Z * Z1Z1, c.p);

    BigInt H = mod(U2 - U1, c.p);
    BigInt R = mod(S2 - S1, c.p);

    if (H == 0) {
        if (R == 0)
            return pointDouble(P, c);
        return infinity();
    }

    BigInt H2 = mod(H * H, c.p);
    BigInt H3 = mod(H2 * H, c.p);

    BigInt X3 = mod(
        R * R - H3 - 2 * U1 * H2,
        c.p
    );

    BigInt Y3 = mod(
        R * (U1 * H2 - X3) - S1 * H3,
        c.p
    );

    BigInt Z3 = mod(H * P.Z * Q.Z, c.p);

    return Point(X3, Y3, Z3);
}

// Скалярное умножение Double-and-Add
Point scalarMultiply(BigInt k, const Point& P,
                     const Curve& c) {

    Point result = infinity();
    Point current = P;

    while (k > 0) {
        if ((k & 1) != 0)
            result = pointAdd(result, current, c);

        current = pointDouble(current, c);
        k >>= 1;
    }

    return result;
}

// Перевод проективных координат в аффинные
Point toAffine(const Point& P, const Curve& c) {
    if (isInfinity(P))
        return infinity();

    BigInt zi = inverse(P.Z, c.p);
    BigInt zi2 = mod(zi * zi, c.p);
    BigInt zi3 = mod(zi2 * zi, c.p);

    BigInt x = mod(P.X * zi2, c.p);
    BigInt y = mod(P.Y * zi3, c.p);

    return Point(x, y, 1);
}

// Проверка принадлежности точки кривой
bool isOnCurve(const Point& P, const Curve& c) {
    if (isInfinity(P)) return true;

    Point A = toAffine(P, c);

    BigInt left = mod(A.Y * A.Y, c.p);
    BigInt right = mod(
        A.X * A.X * A.X + c.a * A.X + c.b,
        c.p
    );

    return left == right;
}

void printPoint(const string& name, const Point& P,
                const Curve& c) {
    cout << name << ": ";

    if (isInfinity(P)) {
        cout << "Infinity\n";
        return;
    }

    Point A = toAffine(P, c);

    cout << "X = " << toHex(A.X)
         << ", Y = " << toHex(A.Y) << "\n";
}

// =====================================================
// МОДУЛЬ 2. ECDH И ЭЛЕКТРОННАЯ ПОДПИСЬ ГОСТ
// =====================================================

// Выработка открытого ключа
Point generatePublicKey(const BigInt& d,
                        const Curve& c) {
    return scalarMultiply(d, basePoint(c), c);
}

// Протокол ECDH
Point calculateSharedSecret(const BigInt& d,
                            const Point& publicKey,
                            const Curve& c) {
    return scalarMultiply(d, publicKey, c);
}

struct Signature {
    BigInt r, s;
};

// Создание подписи по схеме ГОСТ Р 34.10-2012
Signature signMessage(const BigInt& d,
                      const BigInt& e,
                      const BigInt& k,
                      const Curve& c) {

    if (d <= 0 || d >= c.q || k <= 0 || k >= c.q)
        throw runtime_error("Invalid private key or nonce");

    BigInt e1 = mod(e, c.q);
    if (e1 == 0) e1 = 1;

    Point C = scalarMultiply(k, basePoint(c), c);
    C = toAffine(C, c);

    BigInt r = mod(C.X, c.q);

    if (r == 0)
        throw runtime_error("r equals zero");

    BigInt s = mod(r * d + k * e1, c.q);

    if (s == 0)
        throw runtime_error("s equals zero");

    return {r, s};
}

// Проверка подписи
bool verifySignature(const Point& Q,
                     const BigInt& e,
                     const Signature& sig,
                     const Curve& c) {

    if (sig.r <= 0 || sig.r >= c.q ||
        sig.s <= 0 || sig.s >= c.q)
        return false;

    if (!isOnCurve(Q, c) || isInfinity(Q))
        return false;

    BigInt e1 = mod(e, c.q);
    if (e1 == 0) e1 = 1;

    BigInt v = inverse(e1, c.q);

    BigInt z1 = mod(sig.s * v, c.q);
    BigInt z2 = mod(-sig.r * v, c.q);

    Point P1 = scalarMultiply(z1, basePoint(c), c);
    Point P2 = scalarMultiply(z2, Q, c);

    Point C = pointAdd(P1, P2, c);

    if (isInfinity(C))
        return false;

    C = toAffine(C, c);

    BigInt R = mod(C.X, c.q);

    return R == sig.r;
}

// =====================================================
// МОДУЛЬ 3. HEAP-FREE ОПТИМИЗАЦИЯ
// =====================================================

void showMemoryInfo() {
    cout << "\n--- HEAP-FREE OPTIMIZATION ---\n";

    cout << "Static point pool size: "
         << sizeof(pointPool) << " bytes\n";

    cout << "Number of point slots: "
         << 128 << "\n";

    cout << "Point objects use fixed-size coordinates.\n";
    cout << "Dynamic point containers are not used.\n";
}

// =====================================================
// MAIN
// =====================================================

int main() {
    try {
        cout << "VARIANT 13\n\n";

        // Тестовая кривая:
        // y^2 = x^3 + 2x + 2 (mod 17)
        // G = (5, 1), q = 19
        //
        // Это учебный тестовый набор, не ГОСТ-параметры.

        Curve curve;

        curve.p  = fromHex("11");
        curve.a  = fromHex("02");
        curve.b  = fromHex("02");
        curve.q  = fromHex("13");
        curve.gx = fromHex("05");
        curve.gy = fromHex("01");

        Point G = basePoint(curve);

        cout << "1. ELLIPTIC CURVE\n";

        cout << "p = " << toHex(curve.p) << "\n";
        cout << "a = " << toHex(curve.a) << "\n";
        cout << "b = " << toHex(curve.b) << "\n";
        cout << "q = " << toHex(curve.q) << "\n";

        printPoint("Base point G", G, curve);

        cout << "Point validation: "
             << (isOnCurve(G, curve) ? "OK" : "ERROR")
             << "\n";

        // ECDH
        cout << "\n2. ECDH KEY EXCHANGE\n";

        BigInt dA = 7;
        BigInt dB = 11;

        Point QA = generatePublicKey(dA, curve);
        Point QB = generatePublicKey(dB, curve);

        printPoint("Alice public key", QA, curve);
        printPoint("Bob public key", QB, curve);

        Point secretA =
            calculateSharedSecret(dA, QB, curve);

        Point secretB =
            calculateSharedSecret(dB, QA, curve);

        secretA = toAffine(secretA, curve);
        secretB = toAffine(secretB, curve);

        printPoint("Alice shared secret", secretA, curve);
        printPoint("Bob shared secret", secretB, curve);

        cout << "ECDH result: "
             << (secretA.X == secretB.X &&
                 secretA.Y == secretB.Y
                 ? "SUCCESS" : "FAILED")
             << "\n";

        // Электронная подпись
        cout << "\n3. GOST DIGITAL SIGNATURE\n";

        BigInt d = 7;
        BigInt e = fromHex("05");
        BigInt k = 3;

        Point Q = generatePublicKey(d, curve);

        Signature sig = signMessage(d, e, k, curve);

        cout << "Private key d = " << toHex(d) << "\n";
        cout << "Hash e = " << toHex(e) << "\n";

        printPoint("Public key Q", Q, curve);

        cout << "Signature r = "
             << toHex(sig.r) << "\n";

        cout << "Signature s = "
             << toHex(sig.s) << "\n";

        bool valid =
            verifySignature(Q, e, sig, curve);

        cout << "Signature verification: "
             << (valid ? "VALID" : "INVALID")
             << "\n";

        // Изменение подписи
        cout << "\n4. SIGNATURE TAMPERING TEST\n";

        Signature damaged = sig;
        damaged.s = mod(damaged.s + 1, curve.q);

        bool damagedValid =
            verifySignature(Q, e, damaged, curve);

        cout << "Modified signature: "
             << (damagedValid ? "VALID" : "INVALID")
             << "\n";

        // Проверка памяти
        showMemoryInfo();

        cout << "\nPROGRAM FINISHED SUCCESSFULLY\n";

    }
    catch (const exception& ex) {
        cerr << "Error: " << ex.what() << "\n";
        return 1;
    }

    return 0;
}

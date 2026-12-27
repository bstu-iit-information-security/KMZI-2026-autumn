#pragma once

#include <array>
#include <cstdint>
#include <string_view>

namespace lab {
using Word = std::uint32_t;
using Wide = std::uint64_t;
using UInt = std::array<Word, 8>;

Word nibble(char ch);
UInt hex(std::string_view text);
Word bit(const UInt& x, unsigned pos);
Word zero(const UInt& x);
Word equal(const UInt& a, const UInt& b);
Word less(const UInt& a, const UInt& b);
UInt choose(const UInt& a, const UInt& b, Word take_b);



class Modulus {
public:
    const UInt n;
    explicit Modulus(UInt modulus);
    UInt reduce(const UInt& a) const;
    UInt encode(const UInt& x) const;
    UInt decode(const UInt& x) const;
    UInt add(const UInt& a, const UInt& b) const;
    UInt sub(const UInt& a, const UInt& b) const;
    UInt mul(const UInt& a, const UInt& b) const;
    UInt inverse(const UInt& a) const;
private:
    Word factor_;
    UInt rr_;
    UInt finish(const UInt& low, Word high) const;
};

extern const Modulus field, order;

struct Point { UInt x, y, z; };
struct Affine { UInt x, y; Word infinity = 0; };
struct Step { Point twice, sum; };
Point generator();
Point infinity();
Point project(const Affine& p);
Affine affine(const Point& p);
Point twice(const Point& p);
Point add(const Point& p, const Point& q);
Step twice_and_sum(const Point& p, const Point& q);
Point multiply(const UInt& scalar, const Point& p);
bool valid_public(const Affine& p);
bool nonsingular();
}

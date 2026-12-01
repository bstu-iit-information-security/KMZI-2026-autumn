#pragma once

#include <gmpxx.h>

#include <string>

namespace kmzi {

struct Curve {
    mpz_class p;
    mpz_class a;
    mpz_class b;
    mpz_class q;
};

struct Point {
    mpz_class x;
    mpz_class y;
    bool inf = true;
};

Curve gost2012_test_curve();
Point gost2012_base_point();

bool on_curve(const Curve& c, const Point& P);
Point point_add(const Curve& c, const Point& P, const Point& Q);
Point point_double(const Curve& c, const Point& P);
Point scalar_mul(const Curve& c, const mpz_class& k, const Point& P);

mpz_class mod_inv(const mpz_class& a, const mpz_class& m);
std::string mpz_hex(const mpz_class& x);
mpz_class mpz_from_hex(const char* hex);

}  // namespace kmzi

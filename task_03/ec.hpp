#pragma once
#include <gmpxx.h>
#include <string>

struct Curve {
    mpz_class p, a, b, q, gx, gy;
};

struct Point {
    mpz_class X, Y, Z;
};

extern Curve CURVE;

mpz_class fmod(mpz_class x);
mpz_class finv(const mpz_class& x);
mpz_class cmov(unsigned long bit, const mpz_class& s, const mpz_class& d);
Point pt_from_affine(const mpz_class& x, const mpz_class& y);
Point pt_infinity();
bool pt_is_infinity(const Point& P);
bool pt_on_curve(const Point& P);
mpz_class pt_x(const Point& P);
mpz_class pt_y(const Point& P);
Point pt_add(const Point& P, const Point& Q);
Point pt_dbl(const Point& P);
Point pt_mul(const Point& P, const mpz_class& k);
Point base_point();
mpz_class rand_scalar();
std::string to_hex(const mpz_class& x);
mpz_class from_hex(const std::string& s);

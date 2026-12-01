#pragma once

#include "ec_curve.hpp"

// вариант 10: проверка Q=d*G и точки на кривой перед подписью

namespace kmzi {

struct FaultReport {
    bool key_ok = false;
    bool q_on_curve = false;
    bool c_on_curve = false;
    bool ok() const { return key_ok && q_on_curve && c_on_curve; }
};

FaultReport check_before_sign(const Curve& c, const Point& G,
                              const mpz_class& d, const Point& Q,
                              const Point& C);

}  // namespace kmzi

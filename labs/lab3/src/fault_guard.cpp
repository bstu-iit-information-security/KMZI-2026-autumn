#include "fault_guard.hpp"

namespace kmzi {

FaultReport check_before_sign(const Curve& c, const Point& G,
                              const mpz_class& d, const Point& Q,
                              const Point& C) {
    FaultReport r;
    const Point Q2 = scalar_mul(c, d, G);
    r.key_ok = (!Q.inf && !Q2.inf && Q.x == Q2.x && Q.y == Q2.y);
    r.q_on_curve = on_curve(c, Q);
    r.c_on_curve = on_curve(c, C);
    return r;
}

}  // namespace kmzi

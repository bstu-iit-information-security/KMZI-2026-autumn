#pragma once
#include "curve.hpp"

namespace lab {
Word scalar_ok(const UInt& x);


class Secret {
    UInt value_{};
public:
    Secret();
    ~Secret();
    Secret(const Secret&) = delete;
    Secret& operator=(const Secret&) = delete;
    const UInt& value() const { return value_; }
};


Point secure_multiply(const UInt& d, const Point& p);
}

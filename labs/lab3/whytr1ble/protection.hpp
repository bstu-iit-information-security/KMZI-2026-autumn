#pragma once
#include "curve.hpp"

namespace lab {
Word scalar_ok(const UInt& x);

// Одноразовый случайный скаляр. Запрещаем неявные копии ключа.
class Secret {
    UInt value_{};
public:
    Secret();
    ~Secret();
    Secret(const Secret&) = delete;
    Secret& operator=(const Secret&) = delete;
    const UInt& value() const { return value_; }
};

// Предусловия: 0 < d < q, P принадлежит подгруппе порядка q.
Point secure_multiply(const UInt& d, const Point& p);
} // namespace lab

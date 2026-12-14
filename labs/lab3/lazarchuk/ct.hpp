// ct.hpp -- MODULE 3: constant-time protection (variant 5: POINT BLINDING).
//
//   SecureMultiply(k, P)  = k*(P+R) - k*R  with a fresh random point R,
//   where every k*X is evaluated by a Montgomery ladder (one addition and one
//   doubling per scalar bit, selected by a branch-free conditional swap).
//
// Everything that handles a secret scalar here is free of secret-dependent
// branches, loops of secret length and secret-indexed memory accesses.
#pragma once
#include "ec.hpp"

namespace ct {

// 1 if A == B else 0; XOR accumulator over all fields, no early exit
uint64_t SecureCompare(const U256& A, const U256& B);
uint64_t SecureComparePoint(const Point& A, const Point& B);

// branch-free conditional swap of two points (mask = 0 or all ones)
void CSwapPoint(uint64_t mask, Point& A, Point& B);

// Montgomery ladder without blinding (building block, exposed for tests / timing demo).
// Precondition: 2 <= k <= q-2, P != O of prime order q (k = +-1 hit O inside the affine ladder).
Point MontgomeryLadder(const Curve& c, const U256& k, const Point& P);

// Random curve point (not O) -- used as the blinding point R. Randomness is not secret
// dependent, so retry loops over it leak nothing about k.
Point RandomPoint(const Curve& c);

// Q = k*(P+R) - k*R. Returns O on invalid input (k in {0,1,q-1} or k>=q, P==O, P not on curve).
Point SecureMultiply(const Curve& c, const U256& k, const Point& P);

// Constant-time rejection sampling of k in (0, q): always exactly 100 iterations.
// Returns false only if all 100 candidates were invalid (probability ~2^-12900).
bool GenerateScalar(const Curve& c, U256& k);

}  // namespace ct

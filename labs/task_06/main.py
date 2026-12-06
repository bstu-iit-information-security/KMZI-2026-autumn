from fractions import Fraction
from math import comb, gcd, ceil, log, sqrt
from random import choice, sample, shuffle
from statistics import mean, stdev
from functools import lru_cache
from pathlib import Path

import numpy as np
import matplotlib.pyplot as plt
from sympy import factorint, totient
from qiskit import QuantumCircuit, transpile
from qiskit.circuit.library import UnitaryGate, QFTGate
from qiskit.quantum_info import Statevector, partial_trace
from qiskit_aer import AerSimulator

backend = AerSimulator(method='statevector')
ROOT = Path(__file__).resolve().parent
N, a = 55, 6


def run(circuit, shots=1024, seed=None):
    compiled = transpile(circuit, backend, optimization_level=0)
    return backend.run(compiled, shots=shots, seed_simulator=seed).result().get_counts()


def kind(balanced):
    return 'сбалансированная' if balanced else 'постоянная'


def twobit_function(case):
    oracle = QuantumCircuit(2)
    if case in (2, 3):
        oracle.cx(0, 1)
    if case in (3, 4):
        oracle.x(1)
    return oracle


def deutsch_circuit(oracle, use_x=True, use_h=True, finish=True):
    qc = QuantumCircuit(2, 1) if finish else QuantumCircuit(2)
    if use_x:
        qc.x(1)
    if use_h:
        qc.h(0)
    qc.h(1)
    qc.append(oracle.to_gate(label='Uf'), [0, 1])
    if finish:
        qc.h(0)
        qc.measure(0, 0)
    return qc


def deutsch_decide(oracle):
    qc = deutsch_circuit(oracle)
    assert sum(op.operation.label == 'Uf' for op in qc.data) == 1
    return kind('1' in run(qc, 1))


def task1():
    print('\n1. Алгоритм Дойча')
    oracle = twobit_function(2)
    qc = deutsch_circuit(oracle)
    counts = run(qc)
    print('1.1', qc.draw(), counts, kind('1' in counts))
    assert counts == {'1': 1024}
    state = Statevector.from_instruction(deutsch_circuit(oracle, finish=False))
    rho = partial_trace(state, [1])
    print('1.2', state.data, '\n', rho.data)
    assert np.allclose(rho.data, [[.5, -.5], [-.5, .5]])
    for number, use_x, use_h in [(3, False, True), (4, True, False)]:
        print(f'1.{number}: функция | измерения | ответ | истина')
        for case in range(1, 5):
            counts = run(deutsch_circuit(twobit_function(case), use_x, use_h))
            answer = kind(max(counts, key=counts.get) == '1') if len(counts) == 1 else 'случайный'
            print(case, counts, answer, kind(case in (2, 3)))
    for case in list(range(1, 5)) + [choice(range(1, 5)) for _ in range(100)]:
        assert deutsch_decide(twobit_function(case)) == kind(case in (2, 3))
    print('1.5: 104 проверки пройдены')


def dj_from_truth_table(f_vals):
    n = len(f_vals).bit_length() - 1
    qc = QuantumCircuit(n + 1)
    for x, value in enumerate(f_vals):
        if value:
            zeros = [i for i in range(n) if not (x >> i) & 1]
            for i in zeros:
                qc.x(i)
            qc.mcx(list(range(n)), n)
            for i in zeros:
                qc.x(i)
    return qc


def dj_function(n):
    qc = QuantumCircuit(n + 1)
    if choice([0, 1]):
        if choice([0, 1]):
            qc.x(n)
        return qc
    for x in sample(range(2**n), 2**(n - 1)):
        bits = [i for i in range(n) if (x >> i) & 1]
        for i in bits:
            qc.x(i)
        qc.mcx(list(range(n)), n)
        for i in bits:
            qc.x(i)
    return qc


def dj_circuit(oracle):
    n = oracle.num_qubits - 1
    qc = QuantumCircuit(n + 1, n)
    qc.x(n)
    qc.h(range(n + 1))
    qc.compose(oracle, inplace=True)
    qc.h(range(n))
    qc.measure(range(n), range(n))
    return qc


def oracle_values(oracle):
    n = oracle.num_qubits - 1
    return [int(np.argmax(Statevector.from_int(x, 2**(n + 1)).evolve(oracle).probabilities())) >> n for x in range(2**n)]


def dj_answer(counts):
    return kind(any(int(bits, 2) != 0 for bits in counts))


def error_probability(n, q):
    return 2 * comb(2**(n - 1), q) / comb(2**n, q)


def task2():
    print('\n2. Алгоритм Дойча-Йожи')
    for _ in range(5):
        oracle = dj_function(3)
        counts = run(dj_circuit(oracle))
        truth = kind(sum(oracle_values(oracle)) == 4)
        answer = dj_answer(counts)
        print('2.1', counts, answer, truth, answer == truth)
        assert answer == truth
    for n in (2, 3, 4):
        for balanced in (False, True):
            for _ in range(50):
                values = [0] * (2**(n - 1)) + [1] * (2**(n - 1)) if balanced else [choice([0, 1])] * 2**n
                shuffle(values)
                assert dj_answer(run(dj_circuit(dj_from_truth_table(values)), 1)) == kind(balanced)
        print(f'2.2: n={n}, 100 проверок пройдены')
    for k in (1, 2, 3):
        values = [1] * k + [0] * (8 - k)
        counts = run(dj_circuit(dj_from_truth_table(values)), 20000)
        theory = (sum((-1)**v for v in values) / 8)**2
        print(f'2.3: единиц={k}, теория={theory:.4f}, эксперимент={counts.get("000", 0)/20000:.4f}')
    trials = 20000
    errors = sum(len({int(x >= 4) for x in sample(range(8), 3)}) == 1 for _ in range(trials))
    print('2.4: Монте-Карло', errors / trials, 'теория', error_probability(3, 3))
    ns = list(range(2, 8))
    deterministic, probabilistic = [], []
    for n in ns:
        oracle = dj_function(n)
        qc = transpile(dj_circuit(oracle), backend)
        counts = backend.run(qc, shots=1024).result().get_counts()
        assert dj_answer(counts) == kind(sum(oracle_values(oracle)) == 2**(n - 1))
        deterministic.append(2**(n - 1) + 1)
        probabilistic.append(next(q for q in range(1, 2**n + 1) if error_probability(n, q) <= .01))
        print(n, qc.num_qubits, qc.depth(), deterministic[-1], probabilistic[-1], 1)
    plt.plot(ns, deterministic, 'o-', label='Детерминированный')
    plt.plot(ns, probabilistic, 's-', label='Вероятностный')
    plt.plot(ns, [1]*len(ns), '^-', label='Квантовый')
    plt.xlabel('Число входных кубитов n')
    plt.ylabel('Число запросов')
    plt.xticks(ns)
    plt.legend()
    plt.grid(alpha=.3)
    plt.tight_layout()
    plt.savefig(ROOT / 'task2_queries.png', dpi=180)
    plt.close()


def classical_order(a, N):
    return next(r for r in range(1, N) if pow(a, r, N) == 1)


@lru_cache(None)
def mod_mult_gate(b, N):
    size = 2**((N - 1).bit_length())
    matrix = np.zeros((size, size))
    for x in range(size):
        matrix[b*x % N if x < N else x, x] = 1
    gate = UnitaryGate(matrix, label=f'M_{b}')
    for x in range(N):
        assert np.allclose(gate.to_matrix()[:, x], np.eye(size)[:, b*x % N])
    return gate


@lru_cache(None)
def controlled_mult(b, N):
    matrix = mod_mult_gate(b, N).to_matrix()
    size = len(matrix)
    controlled = np.eye(2*size, dtype=complex)
    controlled[1::2, 1::2] = matrix
    return UnitaryGate(controlled, label=f'CM_{b}')


@lru_cache(None)
def shor_circuit(N, a, m):
    n = (N - 1).bit_length()
    qc = QuantumCircuit(m+n, m)
    qc.x(m)
    qc.h(range(m))
    for k in range(m):
        b = pow(a, 2**k, N)
        if b != 1:
            qc.append(controlled_mult(b, N), [k, *range(m, m+n)])
    qc.append(QFTGate(m).inverse(), range(m))
    qc.measure(range(m), range(m))
    return transpile(qc, backend, optimization_level=0)


def candidate(bits, m, N):
    return Fraction(int(bits, 2), 2**m).limit_denominator(N)


def valid(bits, m, N, a):
    r = candidate(bits, m, N).denominator
    return r > 1 and pow(a, r, N) == 1


def shor_run(N, a, m, shots=2000, seed=None, memory=False):
    return backend.run(shor_circuit(N, a, m), shots=shots, seed_simulator=seed, memory=memory).result()


def success_rate(counts, m, N, a):
    return sum(c for bits, c in counts.items() if valid(bits, m, N, a)) / sum(counts.values())


def recover_order(counts, m, N, a):
    return min((candidate(bits, m, N).denominator for bits in counts if valid(bits, m, N, a)), default=None)


def factors(N, a, r):
    if not r or r % 2:
        return None
    x = pow(a, r//2, N)
    d1, d2 = gcd(x-1, N), gcd(x+1, N)
    return tuple(sorted((d1, d2))) if 1 < d1 < N and 1 < d2 < N and d1*d2 == N else None


def task3():
    print('\n3. Алгоритм Шора')
    n = (N-1).bit_length()
    m = 2*n
    assert gcd(a, N) == 1
    r = classical_order(a, N)
    p = float(totient(r)/r)
    print('3.1', 'НОД', gcd(a,N), 'множители', factorint(N), 'r', r)
    print('3.2', 'кубиты', m+n, 'm', m)
    counts = shor_run(N,a,m,seed=12).get_counts()
    print('3.3: биты | y | фаза | дробь | r | частота | успех')
    for bits, count in sorted(counts.items()):
        y = int(bits,2)
        frac = candidate(bits,m,N)
        print(bits, y, y/2**m, frac, frac.denominator, count, valid(bits,m,N,a))
    found = recover_order(counts,m,N,a)
    print('Доля успеха', success_rate(counts,m,N,a), 'теория', p, 'найденный r', found)
    assert found == r
    x = pow(a,found//2,N)
    print('3.4', 'x', x, 'd1', gcd(x-1,N), 'd2', gcd(x+1,N))
    assert factors(N,a,found) == (5,11)
    suitable = []
    tolerance = 1.96*sqrt(p*(1-p)/2000)
    for m in (n+1,2*n-1,2*n):
        current = counts if m == 2*n else shor_run(N,a,m,seed=12).get_counts()
        rate = success_rate(current,m,N,a)
        print('3.5', m, rate, p, abs(rate-p), tolerance)
        if abs(rate-p) <= tolerance:
            suitable.append(m)
    print('Минимальное m среди проверенных:', min(suitable, default=None))


def task4():
    print('\n4. Статистика Шора')
    m = 2*(N-1).bit_length()
    r = classical_order(a,N)
    p = float(totient(r)/r)
    rates, first = [], []
    for seed in range(5):
        result = shor_run(N,a,m,1024,seed,memory=True)
        rates.append(success_rate(result.get_counts(),m,N,a))
        first.append(next((i for i,bits in enumerate(result.get_memory(),1) if valid(bits,m,N,a)), None))
        print(seed, rates[-1], first[-1])
    T = ceil(log(.01)/log(1-p))
    print('Среднее', mean(rates), 'стандартное отклонение', stdev(rates), 'теория', p)
    print('T для 99%', T, 'первые успехи', first)


def shor_factor(N, bases):
    m = 2*(N-1).bit_length()
    for attempt, base in enumerate(bases,1):
        if not 1 < base < N or gcd(base,N) != 1:
            continue
        counts = shor_run(N,base,m).get_counts()
        r = recover_order(counts,m,N,base)
        pair = factors(N,base,r)
        if pair:
            return pair, base, attempt
    return None


def task6():
    print('\n6. Универсальная факторизация')
    result = shor_factor(N,[a,2,3,7])
    assert result is not None
    (p,q), base, attempts = result
    assert p*q == N and 1 < p < N and 1 < q < N
    assert factorint(p*q) == factorint(N) == {p:1,q:1}
    print('Множители', (p,q), 'основание', base, 'попытки', attempts)


if __name__ == '__main__':
    task1()
    task2()
    task3()
    task4()
    task6()

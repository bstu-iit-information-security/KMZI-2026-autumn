from itertools import product
       
import matplotlib.pyplot as plt

import numpy as np
from qiskit import ClassicalRegister, QuantumCircuit, transpile
from qiskit.quantum_info import Statevector
from qiskit_aer import AerSimulator
from qiskit_aer.noise import NoiseModel, depolarizing_error




def state_basis_index(circuit):
    state = Statevector.from_instruction(circuit)
    probabilities = np.abs(state.data) ** 2
    index = int(np.argmax(probabilities))
    assert np.isclose(probabilities[index], 1.0), "Состояние не базисное"
    return index


def qbit(index, bit):
    return (index >> bit) & 1


def gate_counts(circuit):
    ops = circuit.count_ops()
    return {
        "qubits": circuit.num_qubits,
        "CX": ops.get("cx", 0),
        "CCX": ops.get("ccx", 0),
        "depth": circuit.depth(),
    }


def print_table(headers, rows):
    widths = [
        max(len(str(h)), *(len(str(r[i])) for r in rows))
        for i, h in enumerate(headers)
    ]
    print(" | ".join(str(h).ljust(widths[i]) for i, h in enumerate(headers)))
    print("-+-".join("-" * w for w in widths))
    for row in rows:
        print(" | ".join(str(v).ljust(widths[i]) for i, v in enumerate(row)))



def build_full_adder(input_bits=None, measured=False):
    """Полный сумматор на 5 кубитах: q0=A, q1=B, q2=Cin, q3=Sum, q4=Cout."""
    circuit = QuantumCircuit(5, 2) if measured else QuantumCircuit(5)
    if input_bits is not None:
        for i, v in enumerate(input_bits):
            if v:
                circuit.x(i)

    a, b, cin, s, cout = range(5)
    circuit.cx(a, s)
    circuit.cx(b, s)
    circuit.cx(cin, s)
    circuit.ccx(a, b, cout)
    circuit.ccx(a, cin, cout)
    circuit.ccx(b, cin, cout)

    if measured:
        circuit.measure(s, 0)
        circuit.measure(cout, 1)
    return circuit


def build_ripple_adder(width):
    if width < 1:
        raise ValueError("Разрядность должна быть положительной")
    circuit = QuantumCircuit(4 * width)

    a0, b0, s0, c0 = 0, width, 2 * width, 3 * width
    circuit.cx(a0, s0)
    circuit.cx(b0, s0)
    circuit.ccx(a0, b0, c0)

    for bit in range(1, width):
        a, b = a0 + bit, b0 + bit
        cin, s, cout = c0 + bit - 1, s0 + bit, c0 + bit
        circuit.cx(a, s)
        circuit.cx(b, s)
        circuit.cx(cin, s)
        circuit.ccx(a, b, cout)
        circuit.ccx(a, cin, cout)
        circuit.ccx(b, cin, cout)
    return circuit


def task1():
    print("=" * 60)
    print("ЗАДАНИЕ 1. Полный сумматор и цепочный сумматор")
    print("=" * 60)

    circ = build_full_adder((1, 0, 1))
    idx = state_basis_index(circ)
    s, c = qbit(idx, 3), qbit(idx, 4)
    assert (s, c) == (0, 1)
    print(f"Пример: A=1, B=0, X=1 -> S={s}, C={c}")

    rows = []
    for a, b, cin in product((0, 1), repeat=3):
        circ = build_full_adder((a, b, cin))
        idx = state_basis_index(circ)
        got = (qbit(idx, 3), qbit(idx, 4))
        exp_s = a ^ b ^ cin
        exp_c = int(a + b + cin >= 2)
        assert got == (exp_s, exp_c)
        rows.append((a, b, cin, exp_s, exp_c, got[0], got[1]))
    print("\nТаблица истинности полного сумматора:")
    print_table(("A", "B", "X", "S ожид.", "C ожид.", "S факт.", "C факт."), rows)

    print("\nРесурсы цепочного сумматора:")
    add_rows = []
    for w in (2, 3, 4):
        circ = build_ripple_adder(w)
        for a in range(1 << w):
            for b in range(1 << w):
                init = a | (b << w)
                final = Statevector.from_int(init, dims=1 << circ.num_qubits).evolve(circ)
                basis = int(np.argmax(np.abs(final.data) ** 2))
                got_sum = sum(qbit(basis, 2 * w + bit) << bit for bit in range(w))
                got_sum |= qbit(basis, 4 * w - 1) << w
                assert got_sum == a + b
        add_rows.append((w, *gate_counts(circ).values()))
    print_table(("Разрядность", "Кубиты", "CX", "CCX", "Глубина"), add_rows)



def function_variant_6(a, b, c, d):
    return int((a and c) or (b and d) or (a and d))


def apply_and(circuit, left, right, target):
    circuit.ccx(left, right, target)


def apply_xor(circuit, left, right, target):
    circuit.cx(left, target)
    circuit.cx(right, target)


def apply_or(circuit, left, right, target):
    apply_xor(circuit, left, right, target)
    apply_and(circuit, left, right, target)


def build_function_circuit_v6(optimized=False):

    if optimized:
        circuit = QuantumCircuit(8)
        compute = QuantumCircuit(8)
        a, b, c, d, output, c_or_d, a_and_cd, b_and_d = range(8)

        apply_or(compute, c, d, c_or_d)         
        apply_and(compute, a, c_or_d, a_and_cd)  
        apply_and(compute, b, d, b_and_d)        

        circuit.compose(compute, inplace=True)
        apply_or(circuit, a_and_cd, b_and_d, output)  
        circuit.compose(compute.inverse(), inplace=True)
    else:
        circuit = QuantumCircuit(9)
        compute = QuantumCircuit(9)
        a, b, c, d, output, ac, bd, ad, temp = range(9)

        apply_and(compute, a, c, ac)
        apply_and(compute, b, d, bd)
        apply_and(compute, a, d, ad)
        apply_or(compute, ac, bd, temp)

        circuit.compose(compute, inplace=True)
        apply_or(circuit, temp, ad, output)
        circuit.compose(compute.inverse(), inplace=True)
    return circuit


def prepare_boolean_test(circuit, input_bits):
    measured = QuantumCircuit(circuit.num_qubits)
    for i, v in enumerate(input_bits):
        if v:
            measured.x(i)
    measured.compose(circuit, inplace=True)
    measured.add_register(ClassicalRegister(measured.num_qubits))
    measured.measure(range(measured.num_qubits), range(measured.num_qubits))
    return measured


def check_boolean_implementation(optimized, shots=100):
    base = build_function_circuit_v6(optimized=optimized)
    inputs = list(product((0, 1), repeat=4))
    circuits = [prepare_boolean_test(base, bits) for bits in inputs]
    results = AerSimulator().run(circuits, shots=shots, seed_simulator=2026).result()

    rows = []
    for i, bits in enumerate(inputs):
        expected = function_variant_6(*bits)
        for key, count in results.get_counts(i).items():
            measured = key.replace(" ", "")[::-1]
            assert int(measured[4]) == expected, f"Ошибка для {bits}: {key}"
            assert all(bit == "0" for bit in measured[5:]), f"Мусор в ancilla для {bits}"
            assert count == shots
        rows.append(("".join(map(str, bits)), expected, expected, "OK"))
    return base, rows


def task2():
    print("\n" + "=" * 60)
    print("ЗАДАНИЕ 2. Булева функция варианта 6")
    print("F(A,B,C,D) = (A AND C) OR (B AND D) OR (A AND D)")
    print("=" * 60)

    base_circ, base_rows = check_boolean_implementation(optimized=False)
    print("\nБазовая схема (9 кубитов):")
    print_table(("ABCD", "F класс.", "F квант.", "Проверка"), base_rows)
    print("Ресурсы:", gate_counts(base_circ))

    opt_circ, opt_rows = check_boolean_implementation(optimized=True)
    print("\nОптимизированная схема (8 кубитов, F = A(C+D) | BD):")
    print_table(("ABCD", "F класс.", "F квант.", "Проверка"), opt_rows)
    print("Ресурсы:", gate_counts(opt_circ))

    return base_circ, opt_circ



def get_noise_model(p1=0.001, p2=0.01):
    nm = NoiseModel()
    e1 = depolarizing_error(p1, 1)
    e2 = depolarizing_error(p2, 2)
    nm.add_all_qubit_quantum_error(e1, ["u"])
    nm.add_all_qubit_quantum_error(e2, ["cx"])
    return nm


def run_noise_test(base_circuit, p2, shots=1024):
    noise_model = get_noise_model(p1=0.001, p2=p2)
    transpiled = transpile(base_circuit, basis_gates=["u", "cx"], optimization_level=1)

    backend = AerSimulator()
    inputs = list(product((0, 1), repeat=4))

    correct = 0
    total = 0

    for bits in inputs:
        expected = function_variant_6(*bits)
        qc = prepare_boolean_test(transpiled, bits)
        counts = backend.run(
            qc, shots=shots, noise_model=noise_model, seed_simulator=2026
        ).result().get_counts()

        for key, count in counts.items():
            measured = key.replace(" ", "")[::-1]
            if int(measured[4]) == expected:
                correct += count
        total += shots

    return correct / total


def task3(base_circ, opt_circ):
    print("\n" + "=" * 60)
    print("ЗАДАНИЕ 3. Влияние деполяризующего шума")
    print("=" * 60)

    p2_values = [0, 0.001, 0.005, 0.01, 0.02]
    results_base, results_opt = [], []

    print("\np2    | Базовая | Оптимизированная")
    print("------+---------+-----------------")

    for p2 in p2_values:
        acc_base = run_noise_test(base_circ, p2)
        acc_opt = run_noise_test(opt_circ, p2)
        results_base.append(acc_base)
        results_opt.append(acc_opt)
        print(f"{p2:<5} | {acc_base:<7.4f} | {acc_opt:.4f}")

    plt.figure(figsize=(8, 5))
    plt.plot(p2_values, results_base, "o-", label="Базовая схема")
    plt.plot(p2_values, results_opt, "s-", label="Оптимизированная схема")
    plt.xlabel("Вероятность ошибки p2")
    plt.ylabel("Доля правильных шотов")
    plt.title("Влияние деполяризующего шума")
    plt.grid(True)
    plt.legend()
    plt.tight_layout()
    plt.savefig("noise_plot.png", dpi=120)
    plt.close()
    print("\nГрафик сохранён в noise_plot.png")


if __name__ == "__main__":
    task1()
    base_circ, opt_circ = task2()
    task3(base_circ, opt_circ)
    print("\nГотово.")
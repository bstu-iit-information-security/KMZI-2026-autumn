import sys, csv, numpy as np, matplotlib; matplotlib.use('Agg')
import matplotlib.pyplot as plt
def load(f): return [{k: float(v) for k, v in r.items()} for r in csv.DictReader(open(f))]
def save(name, xlabel='k (итерации)', ylabel='P'):
    plt.xlabel(xlabel); plt.ylabel(ylabel); plt.grid(alpha=.3); plt.legend(); plt.tight_layout()
    plt.savefig(name, dpi=110); plt.close()

def t3():
    r = load('noise2.csv'); plt.figure(figsize=(7, 4))
    for key, lab in [('basic', 'базовая'), ('optimized', 'оптимизированная')]:
        plt.plot([x['p2'] for x in r], [x[key] for x in r], 'o-', label=lab)
    plt.title('Задание 3: доля правильных ответов'); save('task3.png', 'p2', 'доля')

def t5():
    r = load('task5.csv'); k = [x['k'] for x in r]; plt.figure(figsize=(8, 4.5))
    t = np.linspace(0, 15, 300)
    plt.plot(t, np.sin((2*t+1)*np.arcsin(1/np.sqrt(128)))**2, label='теория')
    plt.plot(k, [x['exact'] for x in r], 'o', label='точная')
    plt.plot(k, [x['exp'] for x in r], 'x', ms=9, label='1024 shots')
    plt.title('Задание 5: |1010011>'); save('task5.png')
    
    r = load('task5_shots.csv'); plt.figure(figsize=(7, 3.5))
    plt.semilogx([x['shots'] for x in r], [x['fraction'] for x in r], 'o-', base=2, label='20 запусков')
    plt.axhline(.9, ls='--', c='r', label='90%'); plt.title('Задание 5: совпадение с теоретическим оптимумом')
    save('task5_shots.png', 'shots', 'доля')

def t6():
    r = load('task6.csv'); plt.figure(figsize=(9, 5))
    for M in (1, 2, 3, 4, 8):
        s = [x for x in r if x['M'] == M]
        plt.plot([x['k'] for x in s], [x['p'] for x in s], 'o-', label=f'M={M}')
    plt.title('Задание 6: N=64'); save('task6.png')

def t7():
    r = load('task7.csv'); fig, ax = plt.subplots(3, 1, figsize=(8, 9), sharex=True)
    for a, n in zip(ax, (5, 6, 7)):
        g = [x for x in r if x['n'] == n]
        a.plot(range(16), [x['exact'] for x in g[:16]], label='точная (общая для группы)')
        a.scatter([x['k'] for x in g], [x['exp'] for x in g], s=8, c='k', alpha=.4, label='1024 shots, 10 вариантов')
        a.set_title(f'N = 2^{n}'); a.set_ylabel('P'); a.grid(alpha=.3); a.legend(loc='lower left')
    ax[-1].set_xlabel('k'); plt.tight_layout(); plt.savefig('task7.png', dpi=110); plt.close()
    
    r = load('noise7.csv'); plt.figure(figsize=(8, 4.5))
    for p2 in (0, .005, .02):
        s = [x for x in r if x['variant'] == 1 and x['p2'] == p2]
        plt.plot([x['k'] for x in s], [x['p'] for x in s], 'o-', label=f'p2={p2}')
    plt.title('Задание 7: шум, вариант 1'); save('task7_noise.png')

def circuit(src, dst, names, title):
    lines = open(src).read().split('\n'); n = int(lines[0])
    gates = [list(map(int, l.split())) for l in lines[1:] if l]
    level, cols = [0]*n, []
    for kind, *q in gates:
        span = range(min(q), max(q)+1)
        c = max(level[i] for i in span)
        for i in span: level[i] = c+1
        cols.append((c, kind, q))
    w = max(level)
    fig, ax = plt.subplots(figsize=(max(4, .55*w+1.5), .5*n+.8))
    for i, name in enumerate(names):
        ax.plot([-.7, w-.3], [i, i], c='gray', lw=.8); ax.text(-.9, i, name, ha='right', va='center')
    box = dict(boxstyle='square', fc='#a8c8ff', ec='k')
    for c, kind, q in cols:
        if kind < 3: ax.text(c, q[0], ['X', 'H', 'P'][kind], ha='center', va='center', bbox=box); continue
        ax.plot([c, c], [min(q), max(q)], c='k', lw=1)
        for i in (q if kind == 5 else q[:-1]): ax.plot(c, i, 'ko', ms=6)
        if kind != 5: ax.plot(c, q[-1], 'o', ms=14, mfc='white', mec='k'); ax.plot(c, q[-1], 'k+', ms=12)
    ax.set_xlim(-2, w); ax.set_ylim(n-.4, -.6); ax.axis('off'); ax.set_title(title)
    plt.tight_layout(); plt.savefig(dst, dpi=110); plt.close()

def c1():
    circuit('fa_direct.txt', 'fa_direct.png', ['A','B','X','S','C'], 'Прямой полный сумматор')
    circuit('fa_half.txt', 'fa_half.png', ['A','B','X','s1','c1','S','c2','C'], 'Два полусумматора + ИЛИ')
    circuit('ripple2.txt', 'ripple2.png', ['a0','a1','b0','b1','s0','s1','s2','c1'], '2-разрядный сумматор')
def c2():
    circuit('f_basic.txt', 'f_basic.png', ['A','B','C','D','F','t1','t2','t3'], 'Базовая схема F')
    circuit('f_opt.txt', 'f_opt.png', ['A','B','C','D','F'], 'Оптимизированная схема F')
def c4():
    circuit('oracle3.txt', 'oracle3.png', ['q0','q1','q2'], 'Оракул для |101>')
    circuit('diffuser3.txt', 'diffuser3.png', ['q0','q1','q2'], 'Диффузор, n=3')

for name in sys.argv[1:]: globals()[name]()

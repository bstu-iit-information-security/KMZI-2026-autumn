import sys, csv, matplotlib; matplotlib.use('Agg')
import matplotlib.pyplot as plt

def circuit(src, dst, names, title):
    lines = open(src).read().split('\n'); n = int(lines[0])
    level, cols = [0]*n, []
    for l in lines[1:]:
        if not l: continue
        lab, c, t = l.split('|'); c = list(map(int, c.split())); t = list(map(int, t.split()))
        span = range(min(c+t), max(c+t)+1)
        col = max(level[i] for i in span)
        for i in span: level[i] = col+1
        cols.append((col, lab, c, t))
    w = max(level)
    fig, ax = plt.subplots(figsize=(max(5, .65*w+1.6), .55*n+.8))
    for i, name in enumerate(names):
        ax.plot([-.7, w-.3], [i, i], c='gray', lw=.8); ax.text(-.9, i, name, ha='right', va='center')
    box = dict(boxstyle='square', fc='#a8c8ff', ec='k')
    for col, lab, c, t in cols:
        if c: ax.plot([col, col], [min(c+t), max(c+t)], c='k', lw=1); ax.plot([col]*len(c), c, 'ko', ms=6)
        if lab == '+': ax.plot(col, t[0], 'o', ms=14, mfc='white', mec='k'); ax.plot(col, t[0], 'k+', ms=12)
        elif lab == 'meas': ax.text(col, t[0], 'M', ha='center', va='center', color='w', bbox=dict(boxstyle='square', fc='k'))
        elif len(t) > 1:
            ax.add_patch(plt.Rectangle((col-.38, min(t)-.35), .76, max(t)-min(t)+.7, fc='#a8c8ff', ec='k', zorder=3))
            ax.text(col, (min(t)+max(t))/2, lab, ha='center', va='center', zorder=4, fontsize=9)
        else: ax.text(col, t[0], lab, ha='center', va='center', bbox=box)
    ax.set_xlim(-2, w); ax.set_ylim(n-.4, -.6); ax.axis('off'); ax.set_title(title)
    plt.tight_layout(); plt.savefig(dst, dpi=110); plt.close()

def load(f): return [{k: float(v) for k, v in r.items()} for r in csv.DictReader(open(f))]
def c1(): circuit('deutsch.txt', 'deutsch.png', ['q0', 'q1'], 'Алгоритм Дойча')
def c2():
    circuit('dj3.txt', 'dj3.png', ['q0', 'q1', 'q2', 'out'], 'Алгоритм Дойча-Йожи, n=3')
    r = load('queries.csv'); n = [x['n'] for x in r]; plt.figure(figsize=(7, 4))
    for key, lab, st in [('det', 'классический детерминированный', 'o-'), ('prob', 'вероятностный, Perr ≤ 0,01', 's-'), ('quantum', 'квантовый', '^-')]:
        plt.plot(n, [x[key] for x in r], st, label=lab)
    plt.yscale('log'); plt.xlabel('n'); plt.ylabel('запросов'); plt.grid(alpha=.3); plt.legend(); plt.tight_layout()
    plt.savefig('queries.png', dpi=110); plt.close()
def c3():
    circuit('shor_small.txt', 'shor_circuit.png', ['c0','c1','c2','c3'] + [f't{i}' for i in range(6)], 'Определение порядка N=33, a=5 (показано m=4)')
    r = load('hist.csv'); plt.figure(figsize=(9, 3.5))
    plt.vlines([x['y'] for x in r], 0, [x['p'] for x in r]); plt.xlabel('y'); plt.ylabel('P(y)'); plt.title('m = 12')
    plt.tight_layout(); plt.savefig('hist.png', dpi=110); plt.close()
    r = load('m.csv'); plt.figure(figsize=(7, 3.5)); m = [x['m'] for x in r]
    plt.plot(m, [x['sample'] for x in r], 'o-', label='2000 shots'); plt.plot(m, [x['exact'] for x in r], 'x--', label='точная')
    plt.axhline(.4, c='r', lw=1, label='φ(r)/r'); plt.xlabel('m'); plt.ylabel('доля'); plt.grid(alpha=.3); plt.legend()
    plt.tight_layout(); plt.savefig('m.png', dpi=110); plt.close()

for name in sys.argv[1:]: globals()[name]()

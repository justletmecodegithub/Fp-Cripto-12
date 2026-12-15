"""F8: kurva mainan y^2 = x^3 + 2x + 2 (mod 17), G = (5, 1), orde n = 19 (prima).
Semua angka cukup kecil untuk dicek dengan tangan di laporan."""
from .attacks.ecdsa_manual import point_add, scalar_mult

p, a, b = 17, 2, 2
G = (5, 1)
n = 19


def add_verbose(P, Q, out=print):
    """Sama dengan point_add tetapi mencetak lambda, x3, y3."""
    if P is None or Q is None:
        return point_add(P, Q, p, a)
    if P[0] == Q[0] and (P[1] + Q[1]) % p == 0:
        out(f"    {P} + {Q} = O (saling invers)")
        return None
    if P == Q:
        lam = (3 * P[0] ** 2 + a) * pow(2 * P[1], -1, p) % p
        out(f"    double {P}: lambda = (3*{P[0]}^2 + {a}) / (2*{P[1]}) mod {p} = {lam}")
    else:
        lam = (Q[1] - P[1]) * pow(Q[0] - P[0], -1, p) % p
        out(f"    {P} + {Q}: lambda = ({Q[1]} - {P[1]}) / ({Q[0]} - {P[0]}) mod {p} = {lam}")
    x3 = (lam * lam - P[0] - Q[0]) % p
    y3 = (lam * (P[0] - x3) - P[1]) % p
    out(f"      x3 = {lam}^2 - {P[0]} - {Q[0]} = {x3},  y3 = {lam}*({P[0]} - {x3}) - {P[1]} = {y3}")
    return (x3, y3)


def mul(k, P=G):
    return scalar_mult(k, P, p, a)


def toy_sign(d, z, k):
    r = mul(k)[0] % n
    s = pow(k, -1, n) * (z + r * d) % n
    return r, s


def toy_verify(Q, z, r, s):
    w = pow(s, -1, n)
    u1, u2 = z * w % n, r * w % n
    X = point_add(mul(u1), mul(u2, Q), p, a)
    return X is not None and X[0] % n == r, (w, u1, u2, X)


def demo(out=print):
    out(f"Kurva: y^2 = x^3 + {a}x + {b} mod {p},  G = {G},  n = {n}\n")

    out("[1] Contoh penjumlahan dan penggandaan titik")
    P2 = add_verbose(G, G, out)
    add_verbose(G, P2, out)

    out("\n[2] Semua kelipatan G")
    for k in range(1, n + 1):
        out(f"    {k:2d}G = {mul(k) if mul(k) else 'O'}")

    d, k, z = 7, 3, 10
    Q = mul(d)
    out(f"\n[3] Kunci: d = {d},  Q = d*G = {Q}")
    r, s = toy_sign(d, z, k)
    kG = mul(k)
    out(f"[4] Tanda tangan z = {z}, k = {k}")
    out(f"    kG = {kG},  r = {kG[0]} mod {n} = {r}")
    out(f"    k^-1 mod {n} = {pow(k, -1, n)}")
    out(f"    s = {pow(k, -1, n)} * ({z} + {r}*{d}) mod {n} = {s}")
    ok, (w, u1, u2, X) = toy_verify(Q, z, r, s)
    out("[5] Verifikasi")
    out(f"    w = s^-1 = {w},  u1 = z*w = {u1},  u2 = r*w = {u2}")
    out(f"    u1*G + u2*Q = {X},  x mod n = {X[0] % n}  ->  {'VALID' if ok else 'INVALID'}")

    z2 = 5
    r2, s2 = toy_sign(d, z2, k)
    out(f"\n[6] Nonce reuse: z2 = {z2} dengan k yang sama -> (r, s2) = ({r2}, {s2})")
    k_rec = (z - z2) * pow(s - s2, -1, n) % n
    d_rec = (s * k_rec - z) * pow(r, -1, n) % n
    out(f"    k = ({z} - {z2}) / ({s} - {s2}) mod {n} = {k_rec}")
    out(f"    d = ({s}*{k_rec} - {z}) / {r} mod {n} = {d_rec}  ->  "
        f"{'kunci privat terbongkar!' if d_rec == d else 'gagal'}")
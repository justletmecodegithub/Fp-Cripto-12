"""ECDSA P-256 manual dengan nonce k yang bisa dipaksa. HANYA untuk demo serangan."""
import hashlib

from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from ..params import P256_A, P256_GX, P256_GY, P256_N, P256_P

G = (P256_GX, P256_GY)
n = P256_N


def point_add(P, Q, p=P256_P, a=P256_A):
    """Penjumlahan titik (affine). None = titik di tak hingga O. Rumus: laporan Bab 2."""
    if P is None:
        return Q
    if Q is None:
        return P
    if P[0] == Q[0] and (P[1] + Q[1]) % p == 0:
        return None                                              # P + (-P) = O
    if P == Q:
        lam = (3 * P[0] * P[0] + a) * pow(2 * P[1], -1, p) % p   # penggandaan
    else:
        lam = (Q[1] - P[1]) * pow(Q[0] - P[0], -1, p) % p        # penjumlahan
    x3 = (lam * lam - P[0] - Q[0]) % p
    y3 = (lam * (P[0] - x3) - P[1]) % p
    return (x3, y3)


def scalar_mult(k, P, p=P256_P, a=P256_A):
    """Perkalian skalar k*P dengan double-and-add (dari bit paling kiri)."""
    R = None
    for bit in bin(k)[2:]:
        R = point_add(R, R, p, a)
        if bit == "1":
            R = point_add(R, P, p, a)
    return R


def hash_to_z(message: bytes) -> int:
    """z = SHA-256(pesan). n 256 bit, jadi tidak perlu dipotong."""
    return int.from_bytes(hashlib.sha256(message).digest(), "big")


def sign_with_k(d: int, message: bytes, k: int) -> tuple[int, int]:
    """r = (kG)_x mod n,  s = k^-1 (z + r d) mod n.  k DIPAKSA dari luar (cacat)."""
    z = hash_to_z(message)
    r = scalar_mult(k, G)[0] % n
    s = pow(k, -1, n) * (z + r * d) % n
    if r == 0 or s == 0:
        raise ValueError("r atau s bernilai 0, pilih k lain")
    return r, s


def sign_with_k_der(d: int, message: bytes, k: int) -> bytes:
    """Sama seperti sign_with_k, dikodekan DER + low-s agar lolos verifier asli."""
    r, s = sign_with_k(d, message, k)
    if s > n // 2:
        s = n - s
    return encode_dss_signature(r, s)
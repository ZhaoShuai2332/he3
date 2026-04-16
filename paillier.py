# -*- coding: utf-8 -*-
"""
paillier.py
================================================================
Paillier 加法同态加密算法的从零实现。
参考方案: Paillier 1999 原始论文 + 课件第 29~31 页。

数学基础 (见课件 4.1.3):
    n       = p * q
    lambda  = lcm(p-1, q-1)
    g       = n + 1                          (标准选择)
    L(x)    = (x - 1) // n
    mu      = ( L( g^lambda mod n^2 ) )^{-1}  mod n

加密:       c = g^m * r^n mod n^2,   r ∈ Z_n*
解密:       m = L(c^lambda mod n^2) * mu mod n
加法同态:   Dec(c1 * c2 mod n^2)  = m1 + m2   (mod n)
标量乘:     Dec(c^k  mod n^2)     = k * m     (mod n)
================================================================
"""
import secrets
from math import gcd


# =============================================================
# 1. 基础数论工具
# =============================================================

def lcm(a: int, b: int) -> int:
    """最小公倍数。"""
    return a * b // gcd(a, b)


def extended_gcd(a: int, b: int):
    """扩展欧几里得算法，返回 (g, x, y) 使 a*x + b*y = g = gcd(a,b)。"""
    old_r, r = a, b
    old_s, s = 1, 0
    old_t, t = 0, 1
    while r != 0:
        q = old_r // r
        old_r, r = r, old_r - q * r
        old_s, s = s, old_s - q * s
        old_t, t = t, old_t - q * t
    return old_r, old_s, old_t


def mod_inverse(a: int, m: int) -> int:
    """求 a 关于 m 的模逆元: a^{-1} mod m。"""
    g, x, _ = extended_gcd(a % m, m)
    if g != 1:
        raise ValueError(f"{a} 在模 {m} 下不存在逆元 (gcd={g})")
    return x % m


def is_probable_prime(n: int, k: int = 40) -> bool:
    """Miller-Rabin 概率素性检测, k 次独立轮次误判概率 <= 4^{-k}。"""
    if n < 2:
        return False
    small_primes = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37,
                    41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97]
    for p in small_primes:
        if n == p:
            return True
        if n % p == 0:
            return False

    # 将 n-1 分解为 2^r * d, d 为奇数
    r, d = 0, n - 1
    while d % 2 == 0:
        r += 1
        d //= 2

    for _ in range(k):
        a = secrets.randbelow(n - 3) + 2          # a ∈ [2, n-2]
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def generate_prime(bits: int) -> int:
    """随机生成指定比特长度的大素数。"""
    assert bits >= 16, "bits 过小会导致不安全"
    while True:
        # 高位置 1 保证长度, 低位置 1 保证奇数
        candidate = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if is_probable_prime(candidate):
            return candidate


# =============================================================
# 2. 密钥类与密钥生成
# =============================================================

class PaillierPublicKey:
    """Paillier 公钥: (n, g), 其中 g = n + 1。"""
    def __init__(self, n: int):
        self.n = n
        self.n_sq = n * n        # n^2, 加速幂运算
        self.g = n + 1           # 标准选择: g^m mod n^2 = (1 + n*m) mod n^2

    def __repr__(self):
        return f"PaillierPublicKey(n_bits={self.n.bit_length()})"


class PaillierPrivateKey:
    """Paillier 私钥: (lambda, mu)。"""
    def __init__(self, pub: PaillierPublicKey, p: int, q: int):
        self.pub = pub
        self.p = p
        self.q = q
        self.lam = lcm(p - 1, q - 1)                    # λ = lcm(p-1, q-1)
        n, n_sq = pub.n, pub.n_sq
        g_lam = pow(pub.g, self.lam, n_sq)
        L_val = (g_lam - 1) // n
        self.mu = mod_inverse(L_val, n)                 # μ = L(g^λ mod n^2)^{-1} mod n

    def __repr__(self):
        return f"PaillierPrivateKey(lam_bits={self.lam.bit_length()})"


def keygen(bits: int = 1024):
    """
    生成 Paillier 密钥对。
    参数 bits 为 n 的近似比特长度 (p 和 q 各取 bits/2)。
    返回 (公钥, 私钥)。
    """
    half = bits // 2
    p = generate_prime(half)
    q = generate_prime(half)
    while q == p:
        q = generate_prime(half)
    n = p * q
    pub = PaillierPublicKey(n)
    priv = PaillierPrivateKey(pub, p, q)
    return pub, priv


# =============================================================
# 3. 加密 / 解密
# =============================================================

def encrypt(m: int, pub: PaillierPublicKey, r: int = None) -> int:
    """
    加密整数明文 m: c = g^m * r^n mod n^2。
    若 m 为负数或超出 [0, n), 先做模 n 归约。
    """
    n, n_sq = pub.n, pub.n_sq
    m = m % n      # 支持负数: 负数被映射到 [0, n)

    # 选取随机数 r, 要求 gcd(r, n) = 1
    if r is None:
        while True:
            r = secrets.randbelow(n - 1) + 1
            if gcd(r, n) == 1:
                break
    else:
        if gcd(r, n) != 1:
            raise ValueError("r 必须与 n 互素")

    # 利用 g = n+1, 有 g^m mod n^2 = (1 + n*m) mod n^2 —— 避免大幂运算
    g_m = (1 + n * m) % n_sq
    r_n = pow(r, n, n_sq)
    c = (g_m * r_n) % n_sq
    return c


def decrypt(c: int, pub: PaillierPublicKey, priv: PaillierPrivateKey) -> int:
    """
    解密: m = L(c^λ mod n^2) * μ mod n。
    若结果 > n/2, 视为负数返回 (简单负数编码方案)。
    """
    n, n_sq = pub.n, pub.n_sq
    c_lam = pow(c, priv.lam, n_sq)
    L_val = (c_lam - 1) // n
    m = (L_val * priv.mu) % n
    if m > n // 2:
        m -= n
    return m


# =============================================================
# 4. 同态运算
# =============================================================

def add_cipher(c1: int, c2: int, pub: PaillierPublicKey) -> int:
    """密文 + 密文: Dec(c1 * c2 mod n^2) = m1 + m2。"""
    return (c1 * c2) % pub.n_sq


def add_plain(c: int, k: int, pub: PaillierPublicKey) -> int:
    """密文 + 明文常数: Dec(c * g^k mod n^2) = m + k。"""
    n, n_sq = pub.n, pub.n_sq
    k = k % n
    g_k = (1 + n * k) % n_sq
    return (c * g_k) % n_sq


def mul_plain(c: int, k: int, pub: PaillierPublicKey) -> int:
    """密文 × 明文标量: Dec(c^k mod n^2) = k * m。"""
    k = k % pub.n
    return pow(c, k, pub.n_sq)


# =============================================================
# 5. 向量操作与安全内积
# =============================================================

def encrypt_vector(vec, pub: PaillierPublicKey):
    """对整数向量逐元素加密。"""
    return [encrypt(int(m), pub) for m in vec]


def secure_inner_product(enc_a, b, pub: PaillierPublicKey) -> int:
    """
    安全向量内积 (B 侧在密文上的计算)。

    输入:  enc_a = [Enc(a1), ..., Enc(an)],  b = [b1, ..., bn]
    输出:  Enc( sum_i a_i * b_i )

    原理: 密文幂运算 <-> 明文标量乘, 密文相乘 <-> 明文相加。
          (Enc(a1)^b1 * Enc(a2)^b2 * ... * Enc(an)^bn) mod n^2
        = Enc( a1*b1 + a2*b2 + ... + an*bn )
    """
    if len(enc_a) != len(b):
        raise ValueError("向量长度不一致")
    result = None
    for ci, bi in zip(enc_a, b):
        term = mul_plain(ci, int(bi), pub)
        result = term if result is None else add_cipher(result, term, pub)
    return result

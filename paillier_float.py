# -*- coding: utf-8 -*-
"""
paillier_float.py
================================================================
扩展 1: 支持浮点数运算的 Paillier 方案 (基于定点编码)。

核心思想:
    浮点数   x  ≈  round(x * SCALE) / SCALE
    将小数用整数 round(x * SCALE) 表示, 再走标准 Paillier 流程。

缩放幂次管理 (exponent):
    加法同态:         两个密文相加, 缩放幂次要求一致 (对齐)。
    明文标量乘:       Enc(x) × y   → 缩放幂次 = exp(x) + exp(y)
    解密:             m / SCALE^total_exponent

本模块封装了一个 EncodedNumber 与 EncryptedFloat 类来自动管理幂次。
================================================================
"""
from paillier import (
    keygen, encrypt, decrypt,
    add_cipher, add_plain, mul_plain,
)

# 定点精度: 1e6 表示保留 6 位小数
SCALE = 10 ** 6


class EncodedNumber:
    """浮点数的定点编码, 记录 (整数化数值, 缩放幂次)。"""
    def __init__(self, encoding: int, exponent: int = 1):
        self.encoding = encoding    # round(x * SCALE^exponent)
        self.exponent = exponent    # 缩放幂次

    @classmethod
    def encode(cls, x: float):
        """普通浮点数 -> EncodedNumber (缩放 1 次)。"""
        return cls(int(round(x * SCALE)), exponent=1)

    def decode(self) -> float:
        """EncodedNumber -> 浮点数。"""
        return self.encoding / (SCALE ** self.exponent)

    def __repr__(self):
        return f"EncodedNumber({self.encoding}, exp={self.exponent})"


class EncryptedFloat:
    """带缩放幂次跟踪的 Paillier 浮点密文。"""
    def __init__(self, ciphertext: int, exponent: int, pub):
        self.ciphertext = ciphertext
        self.exponent = exponent
        self.pub = pub

    # ---- 加密 / 解密 ----
    @classmethod
    def encrypt_float(cls, x: float, pub):
        enc = EncodedNumber.encode(x)
        c = encrypt(enc.encoding, pub)
        return cls(c, enc.exponent, pub)

    def decrypt(self, priv) -> float:
        m = decrypt(self.ciphertext, self.pub, priv)
        return m / (SCALE ** self.exponent)

    # ---- 同态加法 (密文 + 密文) ----
    def __add__(self, other: "EncryptedFloat") -> "EncryptedFloat":
        assert self.pub is other.pub, "公钥必须一致"
        # 先把两边对齐到相同的 exponent
        a, b = self._align(self, other)
        c = add_cipher(a.ciphertext, b.ciphertext, self.pub)
        return EncryptedFloat(c, a.exponent, self.pub)

    # ---- 同态加法 (密文 + 明文浮点) ----
    def add_plain_float(self, x: float) -> "EncryptedFloat":
        enc_x = EncodedNumber.encode(x)
        # 对齐缩放幂次
        if enc_x.exponent < self.exponent:
            enc_x = EncodedNumber(
                enc_x.encoding * (SCALE ** (self.exponent - enc_x.exponent)),
                self.exponent,
            )
            new_exp = self.exponent
            c = add_plain(self.ciphertext, enc_x.encoding, self.pub)
        elif enc_x.exponent > self.exponent:
            new_self_enc = self.ciphertext
            new_self_exp = self.exponent
            # 将 self 放大: 同态标量乘 SCALE^diff
            factor = SCALE ** (enc_x.exponent - self.exponent)
            new_self_enc = mul_plain(self.ciphertext, factor, self.pub)
            new_self_exp = enc_x.exponent
            c = add_plain(new_self_enc, enc_x.encoding, self.pub)
            new_exp = new_self_exp
        else:
            c = add_plain(self.ciphertext, enc_x.encoding, self.pub)
            new_exp = self.exponent
        return EncryptedFloat(c, new_exp, self.pub)

    # ---- 同态标量乘 (密文 × 明文浮点) ----
    def __mul__(self, x) -> "EncryptedFloat":
        if isinstance(x, (int,)):
            # 整数标量: 缩放幂次不增
            c = mul_plain(self.ciphertext, x, self.pub)
            return EncryptedFloat(c, self.exponent, self.pub)
        elif isinstance(x, float):
            enc_x = EncodedNumber.encode(x)
            c = mul_plain(self.ciphertext, enc_x.encoding, self.pub)
            return EncryptedFloat(c, self.exponent + enc_x.exponent, self.pub)
        else:
            raise TypeError("只支持 int 或 float")

    __rmul__ = __mul__

    # ---- 工具: 对齐两个密文的缩放幂次 ----
    @staticmethod
    def _align(a: "EncryptedFloat", b: "EncryptedFloat"):
        """对齐两个密文到相同 exponent, 返回 (a', b')。"""
        if a.exponent == b.exponent:
            return a, b
        if a.exponent < b.exponent:
            factor = SCALE ** (b.exponent - a.exponent)
            new_c = mul_plain(a.ciphertext, factor, a.pub)
            return EncryptedFloat(new_c, b.exponent, a.pub), b
        else:
            factor = SCALE ** (a.exponent - b.exponent)
            new_c = mul_plain(b.ciphertext, factor, b.pub)
            return a, EncryptedFloat(new_c, a.exponent, b.pub)


# =============================================================
# 演示
# =============================================================
def _demo():
    print("=" * 60)
    print("  扩展 1: 支持浮点数的 Paillier (定点编码)")
    print("=" * 60)

    print("\n[密钥生成] n = 1024 bit ...")
    pub, priv = keygen(1024)

    # 1. 基础浮点加解密
    print("\n-- 浮点加解密 --")
    x = 3.14159
    cx = EncryptedFloat.encrypt_float(x, pub)
    print(f"  原始浮点 x        = {x}")
    print(f"  解密 Dec(Enc(x)) = {cx.decrypt(priv)}")

    # 2. 浮点加法 (密文 + 密文)
    print("\n-- 浮点同态加法 --")
    x, y = 1.25, 2.75
    cx = EncryptedFloat.encrypt_float(x, pub)
    cy = EncryptedFloat.encrypt_float(y, pub)
    cz = cx + cy
    print(f"  {x} + {y} = {cz.decrypt(priv)}  (期望 {x + y})")

    # 3. 浮点标量乘 (密文 × 明文浮点)
    print("\n-- 浮点同态标量乘 --")
    x, k = 1.5, 0.3
    cx = EncryptedFloat.encrypt_float(x, pub)
    cz = cx * k
    print(f"  {x} * {k} = {cz.decrypt(priv):.6f}  (期望 {x * k})")

    # 4. 浮点内积
    print("\n-- 浮点安全内积 --")
    a = [1.1, 2.2, 3.3]
    b = [0.5, 0.25, 0.1]
    expected = sum(x * y for x, y in zip(a, b))
    enc_a = [EncryptedFloat.encrypt_float(x, pub) for x in a]
    # 累加: ∑ Enc(a_i) * b_i
    total = None
    for ca, bi in zip(enc_a, b):
        term = ca * bi
        total = term if total is None else total + term
    result = total.decrypt(priv)
    print(f"  a = {a}")
    print(f"  b = {b}")
    print(f"  密文内积解密 = {result:.6f}  (期望 {expected:.6f})")
    # 容许浮点定点误差
    assert abs(result - expected) < 1e-4
    print("  >>> 验证通过: 浮点数内积同样成立")


if __name__ == "__main__":
    _demo()

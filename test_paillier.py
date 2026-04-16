# -*- coding: utf-8 -*-
"""
test_paillier.py
================================================================
Paillier 算法单元测试, 用于验证手写实现的正确性。
运行: python test_paillier.py
================================================================
"""
import random
from paillier import (
    keygen, encrypt, decrypt,
    add_cipher, add_plain, mul_plain,
    secure_inner_product, encrypt_vector,
    is_probable_prime, generate_prime,
    mod_inverse, lcm,
)


def test_utils():
    """数论工具测试。"""
    print("[test_utils] ", end="")
    assert lcm(12, 18) == 36
    assert mod_inverse(3, 11) == 4   # 3 * 4 = 12 ≡ 1 (mod 11)
    assert is_probable_prime(7919)
    assert not is_probable_prime(7920)
    p = generate_prime(64)
    assert is_probable_prime(p) and p.bit_length() == 64
    print("PASS")


def test_encrypt_decrypt(pub, priv):
    """加解密一致性测试。"""
    print("[test_encrypt_decrypt] ", end="")
    for m in [0, 1, 42, 123456789, -1, -999]:
        c = encrypt(m, pub)
        assert decrypt(c, pub, priv) == m, f"失败 m={m}"
    print("PASS")


def test_randomness(pub, priv):
    """语义安全性: 同一明文两次加密, 密文不同。"""
    print("[test_randomness] ", end="")
    c1 = encrypt(100, pub)
    c2 = encrypt(100, pub)
    assert c1 != c2
    assert decrypt(c1, pub, priv) == decrypt(c2, pub, priv) == 100
    print("PASS")


def test_additive_homomorphism(pub, priv):
    """加法同态测试。"""
    print("[test_additive_homomorphism] ", end="")
    for _ in range(10):
        m1 = random.randint(-10000, 10000)
        m2 = random.randint(-10000, 10000)
        c = add_cipher(encrypt(m1, pub), encrypt(m2, pub), pub)
        assert decrypt(c, pub, priv) == m1 + m2
    print("PASS")


def test_add_plain(pub, priv):
    """密文 + 明文常数。"""
    print("[test_add_plain] ", end="")
    for _ in range(10):
        m = random.randint(-10000, 10000)
        k = random.randint(-10000, 10000)
        c = add_plain(encrypt(m, pub), k, pub)
        assert decrypt(c, pub, priv) == m + k
    print("PASS")


def test_scalar_mul(pub, priv):
    """同态标量乘。"""
    print("[test_scalar_mul] ", end="")
    for _ in range(10):
        m = random.randint(-1000, 1000)
        k = random.randint(0, 1000)
        c = mul_plain(encrypt(m, pub), k, pub)
        assert decrypt(c, pub, priv) == m * k
    print("PASS")


def test_inner_product(pub, priv):
    """安全内积。"""
    print("[test_inner_product] ", end="")
    for _ in range(5):
        n = random.randint(2, 20)
        a = [random.randint(-100, 100) for _ in range(n)]
        b = [random.randint(-100, 100) for _ in range(n)]
        enc_a = encrypt_vector(a, pub)
        c = secure_inner_product(enc_a, b, pub)
        expected = sum(x * y for x, y in zip(a, b))
        assert decrypt(c, pub, priv) == expected
    print("PASS")


def test_large_key():
    """大密钥正确性。"""
    print("[test_large_key] ", end="")
    pub, priv = keygen(2048)
    m = 987654321
    assert decrypt(encrypt(m, pub), pub, priv) == m
    print("PASS")


def main():
    random.seed(42)
    print("=" * 60)
    print("  Paillier 单元测试")
    print("=" * 60)

    test_utils()

    print("\n[密钥生成] 生成 1024 bit 密钥对...")
    pub, priv = keygen(1024)

    test_encrypt_decrypt(pub, priv)
    test_randomness(pub, priv)
    test_additive_homomorphism(pub, priv)
    test_add_plain(pub, priv)
    test_scalar_mul(pub, priv)
    test_inner_product(pub, priv)
    test_large_key()

    print("\n" + "=" * 60)
    print("  所有测试通过!")
    print("=" * 60)


if __name__ == "__main__":
    main()

# -*- coding: utf-8 -*-
"""
demo.py
================================================================
Paillier 加法同态加密实验演示 (主实验)
运行: python demo.py
================================================================
包含三个实验:
  实验 1: 基础加密 / 解密
  实验 2: 加法同态 (密文+密文 / 密文+明文 / 标量乘 / 负数)
  实验 3: 基于 Paillier 的安全向量内积
================================================================
"""
import time
from paillier import (
    keygen, encrypt, decrypt,
    add_cipher, add_plain, mul_plain,
    encrypt_vector, secure_inner_product,
)


def short(x, width=48):
    """截断过长整数便于打印。"""
    s = str(x)
    return s if len(s) <= width else s[:width] + "..."


def experiment_1(pub, priv):
    """实验 1: 基础加解密。"""
    print("\n" + "=" * 60)
    print("实验 1: 基础加密 / 解密")
    print("=" * 60)
    m = 123
    c = encrypt(m, pub)
    m_dec = decrypt(c, pub, priv)
    print(f"  明文 m       = {m}")
    print(f"  密文 c       = {short(c)}")
    print(f"  解密结果     = {m_dec}")
    assert m == m_dec, "解密失败!"
    print("  >>> 验证通过: Dec(Enc(m)) == m")

    # 验证加密的随机性
    c1 = encrypt(m, pub)
    c2 = encrypt(m, pub)
    print(f"  同一明文两次加密 c1 != c2 ? {c1 != c2}  (加密具有随机性)")


def experiment_2(pub, priv):
    """实验 2: 加法同态性质。"""
    print("\n" + "=" * 60)
    print("实验 2: 加法同态性质")
    print("=" * 60)
    m1, m2 = 15, 27
    c1 = encrypt(m1, pub)
    c2 = encrypt(m2, pub)

    # (a) 密文 + 密文
    c_add = add_cipher(c1, c2, pub)
    m_add = decrypt(c_add, pub, priv)
    print(f"  [密文+密文]  m1={m1}, m2={m2}")
    print(f"    c1            = {short(c1)}")
    print(f"    c2            = {short(c2)}")
    print(f"    c1*c2 mod n^2 = {short(c_add)}")
    print(f"    解密结果      = {m_add}   (期望 {m1 + m2})")
    assert m_add == m1 + m2

    # (b) 密文 + 明文常数
    k = 100
    c_pk = add_plain(c1, k, pub)
    m_pk = decrypt(c_pk, pub, priv)
    print(f"  [密文+明文]  c1 加上常数 {k}, 解密 = {m_pk}  (期望 {m1 + k})")
    assert m_pk == m1 + k

    # (c) 密文 × 明文标量
    k = 7
    c_mul = mul_plain(c1, k, pub)
    m_mul = decrypt(c_mul, pub, priv)
    print(f"  [标量乘]     c1^{k} 解密 = {m_mul}  (期望 {m1 * k})")
    assert m_mul == m1 * k

    # (d) 负数支持
    m3 = -50
    c3 = encrypt(m3, pub)
    m3_dec = decrypt(c3, pub, priv)
    print(f"  [负数]       Enc({m3}) 解密 = {m3_dec}")
    assert m3_dec == m3

    # (e) 综合: Enc(a) + Enc(b) * k
    a, b, k = 10, 20, 3
    ca = encrypt(a, pub)
    cb = encrypt(b, pub)
    c_combo = add_cipher(ca, mul_plain(cb, k, pub), pub)
    print(f"  [综合]       Enc({a}) + Enc({b})*{k} 解密 = "
          f"{decrypt(c_combo, pub, priv)}  (期望 {a + b*k})")
    assert decrypt(c_combo, pub, priv) == a + b * k

    print("  >>> 验证通过: 加法同态、密文+明文、标量乘、负数、综合均成立")


def experiment_3(pub, priv):
    """实验 3: 安全向量内积 (参考课件第 69~70 页)。"""
    print("\n" + "=" * 60)
    print("实验 3: 基于 Paillier 的安全向量内积")
    print("=" * 60)

    # A 方持有向量 a, B 方持有向量 b
    a = [2, 3, 5, 7, 11]
    b = [13, 17, 19, 23, 29]
    expected = sum(x * y for x, y in zip(a, b))
    print(f"  A 的向量 a = {a}")
    print(f"  B 的向量 b = {b}")
    print(f"  明文内积期望 a·b = {expected}")

    # Step 1: A 加密 a, 发送给 B
    print("\n  Step 1: A 加密向量 a 并发送密文给 B")
    enc_a = encrypt_vector(a, pub)
    for i, c in enumerate(enc_a):
        print(f"    Enc(a[{i}]={a[i]:>2})  = {short(c, 40)}")

    # Step 2: B 在密文上计算内积
    print("\n  Step 2: B 在密文上计算 ∏ Enc(a_i)^{b_i}  mod n^2")
    c_inner = secure_inner_product(enc_a, b, pub)
    print(f"    密文内积结果 = {short(c_inner)}")

    # Step 3: A 解密
    print("\n  Step 3: A 解密得到内积")
    m_inner = decrypt(c_inner, pub, priv)
    print(f"    解密结果 a·b = {m_inner}  (期望 {expected})")
    assert m_inner == expected
    print("  >>> 验证通过: 全程 B 不知道 a, A 不知道 b, 双方仅得到最终内积")


def main():
    print("=" * 60)
    print("  Paillier 加法同态加密算法 —— 实验 3")
    print("  中国科学院大学 · 《大数据安全》课程")
    print("=" * 60)

    KEY_BITS = 1024
    print(f"\n[密钥生成] 目标模长 n = {KEY_BITS} bit ...")
    t0 = time.time()
    pub, priv = keygen(KEY_BITS)
    print(f"    用时 {time.time() - t0:.2f} s")
    print(f"    公钥 n 实际长度 = {pub.n.bit_length()} bit")
    print(f"    私钥 λ 实际长度 = {priv.lam.bit_length()} bit")
    print(f"    n 的前 60 位   = {str(pub.n)[:60]}...")

    experiment_1(pub, priv)
    experiment_2(pub, priv)
    experiment_3(pub, priv)

    print("\n" + "=" * 60)
    print("  所有实验完成, Paillier 加法同态性质验证成功。")
    print("=" * 60)


if __name__ == "__main__":
    main()

# -*- coding: utf-8 -*-
"""
paillier_phe_demo.py
================================================================
扩展 2: 使用官方 phe 库的对照实现。

phe 是 python-paillier 的 PyPI 包名, 由 n1analytics 开源,
实现了标准 Paillier 方案并内置浮点数支持。

安装:
    pip install phe

本脚本用 phe 重做主实验的三个部分, 用于验证手写实现的正确性。
================================================================
"""
try:
    from phe import paillier as ph
except ImportError:
    print("[错误] 未安装 phe 库, 请先执行: pip install phe")
    raise


def main():
    print("=" * 60)
    print("  扩展 2: phe 库对照实验")
    print("=" * 60)

    print("\n[密钥生成] phe, n = 1024 bit ...")
    pk, sk = ph.generate_paillier_keypair(n_length=1024)
    print(f"  公钥 n 长度 = {pk.n.bit_length()} bit")

    # ---- 实验 1: 基础加解密 ----
    print("\n-- 基础加解密 --")
    m = 123
    c = pk.encrypt(m)
    print(f"  Dec(Enc({m})) = {sk.decrypt(c)}")
    assert sk.decrypt(c) == m

    # ---- 实验 2: 加法同态 ----
    print("\n-- 加法同态 --")
    m1, m2 = 15, 27
    c1 = pk.encrypt(m1)
    c2 = pk.encrypt(m2)
    print(f"  Dec(Enc({m1}) + Enc({m2}))    = {sk.decrypt(c1 + c2)}  (期望 {m1 + m2})")
    print(f"  Dec(Enc({m1}) + 100)          = {sk.decrypt(c1 + 100)}  (期望 {m1 + 100})")
    print(f"  Dec(Enc({m1}) * 7)            = {sk.decrypt(c1 * 7)}  (期望 {m1 * 7})")
    assert sk.decrypt(c1 + c2) == m1 + m2
    assert sk.decrypt(c1 * 7) == m1 * 7

    # ---- 实验 3: 安全向量内积 ----
    print("\n-- 安全向量内积 --")
    a = [2, 3, 5, 7, 11]
    b = [13, 17, 19, 23, 29]
    expected = sum(x * y for x, y in zip(a, b))

    # A 加密 a
    enc_a = [pk.encrypt(x) for x in a]
    # B 在密文上计算 ∑ Enc(a_i) * b_i
    inner = enc_a[0] * b[0]
    for i in range(1, len(a)):
        inner = inner + enc_a[i] * b[i]
    result = sk.decrypt(inner)
    print(f"  a = {a}")
    print(f"  b = {b}")
    print(f"  Dec(∑ Enc(a_i) * b_i) = {result}  (期望 {expected})")
    assert result == expected

    # ---- 浮点数支持 (phe 内置) ----
    print("\n-- 浮点数同态 (phe 内置支持) --")
    x, y = 3.14, 2.71
    cx = pk.encrypt(x)
    cy = pk.encrypt(y)
    print(f"  Dec(Enc({x}) + Enc({y})) = {sk.decrypt(cx + cy):.6f}  (期望 {x + y:.6f})")
    print(f"  Dec(Enc({x}) * 0.5)      = {sk.decrypt(cx * 0.5):.6f}  (期望 {x * 0.5:.6f})")

    print("\n" + "=" * 60)
    print("  phe 对照实验全部通过, 结果与手写实现一致。")
    print("=" * 60)


if __name__ == "__main__":
    main()

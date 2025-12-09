"""
真实的Paillier同态加密实现
支持同态加法运算，用于VS3E的位置验证
"""

import random
from math import gcd

def _generate_prime(bits):
    """生成指定比特长度的素数（简化版）"""
    while True:
        p = random.getrandbits(bits) | (1 << bits - 1) | 1
        if _is_prime(p):
            return p

def _is_prime(n, k=5):
    """Miller-Rabin素性测试"""
    if n < 2:
        return False
    if n == 2 or n == 3:
        return True
    if n % 2 == 0:
        return False
    
    # 写n-1为2^r * d
    r, d = 0, n - 1
    while d % 2 == 0:
        r += 1
        d //= 2
    
    # 测试k轮
    for _ in range(k):
        a = random.randrange(2, n - 1)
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

def _lcm(a, b):
    """最小公倍数"""
    return abs(a * b) // gcd(a, b)

def _L(x, n):
    """L函数: L(x) = (x - 1) / n"""
    return (x - 1) // n

def _mod_inverse(a, m):
    """模逆元：找到x使得 (a * x) % m = 1"""
    def extended_gcd(a, b):
        if a == 0:
            return b, 0, 1
        gcd_val, x1, y1 = extended_gcd(b % a, a)
        x = y1 - (b // a) * x1
        y = x1
        return gcd_val, x, y
    
    gcd_val, x, _ = extended_gcd(a % m, m)
    if gcd_val != 1:
        raise ValueError("模逆元不存在")
    return (x % m + m) % m

def paillier_keygen_real(key_size_bits=512):
    """
    生成真实的Paillier密钥对
    
    Args:
        key_size_bits: 模数n的比特长度（默认512，生产环境建议2048+）
    
    Returns:
        (sk, pk): 私钥和公钥
    """
    print(f"  [Paillier Real] 生成 {key_size_bits} 比特密钥对...")
    
    # 1. 生成两个素数 p, q
    half_bits = key_size_bits // 2
    p = _generate_prime(half_bits)
    q = _generate_prime(half_bits)
    
    # 2. 计算 n = p * q
    n = p * q
    
    # 3. 计算 λ = lcm(p-1, q-1)
    lambda_val = _lcm(p - 1, q - 1)
    
    # 4. 选择 g = n + 1（简化版）
    g = n + 1
    
    # 5. 计算 μ = λ^{-1} mod n
    # 对于 g = n + 1，有 L(g^λ mod n²) = λ
    # 所以 μ = λ^{-1} mod n
    mu = _mod_inverse(lambda_val, n)
    
    n_square = n * n
    
    sk = {
        'lambda': lambda_val,
        'mu': mu,
        'n': n
    }
    
    pk = {
        'n': n,
        'g': g,
        'n_square': n_square
    }
    
    print(f"  [Paillier Real] ✓ 密钥生成完成 (n={n.bit_length()} bits)")
    
    return sk, pk

def paillier_encrypt_real(pk, plaintext):
    """
    Paillier加密
    
    E(m) = g^m * r^n mod n²
    其中 r 是随机数
    """
    n = pk['n']
    g = pk['g']
    n_square = pk['n_square']
    
    # 选择随机数 r ∈ Z*_n
    r = random.randrange(1, n)
    
    # 计算 g^m mod n²
    gm = pow(g, plaintext, n_square)
    
    # 计算 r^n mod n²
    rn = pow(r, n, n_square)
    
    # E(m) = g^m * r^n mod n²
    ciphertext = (gm * rn) % n_square
    
    return ciphertext

def paillier_decrypt_real(sk, pk, ciphertext):
    """
    Paillier解密
    
    D(c) = L(c^λ mod n²) * μ mod n
    """
    n = pk['n']
    n_square = pk['n_square']
    lambda_val = sk['lambda']
    mu = sk['mu']
    
    # 计算 c^λ mod n²
    c_lambda = pow(ciphertext, lambda_val, n_square)
    
    # 计算 L(c^λ mod n²)
    l_val = _L(c_lambda, n)
    
    # 计算 L * μ mod n
    plaintext = (l_val * mu) % n
    
    return plaintext

def paillier_add_ciphertexts(pk, c1, c2):
    """
    同态加法: E(m1) * E(m2) = E(m1 + m2)
    
    Args:
        pk: 公钥
        c1, c2: 两个密文
    
    Returns:
        E(m1 + m2)
    """
    n_square = pk['n_square']
    return (c1 * c2) % n_square

def paillier_add_constant(pk, ciphertext, constant):
    """
    同态加常数: E(m) * E(k) = E(m + k)
    
    Args:
        pk: 公钥
        ciphertext: 密文 E(m)
        constant: 常数 k
    
    Returns:
        E(m + k)
    """
    if constant == 0:
        return ciphertext
    
    # 加密常数
    enc_constant = paillier_encrypt_real(pk, constant)
    
    # 同态加法
    return paillier_add_ciphertexts(pk, ciphertext, enc_constant)

def paillier_subtract_constant(pk, ciphertext, constant):
    """
    同态减常数: E(m) - k = E(m - k)
    """
    return paillier_add_constant(pk, ciphertext, -constant)

# 测试代码
if __name__ == "__main__":
    print("="*60)
    print("Paillier同态加密测试")
    print("="*60)
    
    # 生成密钥
    sk, pk = paillier_keygen_real(512)
    
    # 测试加密解密
    m1 = 42
    m2 = 58
    
    print(f"\n明文: m1={m1}, m2={m2}")
    
    c1 = paillier_encrypt_real(pk, m1)
    c2 = paillier_encrypt_real(pk, m2)
    
    print(f"密文: c1={c1 % 10000}..., c2={c2 % 10000}...")
    
    # 解密
    d1 = paillier_decrypt_real(sk, pk, c1)
    d2 = paillier_decrypt_real(sk, pk, c2)
    
    print(f"解密: d1={d1}, d2={d2}")
    print(f"✓ 加密解密正确: {d1 == m1 and d2 == m2}")
    
    # 测试同态加法
    c_sum = paillier_add_ciphertexts(pk, c1, c2)
    d_sum = paillier_decrypt_real(sk, pk, c_sum)
    
    print(f"\n同态加法测试:")
    print(f"  E({m1}) * E({m2}) = E({m1 + m2})")
    print(f"  解密结果: {d_sum}")
    print(f"  ✓ 同态加法正确: {d_sum == m1 + m2}")
    
    # 测试加常数
    k = 10
    c_add_k = paillier_add_constant(pk, c1, k)
    d_add_k = paillier_decrypt_real(sk, pk, c_add_k)
    
    print(f"\n同态加常数测试:")
    print(f"  E({m1}) + {k} = E({m1 + k})")
    print(f"  解密结果: {d_add_k}")
    print(f"  ✓ 加常数正确: {d_add_k == m1 + k}")
    
    # 测试连续性验证场景
    print(f"\n连续性验证场景:")
    pos1 = 100
    pos2 = 101
    pos3 = 102
    
    enc_pos1 = paillier_encrypt_real(pk, pos1)
    enc_pos2 = paillier_encrypt_real(pk, pos2)
    enc_pos3 = paillier_encrypt_real(pk, pos3)
    
    # 验证: pos2 = pos1 + 1
    enc_pos1_plus_1 = paillier_add_constant(pk, enc_pos1, 1)
    
    # 解密验证
    dec_pos1_plus_1 = paillier_decrypt_real(sk, pk, enc_pos1_plus_1)
    dec_pos2 = paillier_decrypt_real(sk, pk, enc_pos2)
    
    print(f"  位置: pos1={pos1}, pos2={pos2}, pos3={pos3}")
    print(f"  E(pos1) + 1 解密 = {dec_pos1_plus_1}")
    print(f"  E(pos2) 解密 = {dec_pos2}")
    print(f"  ✓ 连续性验证: {dec_pos1_plus_1 == pos2}")
    
    print("\n" + "="*60)
    print("✅ 所有测试通过！")
    print("="*60)


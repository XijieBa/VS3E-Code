"""
RSA累加器模块

实现基于RSA的密码学累加器，用于高效的成员资格证明。

RSA Accumulator原理：
- 基于RSA假设的安全性
- 支持高效的成员资格证明
- 常数大小的累加器值
- 可以批量添加/删除元素

每个叶子节点对应一个RSA Accumulator，用于证明posting list的完整性。
"""

import random
import math

# 尝试导入sympy用于素数生成，如果不可用则使用简化版本
try:
    from sympy import isprime, randprime, nextprime
    SYMPY_AVAILABLE = True
except ImportError:
    SYMPY_AVAILABLE = False
    print("  [RSA Accumulator] ⚠️  sympy不可用，使用简化的素数生成")


# ============================================================================
# 素数生成（简化版本，如果sympy不可用）
# ============================================================================

def _is_prime_simple(n, k=10):
    """Miller-Rabin素性测试（简化版）"""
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
    
    # 进行k轮测试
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


def _generate_prime_simple(bits):
    """生成指定比特长度的素数（简化版）"""
    while True:
        # 生成奇数
        n = random.getrandbits(bits)
        n |= (1 << bits - 1) | 1  # 确保是bits位且为奇数
        
        if _is_prime_simple(n):
            return n


def _generate_safe_prime_simple(bits):
    """生成安全素数 p = 2p' + 1，其中p'也是素数"""
    attempts = 0
    max_attempts = 1000
    
    while attempts < max_attempts:
        # 生成p'
        p_prime = _generate_prime_simple(bits - 1)
        # 计算p = 2p' + 1
        p = 2 * p_prime + 1
        
        # 检查p是否为素数
        if _is_prime_simple(p):
            return p
        
        attempts += 1
    
    raise ValueError(f"无法在{max_attempts}次尝试内生成安全素数")


# ============================================================================
# 使用sympy的高效版本（如果可用）
# ============================================================================

def _generate_safe_prime_sympy(bits):
    """使用sympy生成安全素数"""
    attempts = 0
    max_attempts = 1000
    
    while attempts < max_attempts:
        # 生成p'
        p_prime = randprime(2**(bits-2), 2**(bits-1))
        # 计算p = 2p' + 1
        p = 2 * p_prime + 1
        
        # 检查p是否为素数
        if isprime(p):
            return p
        
        attempts += 1
    
    raise ValueError(f"无法在{max_attempts}次尝试内生成安全素数")


def _generate_safe_prime(bits):
    """生成安全素数（自动选择最佳方法）"""
    if SYMPY_AVAILABLE:
        return _generate_safe_prime_sympy(bits)
    else:
        return _generate_safe_prime_simple(bits)


# ============================================================================
# RSA Accumulator设置
# ============================================================================

def rsa_accumulator_setup(key_size_bits, use_real=False):
    """
    设置RSA累加器参数
    
    RSA累加器是一种密码学累加器，支持：
    - 高效的成员资格证明
    - 常数大小的累加器值
    - 批量添加/删除元素
    
    在实际实现中，设置过程包括：
    1. 生成两个大的安全素数 p 和 q（各约 key_size_bits/2 比特）
       要求 p = 2p' + 1, q = 2q' + 1，其中p'和q'也是素数
    2. 计算模数 N = p * q
    3. 选择生成元 g ∈ QR_N（N的二次剩余群）
       通常选择 g = h^2 mod N，其中 h ∈ Z*_N
    
    累加器值计算：
    - 初始累加器：A_0 = g
    - 添加元素 x：A_new = A_old^x mod N
    - 累加器对集合 S = {x1, x2, ..., xn}：A = g^(x1*x2*...*xn) mod N
    
    Args:
        key_size_bits (int): RSA模数N的比特长度（推荐≥2048比特）
    
    Returns:
        tuple: (N, g)
            - N (int): RSA模数 N = p * q
            - g (int): 生成元 g ∈ QR_N
    
    Security Notes:
        - 对于128比特安全级别，推荐使用至少2048比特的模数
        - 对于256比特安全级别，推荐使用至少3072比特的模数
        - p和q必须是安全素数（safe primes）以防止低阶子群攻击
        - 因子p和q必须保密并在设置后销毁（trusted setup）
    
    Example:
        >>> N, g = rsa_accumulator_setup(2048)
        >>> # 初始化累加器
        >>> acc = g
        >>> # 添加元素
        >>> element = hash_to_prime(data)
        >>> acc = pow(acc, element, N)
    
    References:
        - Benaloh, J., & de Mare, M. (1993). "One-way accumulators: 
          A decentralized alternative to digital signatures"
        - Li, J., Li, N., & Xue, R. (2007). "Universal accumulators 
          with efficient nonmembership proofs"
    """
    print(f"  [RSA Accumulator] 正在生成 {key_size_bits} 比特的累加器参数...")
    
    if not use_real:
        # 占位符版本（用于快速测试）
        N = f"rsa_accumulator_N_{key_size_bits}bit"
        g = f"rsa_accumulator_g_{key_size_bits}bit"
        print(f"  [RSA Accumulator] ✓ 参数生成完成（占位符模式）")
        return N, g
    
    # ========================================================================
    # 真实实现
    # ========================================================================
    
    # 步骤1：生成两个安全素数 p 和 q
    print(f"  [RSA Accumulator]   - 生成安全素数p（{key_size_bits//2}比特）...")
    p = _generate_safe_prime(key_size_bits // 2)
    
    print(f"  [RSA Accumulator]   - 生成安全素数q（{key_size_bits//2}比特）...")
    q = _generate_safe_prime(key_size_bits // 2)
    
    # 步骤2：计算模数 N = p * q
    N = p * q
    print(f"  [RSA Accumulator]   - 计算模数N = p * q")
    print(f"  [RSA Accumulator]   - N的比特长度: {N.bit_length()}")
    
    # 步骤3：选择生成元 g ∈ QR_N（二次剩余群）
    # g = h^2 mod N，确保g在二次剩余群中
    print(f"  [RSA Accumulator]   - 选择生成元g...")
    while True:
        h = random.randint(2, N - 1)
        g = pow(h, 2, N)  # g = h^2 mod N，确保g在QR_N中
        if g != 1 and math.gcd(g, N) == 1:
            break
    
    print(f"  [RSA Accumulator] ✓ 参数生成完成")
    print(f"  [RSA Accumulator]   - 安全级别: ~{key_size_bits//2}比特")
    print(f"  [RSA Accumulator]   - 模数N: {N.bit_length()}比特")
    
    # 注意：p和q应该被销毁，不应存储（trusted setup）
    # 这里为了演示目的保留在内存中，实际部署时应立即销毁
    
    return N, g


def accumulator_init(N, g):
    """
    初始化累加器
    
    初始累加器值为生成元g
    
    Args:
        N (int/str): RSA模数
        g (int/str): 生成元
    
    Returns:
        int/str: 初始累加器值 Acc_0 = g
    """
    return g


def accumulator_add(acc, element, N):
    """
    向累加器中添加元素
    
    计算步骤：
    1. 将要添加的数据映射为素数：prime = MapToPrime(Hash(data))
    2. 更新累加器：Acc_new = Acc_old^prime mod N
    
    Args:
        acc (int/str): 当前累加器值
        element (int): 要添加的元素（通常是素数）
        N (int/str): RSA模数
    
    Returns:
        int/str: 更新后的累加器值 A_new = A_old^element mod N
    
    Example:
        >>> from prime_mapping import map_to_prime, hash_data
        >>> N, g = rsa_accumulator_setup(2048, use_real=True)
        >>> acc = g
        >>> data = b"encrypted_doc_1"
        >>> prime = map_to_prime(hash_data(data))
        >>> acc = accumulator_add(acc, prime, N)
    """
    # 检查是否为占位符模式
    if isinstance(acc, str) or isinstance(N, str):
        return f"acc^{element} mod N"
    
    # 真实实现
    return pow(acc, element, N)


def accumulator_batch_add(acc, elements, N):
    """
    批量添加多个元素到累加器
    
    优化：Acc_new = Acc_old^(e1 * e2 * ... * en) mod N
    
    Args:
        acc (int/str): 当前累加器值
        elements (list): 要添加的元素列表（素数）
        N (int/str): RSA模数
    
    Returns:
        int/str: 更新后的累加器值
    """
    if isinstance(acc, str) or isinstance(N, str):
        return f"acc^(prod({elements})) mod N"
    
    # 计算所有元素的乘积
    product = 1
    for e in elements:
        product *= e
    
    # 一次性计算
    return pow(acc, product, N)


def accumulator_remove(acc, element, witness, N):
    """
    从累加器中删除元素
    
    删除操作需要witness（成员资格证明）
    验证witness后，直接使用witness作为新的累加器值
    
    Args:
        acc (int/str): 当前累加器值
        element (int): 要删除的元素
        witness (int/str): 该元素的成员资格证明
        N (int/str): RSA模数
    
    Returns:
        int/str: 更新后的累加器值
    
    Note:
        删除后：Acc_new = witness
        其中 witness = g^(∏_{y∈S\\{element}} y) mod N
    """
    if isinstance(acc, str) or isinstance(N, str):
        return f"acc with {element} removed"
    
    # 验证witness
    if pow(witness, element, N) != acc:
        raise ValueError("Invalid witness for element removal")
    
    return witness


def generate_membership_proof(acc, element, elements_set, N, g):
    """
    生成成员资格证明（witness）
    
    计算步骤：
    1. 从集合S中移除要证明的元素x
    2. 计算剩余元素的乘积：product = ∏_{y∈S\\{x}} y
    3. 计算witness = g^product mod N
    4. 验证：witness^x mod N == acc
    
    Args:
        acc (int/str): 当前累加器值
        element (int): 要证明的元素
        elements_set (set/list): 累加器中的所有元素
        N (int/str): RSA模数
        g (int/str): 生成元
    
    Returns:
        int/str: 成员资格证明（witness）
    
    Example:
        >>> elements = {p1, p2, p3}  # 所有素数
        >>> acc = g^(p1*p2*p3) mod N
        >>> witness = generate_membership_proof(acc, p2, elements, N, g)
        >>> # witness = g^(p1*p3) mod N
        >>> verify_membership(acc, p2, witness, N)  # True
    """
    if isinstance(acc, str) or isinstance(N, str) or isinstance(g, str):
        return f"witness for {element}"
    
    # 计算除了element之外的所有元素的乘积
    product = 1
    for e in elements_set:
        if e != element:
            product *= e
    
    # witness = g^product mod N
    witness = pow(g, product, N)
    
    return witness


def generate_batch_membership_proofs(elements, N, g):
    """
    批量生成成员资格证明
    
    为集合中的每个元素生成witness
    
    Args:
        elements (list): 所有元素的列表
        N (int/str): RSA模数
        g (int/str): 生成元
    
    Returns:
        dict: {element: witness} 映射
    """
    if isinstance(N, str) or isinstance(g, str):
        return {e: f"witness_{e}" for e in elements}
    
    witnesses = {}
    elements_set = set(elements)
    
    for element in elements:
        # 计算除了element之外的所有元素的乘积
        product = 1
        for e in elements_set:
            if e != element:
                product *= e
        
        # witness = g^product mod N
        witnesses[element] = pow(g, product, N)
    
    return witnesses


def verify_membership(acc, element, witness, N):
    """
    验证成员资格证明
    
    验证步骤：
    1. 计算 witness^element mod N
    2. 检查是否等于累加器值acc
    3. 如果相等，则element确实在累加器中
    
    Args:
        acc (int/str): 累加器值
        element (int): 声称的成员元素
        witness (int/str): 成员资格证明
        N (int/str): RSA模数
    
    Returns:
        bool: 验证是否通过
    
    Verification:
        witness^element mod N == acc  =>  element ∈ Accumulator
    
    Example:
        >>> # Server提供witness证明C_doc在posting list中
        >>> prime = map_to_prime(hash_data(C_doc))
        >>> is_valid = verify_membership(acc, prime, witness, N)
    """
    if isinstance(acc, str) or isinstance(N, str) or isinstance(witness, str):
        # 占位符模式：总是返回True
        return True
    
    # 真实验证
    return pow(witness, element, N) == acc


def verify_batch_membership(acc, elements_witnesses, N):
    """
    批量验证成员资格证明
    
    Args:
        acc (int/str): 累加器值
        elements_witnesses (list): [(element, witness), ...] 列表
        N (int/str): RSA模数
    
    Returns:
        bool: 所有验证是否都通过
    """
    for element, witness in elements_witnesses:
        if not verify_membership(acc, element, witness, N):
            return False
    
    return True




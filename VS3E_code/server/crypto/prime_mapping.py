"""
素数映射模块

将任意数据映射到素数，用于RSA累加器。
"""

import hashlib

# 尝试导入sympy用于素数生成
try:
    from sympy import isprime, nextprime
    SYMPY_AVAILABLE = True
except ImportError:
    SYMPY_AVAILABLE = False
    print("  [Prime Mapping] ⚠️  sympy不可用，使用简化的素数生成")


def map_to_prime(data_hash, bit_length=128, use_real=True):
    """
    将哈希值映射到素数
    
    RSA累加器需要将每个元素映射到一个素数。
    本函数通过确定性方法从哈希值生成素数。
    
    在实际实现中，应该：
    1. 从哈希值生成候选数
    2. 使用Miller-Rabin素性测试
    3. 如果不是素数，增加候选数并重试
    
    Args:
        data_hash (bytes/str): 数据的哈希值
        bit_length (int): 目标素数的比特长度
        use_real (bool): 是否使用真实实现（默认True）
    
    Returns:
        int/str: 映射到的素数
    
    Example:
        >>> c_doc = encrypt(...)
        >>> h = hash_data(c_doc)
        >>> prime = map_to_prime(h)
        >>> # 使用素数更新累加器
        >>> new_acc = pow(old_acc, prime, N)
    
    Security Notes:
        - 映射必须是确定性的（相同输入→相同素数）
        - 映射必须是单射的（不同输入→不同素数）
        - 素数大小应足够大以防止小因子攻击
    """
    
    if not use_real:
        # 占位符模式
        if isinstance(data_hash, bytes):
            hash_hex = data_hash.hex()
        else:
            hash_hex = str(data_hash)
        return f"prime_for_{hash_hex[:16]}"
    
    # ========================================================================
    # 真实实现
    # ========================================================================
    
    if not SYMPY_AVAILABLE:
        raise ImportError("需要sympy库来生成素数。请运行: pip install sympy")
    
    # 如果输入是字符串，转换为bytes
    if isinstance(data_hash, str):
        data_hash = data_hash.encode('utf-8')
    
    # 从哈希生成候选数
    # 使用SHA-256确保均匀分布
    h = hashlib.sha256(data_hash).digest()
    
    # 根据bit_length截取适当的字节数
    bytes_needed = (bit_length + 7) // 8
    if bytes_needed > len(h):
        # 如果需要的字节数超过哈希长度，使用多次哈希
        extended_hash = h
        while len(extended_hash) < bytes_needed:
            extended_hash += hashlib.sha256(extended_hash).digest()
        h = extended_hash
    
    # 从哈希值生成候选整数
    candidate = int.from_bytes(h[:bytes_needed], 'big')
    
    # 确保在正确的范围内
    max_value = (1 << bit_length) - 1
    min_value = 1 << (bit_length - 1)
    candidate = candidate % (max_value - min_value + 1) + min_value
    
    # 确保是奇数
    if candidate % 2 == 0:
        candidate += 1
    
    # 找到下一个素数
    if not isprime(candidate):
        candidate = nextprime(candidate)
        # 确保不超过bit_length
        if candidate.bit_length() > bit_length:
            # 如果超过，从最小值重新开始
            candidate = nextprime(min_value)
    
    return candidate


def hash_data(data):
    """
    对数据进行哈希
    
    Args:
        data: 要哈希的数据（可以是bytes、str或任何可序列化对象）
    
    Returns:
        bytes: SHA-256哈希值
    
    Example:
        >>> c_doc = encrypt_position(...)
        >>> h = hash_data(c_doc)
        >>> prime = map_to_prime(h)
    """
    if isinstance(data, bytes):
        data_bytes = data
    elif isinstance(data, str):
        data_bytes = data.encode('utf-8')
    else:
        # 对其他类型使用字符串表示
        data_bytes = str(data).encode('utf-8')
    
    return hashlib.sha256(data_bytes).digest()


def batch_map_to_primes(data_list, bit_length=128, use_real=True):
    """
    批量映射数据到素数
    
    Args:
        data_list (list): 要映射的数据列表
        bit_length (int): 素数的比特长度
        use_real (bool): 是否使用真实实现（默认True）
    
    Returns:
        list: 素数列表
    
    Example:
        >>> docs = [encrypt(...) for _ in range(100)]
        >>> hashes = [hash_data(d) for d in docs]
        >>> primes = batch_map_to_primes(hashes)
    """
    return [map_to_prime(hash_data(data), bit_length, use_real) for data in data_list]




"""
密钥派生模块

基于HKDF（HMAC-based Key Derivation Function）的密钥派生实现。
符合RFC 5869标准。
"""

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def derive_keys(k_master, kappa, salt_extract=None):
    """
    使用HKDF从主密钥派生多个子密钥
    
    实现HKDF的Extract-then-Expand模式：
    1. Extract阶段：从主密钥提取伪随机密钥（PRK）
    2. Expand阶段：从PRK扩展生成多个独立的子密钥
    
    密钥派生采用域分离技术，使用不同的info参数确保各子密钥独立。
    
    Args:
        k_master (bytes): 主密钥 K_master
        kappa (int): 安全参数（比特），决定派生密钥的长度
        salt_extract (bytes, optional): Extract阶段使用的盐值。
                                       如果为None，则使用默认全零盐值。
    
    Returns:
        tuple: (k_prf, k_root)
            - k_prf (bytes): PRF密钥，用于标签承诺，长度为 κ/8 字节
            - k_root (bytes): 根密钥，用于根承诺加密，长度为 κ/8 字节
    
    Raises:
        ValueError: 如果kappa不是8的倍数
    
    Example:
        >>> k_master = os.urandom(32)  # 256比特主密钥
        >>> k_prf, k_root = derive_keys(k_master, 128)
        >>> len(k_prf), len(k_root)
        (16, 16)
    
    Technical Details:
        - 使用SHA-256作为底层哈希函数
        - Extract阶段输出32字节的PRK
        - Expand阶段使用不同的info参数实现域分离：
          * "prf" → K_prf
          * "root" → K_root
    """
    if kappa % 8 != 0:
        raise ValueError(f"安全参数kappa必须是8的倍数，当前值: {kappa}")
    
    key_length_bytes = kappa // 8
    
    # ========================================================================
    # Extract阶段：提取伪随机密钥
    # PRK ← HKDF-Extract(salt_extract, K_master)
    # ========================================================================
    hkdf_extract = HKDF(
        algorithm=hashes.SHA256(),
        length=32,  # PRK输出长度固定为32字节（SHA-256的输出长度）
        salt=salt_extract,
        info=None,
    )
    prk = hkdf_extract.derive(k_master)
    
    # ========================================================================
    # Expand阶段：生成 K_prf（用于标签承诺的PRF密钥）
    # K_prf ← HKDF-Expand(PRK, "prf", L=κ)
    # ========================================================================
    hkdf_expand_prf = HKDF(
        algorithm=hashes.SHA256(),
        length=key_length_bytes,
        salt=None,  # Expand阶段不使用盐
        info=b"prf",  # 域分离标识符：用于PRF密钥
    )
    k_prf = hkdf_expand_prf.derive(prk)
    
    # ========================================================================
    # Expand阶段：生成 K_root（用于根承诺加密的密钥）
    # K_root ← HKDF-Expand(PRK, "root", L=κ)
    # ========================================================================
    hkdf_expand_root = HKDF(
        algorithm=hashes.SHA256(),
        length=key_length_bytes,
        salt=None,
        info=b"root",  # 域分离标识符：用于根加密密钥
    )
    k_root = hkdf_expand_root.derive(prk)
    
    return k_prf, k_root




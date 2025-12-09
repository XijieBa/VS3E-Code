"""
VS3E 初始化协议实现

该模块实现了可验证对称可搜索加密（VS3E）系统的初始化协议。

协议概述：
1. 数据所有者（Owner, O）生成密钥材料和参数
2. 初始化空的可验证数据结构（Verkle树）
3. 使用对称加密保护根承诺
4. 将公共参数分发给云服务器（Server, S）

协议参与方：
- O (Owner): 数据所有者，存储私有参数 P1
- S (Server): 云服务器，存储公共参数 P2

私有参数 P1 = (K_master, K_prf, sk_HE, root)
公共参数 P2 = (pk_HE, N, g, VTP, root)
"""

import os

import sys
from pathlib import Path

# 添加路径
sys.path.insert(0, str(Path(__file__).parent))
sys.path.insert(0, str(Path(__file__).parent.parent.parent / 'server'))

# Data Owner导入（本地模块）
from key_derivation import derive_keys

# Server端模块（假设通过API调用，这里保留导入以支持本地测试）
from crypto.paillier import paillier_keygen
from crypto.rsa_accumulator import rsa_accumulator_setup
from verkle import verkle_tree_setup


def vsse_initialization(kappa=128):
    """
    实现VS3E初始化协议（Algorithm: Initialization）
    
    该协议建立数据所有者和云服务器之间的安全基础设施。
    
    协议步骤：
    1. 生成随机IV和主密钥
    2. 使用HKDF派生子密钥
    3. 生成Paillier同态加密密钥对
    4. 设置RSA累加器参数
    5. 设置Verkle树参数并初始化空树
    6. 使用AES-GCM加密空树的根承诺
    7. 数据所有者存储私有参数P1
    8. 云服务器存储公共参数P2
    
    Args:
        kappa (int): 安全参数（比特），默认128比特
                    推荐值：128/192/256
    
    Returns:
        tuple: (owner_params, server_params, verkle_tree)
            - owner_params (dict): 数据所有者的私有参数P1，包含：
                * K_master: 主密钥（2κ比特）
                * K_prf: PRF密钥（κ比特）
                * sk_HE: Paillier私钥
                * root: Verkle树根承诺（公开，不加密）
            - server_params (dict): 云服务器的公共参数P2，包含：
                * pk_HE: Paillier公钥
                * N: RSA累加器模数
                * g: RSA累加器生成元
                * VTP: Verkle树参数
                * root: Verkle树根承诺（公开）
            - verkle_tree (VerkleTree): Verkle树实例（仅用于演示）
    
    Security Parameter Guidelines:
        κ = 128: 主密钥256比特，子密钥128比特，Paillier/RSA模数≥2048比特
        κ = 192: 主密钥384比特，子密钥192比特，Paillier/RSA模数≥3072比特
        κ = 256: 主密钥512比特，子密钥256比特，Paillier/RSA模数≥4096比特
    
    Raises:
        ValueError: 如果安全参数kappa无效
    
    Example:
        >>> # 使用128比特安全级别初始化
        >>> owner, server, vt = vsse_initialization(kappa=128)
        >>> 
        >>> # 访问数据所有者参数
        >>> master_key = owner['K_master']
        >>> encrypted_root = owner['C_root_0']
        >>> 
        >>> # 访问服务器公共参数
        >>> paillier_pk = server['pk_HE']
        >>> verkle_params = server['VTP']
    """
    
    print("=" * 70)
    print("VS3E 初始化协议")
    print("=" * 70)
    print(f"安全参数 κ = {kappa} 比特\n")
    
    if kappa not in [128, 192, 256]:
        print(f"⚠️  警告: 非标准安全参数 κ = {kappa}")
        print(f"   推荐使用: 128, 192, 或 256 比特\n")
    
    # ========================================================================
    # 第1步：生成主密钥
    # K_master ←$ {0,1}^{2κ}
    # ========================================================================
    print("【步骤1】生成主密钥")
    
    # 生成2κ比特的主密钥
    master_key_bytes = (2 * kappa) // 8
    K_master = os.urandom(master_key_bytes)
    print(f"  ✓ 生成主密钥 K_master（{2*kappa}比特 = {master_key_bytes}字节）")
    
    # ========================================================================
    # 第2步：使用HKDF派生子密钥
    # PRK ← HKDF-Extract(salt_extract, K_master)
    # K_prf ← HKDF-Expand(PRK, "prf", L=κ)
    # ========================================================================
    print("\n【步骤2】派生PRF密钥")
    
    # 只派生 K_prf，不再需要 K_root
    K_prf, _ = derive_keys(K_master, kappa)
    print(f"  ✓ 派生PRF密钥 K_prf（{kappa}比特 = {len(K_prf)}字节）")
    
    # ========================================================================
    # 第3步：生成Paillier同态加密密钥对
    # (sk_HE, pk_HE) ← Paillier.KeyGen(1^{2κ})
    # ========================================================================
    print("\n【步骤3】生成Paillier同态加密密钥对")
    
    # 使用2κ×10作为Paillier模数的比特长度
    # 例如：κ=128时，使用2560比特模数
    paillier_modulus_bits = 2 * kappa * 10
    sk_HE, pk_HE = paillier_keygen(paillier_modulus_bits)
    print(f"  ✓ Paillier密钥对生成完成（{paillier_modulus_bits}比特模数）")
    
    # ========================================================================
    # 第4步：设置RSA累加器参数
    # (N, g) ← RSAAccumulator.Setup(1^{2κ})
    # ========================================================================
    print("\n【步骤4】设置RSA累加器")
    
    # 使用2κ×10作为RSA模数的比特长度
    rsa_modulus_bits = 2 * kappa * 10
    N, g = rsa_accumulator_setup(rsa_modulus_bits)
    print(f"  ✓ RSA累加器参数生成完成（{rsa_modulus_bits}比特模数）")
    
    # ========================================================================
    # 第5步：设置Verkle树参数并初始化空树
    # (VTP, VT, root_0) ← VerkleTree.Setup(1^κ)
    # ========================================================================
    print("\n【步骤5】设置Verkle树并初始化空树")
    
    VTP, VT, root_0 = verkle_tree_setup(kappa)
    print(f"  ✓ Verkle树设置完成")
    print(f"  ✓ 空树根承诺 root_0: {root_0.hex()}")
    
    # ========================================================================
    # 第6步：数据所有者存储私有参数
    # O stores P1 = (K_master, K_prf, sk_HE, root)
    # ========================================================================
    print("\n【步骤6】数据所有者存储私有参数P1")
    
    owner_params = {
        "K_master": K_master,
        "K_prf": K_prf,
        "sk_HE": sk_HE,
        "root": root_0  # root现在是公开的，不再加密
    }
    
    print("  ✓ 私有参数P1已准备：")
    print(f"    - K_master: {len(K_master)}字节")
    print(f"    - K_prf: {len(K_prf)}字节")
    print(f"    - sk_HE: Paillier私钥")
    print(f"    - root: {root_0.hex()[:32]}... (公开)")
    
    # ========================================================================
    # 第7步：云服务器存储公共参数
    # S stores P2 = (pk_HE, N, g, VTP, root)
    # ========================================================================
    print("\n【步骤7】云服务器存储公共参数P2")
    
    server_params = {
        "pk_HE": pk_HE,
        "N": N,
        "g": g,
        "VTP": VTP,
        "root": root_0  # root也存储在服务器端
    }
    
    print("  ✓ 公共参数P2已准备：")
    print(f"    - pk_HE: Paillier公钥")
    print(f"    - N: RSA累加器模数")
    print(f"    - g: RSA累加器生成元")
    print(f"    - VTP: Verkle树参数")
    print(f"    - root: {root_0.hex()[:32]}... (公开)")
    print("  ✓ （模拟）公共参数已发送给服务器")
    
    # ========================================================================
    # 初始化完成
    # ========================================================================
    print("\n" + "=" * 70)
    print("✅ VS3E初始化协议完成")
    print("=" * 70)
    
    return owner_params, server_params, VT


def display_initialization_result(owner_params, server_params):
    """
    显示初始化结果的摘要信息
    
    Args:
        owner_params (dict): 数据所有者参数P1
        server_params (dict): 服务器参数P2
    """
    print("\n")
    print("╔" + "=" * 68 + "╗")
    print("║" + " " * 22 + "初始化结果摘要" + " " * 22 + "║")
    print("╚" + "=" * 68 + "╝")
    
    print("\n【数据所有者 (Owner) 存储的私有参数 P1】")
    print("─" * 70)
    print(f"  K_master    : {len(owner_params['K_master'])}字节 "
          f"(主密钥)")
    print(f"  K_prf       : {len(owner_params['K_prf'])}字节 "
          f"(PRF密钥)")
    print(f"  sk_HE       : {owner_params['sk_HE']} "
          f"(Paillier私钥)")
    print(f"  root        : {owner_params['root'].hex()[:32]}... "
          f"(Verkle树根承诺，公开)")
    
    print("\n【云服务器 (Server) 存储的公共参数 P2】")
    print("─" * 70)
    print(f"  pk_HE       : {server_params['pk_HE']}")
    print(f"  N           : {server_params['N']}")
    print(f"  g           : {server_params['g']}")
    print(f"  root        : {server_params['root'].hex()[:32]}... "
          f"(Verkle树根承诺，公开)")
    print(f"  VTP         : Verkle树参数")
    print(f"    ├─ 曲线          : {server_params['VTP']['curve']}")
    print(f"    ├─ 安全级别      : {server_params['VTP']['security_level']}比特")
    print(f"    ├─ 分支因子      : {server_params['VTP']['branch_factor']}")
    print(f"    └─ 最大深度      : {server_params['VTP']['max_depth']}")
    
    print("\n" + "─" * 70)
    print("⚠️  安全提醒：")
    print("  • P1包含敏感密钥，必须安全存储（建议使用HSM）")
    print("  • 不要在日志或网络中传输P1")
    print("  • P2可以公开分发给服务器")
    print("  • 定期备份P1并考虑密钥轮换机制")
    print("─" * 70)


def main():
    """
    主函数：演示VS3E初始化协议
    """
    # 执行初始化协议
    owner_params, server_params, verkle_tree = vsse_initialization(kappa=128)
    
    # 显示初始化结果
    display_initialization_result(owner_params, server_params)
    
    # 演示：验证根承诺一致性
    print("\n【验证】根承诺一致性")
    print("─" * 70)
    owner_root = owner_params['root']
    server_root = server_params['root']
    tree_root = verkle_tree.get_root()
    
    print(f"  Owner存储的root : {owner_root.hex()[:32]}...")
    print(f"  Server存储的root: {server_root.hex()[:32]}...")
    print(f"  Verkle树的root  : {tree_root.hex()[:32]}...")
    
    if owner_root == server_root == tree_root:
        print(f"  ✓ 三方root一致")
    else:
        print(f"  ✗ root不一致，请检查实现")
    print("─" * 70)


# 别名函数（为了兼容性）
def initialize_vs3e(kappa=256):
    """initialize_vs3e 是 vsse_initialization 的别名"""
    return vsse_initialization(kappa)


if __name__ == "__main__":
    main()

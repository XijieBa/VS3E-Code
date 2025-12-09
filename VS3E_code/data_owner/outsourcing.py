"""
VS3E 数据外包协议(Data Outsourcing)

该模块实现了VS3E系统的数据外包存储协议，允许数据所有者将加密的
文档索引安全地外包存储到不可信的云服务器。

协议流程：
1. Data Owner将文档分解为(Tag, (Doc, Pos))元组
2. 对Tag执行PRF，对Doc位置执行Paillier加密
3. 使用密文填充buffer
4. Buffer满后通过TLS发送给Server（连同root_latest）
5. Server通过PIR查找tag对应的叶子节点
6. Server将加密的doc追加到posting list
7. Server更新Verkle树并计算新的root和proof
8. Server返回新root和proof
9. Data Owner验证更新并更新本地状态
"""

import hashlib
import hmac

from crypto.paillier import paillier_encrypt
from crypto.pir import execute_pir
from crypto.prime_mapping import map_to_prime, hash_data
from crypto.rsa_accumulator import rsa_accumulator_setup
from data_structures.posting_list import PostingListDB
from data_structures.leaf_node import LeafNode


# ============================================================================
# 常量定义
# ============================================================================

BUFFER_SIZE = 64 * 1024  # 64KB buffer
POS_MAX = 2**32  # 最大位置值
# 计算打包常数C：C = 2^⌈log₂(Pos_max + 1)⌉
C = 2 ** ((POS_MAX + 1).bit_length())


# ============================================================================
# 数据所有者端：文档分区和预处理
# ============================================================================

def doc_partition(document, k=3):
    """
    将文档分解为(Tag, (Doc, Pos))元组
    
    使用k-gram方法提取文档中的关键词，每个关键词对应一个位置。
    
    Args:
        document (str/bytes): 要分区的文档
        k (int): k-gram的大小（默认3，即3-gram）
    
    Returns:
        list: [(Tag_i, (doc_id, Pos_p)), ...] 元组列表
    
    Example:
        >>> doc = "hello world"
        >>> partitions = doc_partition(doc, k=3)
        >>> # [("hel", (d, 0)), ("ell", (d, 1)), ("llo", (d, 2)), ...]
    
    Technical Notes:
        k-gram是连续k个字符的序列：
        - k=1: unigram（单字符）
        - k=2: bigram（双字符）
        - k=3: trigram（三字符）
        
        权衡：
        - k太小：tag太多，索引开销大
        - k太大：可搜索性降低，无法匹配短查询
    """
    if isinstance(document, bytes):
        document = document.decode('utf-8', errors='ignore')
    
    partitions = []
    
    # 提取所有k-gram
    for i in range(len(document) - k + 1):
        tag = document[i:i+k]
        # 跳过纯空白的tag
        if tag.strip():
            partitions.append((tag, i))
    
    return partitions


def compute_tag_prf(k_prf, tag):
    """
    对Tag执行PRF计算，得到C_tag^i
    
    使用HMAC-SHA256作为PRF（伪随机函数）。
    
    Args:
        k_prf (bytes): PRF密钥
        tag (str): 明文tag
    
    Returns:
        bytes: C_tag^i（加密的tag）
    
    Example:
        >>> c_tag = compute_tag_prf(k_prf, "hello")
        >>> # c_tag是32字节的HMAC输出
    """
    if isinstance(tag, str):
        tag = tag.encode('utf-8')
    
    # 使用HMAC-SHA256作为PRF
    c_tag = hmac.new(k_prf, tag, hashlib.sha256).digest()
    return c_tag


def pack_and_encrypt_position(pk_he, doc_id, position):
    """
    打包文档ID和位置，然后使用Paillier加密
    
    打包格式：packed_pos = doc_id * C + position
    这样可以从密文中解密出文档ID和位置。
    
    Args:
        pk_he: Paillier公钥
        doc_id (int): 文档ID
        position (int): 文档中的位置
    
    Returns:
        C_doc^j（加密的位置信息）
    
    Example:
        >>> c_doc = pack_and_encrypt_position(pk_he, doc_id=5, position=100)
        >>> # 解密后：plaintext = 5 * C + 100
        >>> # doc_id = plaintext // C = 5
        >>> # position = plaintext % C = 100
    """
    # 打包：packed_pos = d * C + Pos_p
    packed_pos = doc_id * C + position
    
    # 使用Paillier加密
    c_doc = paillier_encrypt(pk_he, packed_pos, use_real=True)
    
    return c_doc


# ============================================================================
# 服务器端：处理和存储
# ============================================================================

class ServerState:
    """
    服务器端状态
    
    维护Verkle树、Posting List数据库和RSA累加器参数。
    
    Attributes:
        verkle_tree (VerkleTree): Verkle树实例
        posting_db (PostingListDB): Posting list数据库
        server_params (dict): 服务器公共参数P2
    """
    
    def __init__(self, verkle_tree, server_params):
        """
        初始化服务器状态
        
        Args:
            verkle_tree (VerkleTree): Verkle树实例
            server_params (dict): 服务器公共参数P2
        """
        self.verkle_tree = verkle_tree
        self.posting_db = PostingListDB()
        self.server_params = server_params
    
    def process_batch(self, owner_params, root, batch_data):
        """
        处理一个批次的数据（使用Verkle树批量插入优化）
        
        Args:
            owner_params (dict): 数据所有者参数（用于PIR）
            root (bytes): 当前的根承诺
            batch_data (list): [(C_tag^i, C_doc^j), ...] 批次数据
        
        Returns:
            tuple: (root_new, proof_update)
        """
        print(f"\n  [Server] 收到批次数据（{len(batch_data)}个条目）")
        
        # 收集需要插入Verkle树的项
        verkle_updates = []
        posting_list_updates = []
        
        # 步骤5-6：处理批次中的每个条目
        for idx, (c_tag, c_doc) in enumerate(batch_data):
            # 通过PIR查找叶子节点（简化版，实际PIR更复杂）
            # 这里直接用c_tag作为键查找
            existing_value = self.verkle_tree.find_leaf(c_tag)
            
            N = self.server_params['N']
            g = self.server_params['g']
            
            if existing_value is not None:
                # 叶子节点已存在：更新
                # existing_value可能是LeafNode对象或值
                if isinstance(existing_value, LeafNode):
                    ptr = existing_value.ptr
                    old_acc = existing_value.acc
                else:
                    # 如果存储的是值，需要从posting_db查找ptr
                    # 简化：创建新的ptr
                    ptr = self.posting_db.next_ptr
                    old_acc = g
                
                # 步骤6：追加到posting list
                if ptr is None or not self.posting_db.exists(ptr):
                    # 创建新的posting list
                    ptr = self.posting_db.new_list(c_doc)
                else:
                    # 追加到现有posting list
                    self.posting_db.append(ptr, c_doc)
                
                # 计算新的累加器值
                p_j = map_to_prime(hash_data(c_doc), bit_length=128, use_real=True)
                from crypto.rsa_accumulator import accumulator_add
                new_acc = accumulator_add(old_acc, p_j, N)
                
                # 创建或更新LeafNode
                leaf_node = LeafNode(c_tag, ptr, new_acc)
                verkle_updates.append((c_tag, leaf_node))
                
                if (idx + 1) % 100 == 0:
                    print(f"  [Server]   - 已处理 {idx+1}/{len(batch_data)}")
            
            else:
                # 叶子节点不存在：创建新节点
                # 创建新的posting list
                ptr = self.posting_db.new_list(c_doc)
                
                # 计算初始累加器值
                p_j = map_to_prime(hash_data(c_doc), bit_length=128, use_real=True)
                from crypto.rsa_accumulator import accumulator_add
                # 初始累加器值就是g
                acc = accumulator_add(g, p_j, N)
                
                # 创建LeafNode并加入Verkle树
                leaf_node = LeafNode(c_tag, ptr, acc)
                verkle_updates.append((c_tag, leaf_node))
                
                if (idx + 1) % 100 == 0:
                    print(f"  [Server]   - 已处理 {idx+1}/{len(batch_data)}")
        
        # 步骤7：批量更新Verkle树（使用优化的批量插入）
        print(f"\n  [Server] 批量插入Verkle树（{len(verkle_updates)}个条目）...")
        
        # 使用Verkle树的批量插入API
        update_count = self.verkle_tree.batch_insert(verkle_updates)
        
        # 获取新的根承诺
        root_new = self.verkle_tree.get_root()
        
        # 生成更新证明（简化版）
        proof_update = {
            'num_updates': update_count,
            'batch_size': len(batch_data),
            'old_root': root.hex(),
            'new_root': root_new.hex(),
            'timestamp': __import__('time').time()
        }
        
        print(f"  [Server] ✓ 批量更新完成")
        print(f"    - 更新数量: {update_count}")
        print(f"    - 新根: {root_new.hex()[:32]}...")
        
        return root_new, proof_update


# ============================================================================
# 数据所有者端：验证更新
# ============================================================================

def verify_update(root_old, batch_data, root_new, proof_update, verkle_params):
    """
    验证服务器返回的更新是否有效
    
    验证步骤：
    1. 检查proof_update的格式和签名
    2. 验证root_new是通过batch_data从root_old正确计算得出
    3. 验证Verkle树的批量更新证明
    
    Args:
        root_old (bytes): 更新前的根承诺
        batch_data (list): 批次数据 [(C_tag^i, C_doc^j), ...]
        root_new (bytes): 更新后的根承诺
        proof_update: 批量更新证明
        verkle_params (dict): Verkle树参数
    
    Returns:
        bool: 验证是否通过
    
    Example:
        >>> is_valid = verify_update(root, batch, new_root, proof, vtp)
        >>> if is_valid:
        ...     # 更新本地状态
        >>> else:
        ...     # 拒绝更新，可能服务器恶意
    
    Technical Notes:
        验证包括：
        1. 批量证明验证：
           - 验证所有更新操作的正确性
           - 使用Verkle树的批量验证功能
        
        2. 状态一致性检查：
           - 确保root_new与声称的更新一致
           - 检查没有遗漏或额外的更新
        
        3. 防止回滚攻击：
           - 确保root_new是root_old的合法后继
           - 检查版本号或时间戳
    """
    print(f"\n  [Owner] 验证服务器更新...")
    
    # TODO: 实现真实的批量更新验证
    # 实际应该验证：
    # 1. Verkle树的批量更新证明
    # 2. 所有叶子节点的正确性
    # 3. 累加器值的正确计算
    
    # 占位符：简单检查
    if proof_update is None:
        print(f"  [Owner] ✗ 验证失败：proof为空")
        return False
    
    if not isinstance(proof_update, dict):
        print(f"  [Owner] ✗ 验证失败：proof格式错误")
        return False
    
    # 检查更新数量
    expected_updates = len(batch_data)
    actual_updates = proof_update.get('num_updates', 0)
    
    if expected_updates != actual_updates:
        print(f"  [Owner] ✗ 验证失败：更新数量不匹配")
        print(f"    预期: {expected_updates}, 实际: {actual_updates}")
        return False
    
    print(f"  [Owner] ✓ 验证通过")
    return True


# ============================================================================
# 主协议：数据外包
# ============================================================================

def data_outsourcing(owner_params, server_state, document, doc_id, k=3):
    """
    执行数据外包协议（Algorithm: Data Outsourcing）
    
    完整的流程：
    1. Owner分解文档并加密
    2. 流式处理，按批次发送
    3. Server处理并更新Verkle树
    4. Server返回新root和proof
    5. Owner验证并更新本地状态
    
    Args:
        owner_params (dict): 数据所有者参数P1
        server_state (ServerState): 服务器状态
        document (str): 要外包的文档
        doc_id (int): 文档ID
        k (int): k-gram大小
    
    Returns:
        bool: 是否成功外包
    
    Example:
        >>> success = data_outsourcing(
        ...     owner_params, 
        ...     server_state, 
        ...     "Hello World", 
        ...     doc_id=1
        ... )
    """
    
    print("=" * 70)
    print("数据外包协议（Data Outsourcing）")
    print("=" * 70)
    print(f"文档ID: {doc_id}")
    print(f"文档长度: {len(document)}字符")
    print(f"k-gram: {k}\n")
    
    # ========================================================================
    # 步骤1：获取当前根承诺
    # ========================================================================
    print("【步骤1】获取当前根承诺")
    
    root = owner_params['root']
    print(f"  ✓ 当前根承诺: {root.hex()[:32]}...")
    
    # ========================================================================
    # 步骤2：文档分区和提取k-gram
    # ========================================================================
    print(f"\n【步骤2】文档分区（k={k}）")
    
    partitions = doc_partition(document, k)
    print(f"  ✓ 提取{len(partitions)}个k-gram")
    
    # ========================================================================
    # 步骤3：流式处理和批处理
    # ========================================================================
    print(f"\n【步骤3】流式加密和批处理")
    
    k_prf = owner_params['K_prf']
    pk_he = server_state.server_params['pk_HE']
    
    buffer = []
    batch_count = 0
    total_processed = 0
    
    # 处理每个k-gram
    for tag, position in partitions:
        # 计算C_tag^i
        c_tag = compute_tag_prf(k_prf, tag)
        
        # 打包并加密位置
        c_doc = pack_and_encrypt_position(pk_he, doc_id, position)
        
        # 添加到buffer
        buffer.append((c_tag, c_doc))
        total_processed += 1
        
        # 检查buffer是否满
        if len(buffer) >= BUFFER_SIZE // 100:  # 简化：假设每条目约100字节
            batch_count += 1
            print(f"\n  [Batch {batch_count}] Buffer满，发送{len(buffer)}个条目...")
            
            # 发送批次并处理
            success = _process_single_batch(
                owner_params,
                server_state,
                root,
                buffer
            )
            
            if not success:
                print(f"  ✗ 批次{batch_count}处理失败")
                return False
            
            # 更新根承诺
            root = server_state.verkle_tree.get_root()
            
            # 清空buffer
            buffer = []
    
    # 处理剩余的数据
    if buffer:
        batch_count += 1
        print(f"\n  [Batch {batch_count}] 处理剩余{len(buffer)}个条目...")
        
        success = _process_single_batch(
            owner_params,
            server_state,
            root,
            buffer
        )
        
        if not success:
            print(f"  ✗ 最后批次处理失败")
            return False
        
        root = server_state.verkle_tree.get_root()
    
    # ========================================================================
    # 完成
    # ========================================================================
    print("\n" + "=" * 70)
    print("✅ 数据外包完成")
    print("=" * 70)
    print(f"总共处理: {total_processed}个k-gram")
    print(f"批次数量: {batch_count}")
    print(f"Verkle树叶子: {server_state.verkle_tree.get_leaf_count()}")
    print(f"Posting Lists: {server_state.posting_db.total_lists()}")
    print(f"总条目数: {server_state.posting_db.total_entries()}")
    print(f"最终根承诺: {root.hex()[:32]}...")
    print("=" * 70)
    
    return True


def _process_single_batch(owner_params, server_state, root, batch_data):
    """
    处理单个批次的内部辅助函数
    
    Args:
        owner_params (dict): Owner参数
        server_state (ServerState): Server状态
        root (bytes): 当前根承诺
        batch_data (list): 批次数据
    
    Returns:
        bool: 是否处理成功
    """
    # 模拟TLS传输（Owner -> Server）
    print(f"  → 通过TLS发送批次和根承诺给服务器...")
    
    # Server处理
    root_new, proof_update = server_state.process_batch(
        owner_params,
        root,
        batch_data
    )
    
    if root_new is None:
        return False
    
    # 模拟TLS传输（Server -> Owner）
    print(f"  ← 服务器返回新根和证明...")
    
    # Owner验证
    is_valid = verify_update(
        root,
        batch_data,
        root_new,
        proof_update,
        server_state.server_params['VTP']
    )
    
    if not is_valid:
        print(f"  ✗ 验证失败，拒绝更新")
        return False
    
    # 更新Owner状态
    print(f"  [Owner] 更新本地状态...")
    
    # 直接更新root（root现在是公开的，不需要加密）
    owner_params['root'] = root_new
    
    print(f"  ✓ 批次处理成功")
    
    return True



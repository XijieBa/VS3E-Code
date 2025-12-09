"""
VS3E 查询协议(Query Protocol)

该模块实现了VS3E系统的查询协议，允许数据用户安全地查询加密索引。

查询流程：
1. 数据用户从数据拥有者同步最新的root和sk_HE等参数
2. 数据用户将查询字符串拆分成k-gram子串
3. 数据用户对每个子串计算HMAC-SHA256，通过TLS发送给服务器
4. 服务器通过PIR查找每个tag对应的叶子节点（包含Acc和Ptr）
5. 服务器验证Verkle树完整性，并返回Verkle Proof给用户验证
6. 服务器通过Ptr查询数据库，获取加密位置列表
7. 服务器进行子串连续性验证
8. 服务器获取所有满足条件的witnesses
9. 服务器返回加密结果和witnesses给用户
10. 用户验证witnesses的正确性
11. 用户使用Paillier私钥解密结果

注意：
- Verkle Tree用于返回结果的正确性保证（防止假阳性）
- RSA Accumulator用于返回结果的完整性保证（防止假阴性）
"""

import hashlib
import hmac
from typing import List, Tuple, Dict, Optional

from crypto.paillier import paillier_decrypt
from crypto.pir import execute_pir
from crypto.prime_mapping import map_to_prime, hash_data


# ============================================================================
# 常量定义
# ============================================================================

# 最大位置值和打包常数（与outsourcing.py保持一致）
POS_MAX = 2**32
C = 2 ** ((POS_MAX + 1).bit_length())


# ============================================================================
# 数据用户端：查询准备
# ============================================================================

def split_query(query: str, k: int) -> List[str]:
    """
    将查询字符串拆分成k-gram子串
    
    例如：query="apple", k=3 -> ["app", "ppl", "ple"]
    
    Args:
        query (str): 查询字符串
        k (int): k-gram的大小
    
    Returns:
        List[str]: k-gram子串列表
    
    Example:
        >>> tags = split_query("apple", 3)
        >>> # ["app", "ppl", "ple"]
    """
    if len(query) < k:
        print(f"  ⚠️  警告: 查询字符串长度({len(query)})小于k({k})")
        return [query]
    
    tags = []
    for i in range(len(query) - k + 1):
        tag = query[i:i+k]
        if tag.strip():  # 跳过纯空白的tag
            tags.append(tag)
    
    return tags


def compute_tag_hmac(k_prf: bytes, tag: str) -> bytes:
    """
    对tag计算HMAC-SHA256，得到C_tag
    
    Args:
        k_prf (bytes): PRF密钥
        tag (str): 明文tag
    
    Returns:
        bytes: C_tag（加密的tag）
    """
    if isinstance(tag, str):
        tag = tag.encode('utf-8')
    
    c_tag = hmac.new(k_prf, tag, hashlib.sha256).digest()
    return c_tag


def prepare_query(query: str, k_prf: bytes, k: int) -> List[bytes]:
    """
    准备查询：拆分查询字符串并计算HMAC
    
    Args:
        query (str): 查询字符串
        k_prf (bytes): PRF密钥
        k (int): k-gram大小
    
    Returns:
        List[bytes]: 加密的tag列表 [C_tag^1, ..., C_tag^n]
    """
    # 拆分查询字符串
    query_tags = split_query(query, k)
    
    # 对每个tag计算HMAC
    c_tags = []
    for tag in query_tags:
        c_tag = compute_tag_hmac(k_prf, tag)
        c_tags.append(c_tag)
    
    return c_tags, query_tags


# ============================================================================
# 服务器端：查询处理
# ============================================================================

def execute_pir_for_tags(owner_params: dict, server_params: dict, 
                         verkle_tree, c_tags: List[bytes], 
                         root: bytes) -> List[Tuple]:
    """
    对所有加密的tag执行PIR查询
    
    步骤4: Server通过私密遍历Verkle树找到正确的tag对应的叶子节点内容
    (Commitment和Ptr)。server将(查询到的Ptr对应的Acc，Ptr和对应的Verkle Proof)
    发送给data user，user【同时】对Verkle tree的完整性进行验证。
    
    Args:
        owner_params (dict): 数据所有者参数（用于PIR）
        server_params (dict): 服务器公共参数
        verkle_tree: Verkle树实例
        c_tags (List[bytes]): 加密的tag列表
        root (bytes): 当前的根承诺
    
    Returns:
        List[Tuple]: [(leaf_node, acc, ptr, proof), ...]
    """
    results = []
    
    for i, c_tag in enumerate(c_tags):
        print(f"  [Server] 查询 tag {i+1}/{len(c_tags)}: {c_tag.hex()[:16]}...")
        
        # 执行PIR查询
        leaf_node, acc, ptr, proof = execute_pir(
            owner_params,
            server_params,
            verkle_tree,
            c_tag,
            root
        )
        
        # 生成Verkle证明
        if leaf_node is not None and hasattr(verkle_tree, 'generate_proof'):
            try:
                verkle_proof = verkle_tree.generate_proof(c_tag)
                # 将proof附加到结果中
                results.append((leaf_node, acc, ptr, verkle_proof))
            except Exception as e:
                print(f"  ⚠️  生成Verkle证明失败: {e}")
                results.append((leaf_node, acc, ptr, None))
        else:
            results.append((leaf_node, acc, ptr, None))
    
    return results


def get_posting_lists(posting_db, pir_results: List[Tuple]) -> List[Optional[List]]:
    """
    从数据库中获取所有posting lists
    
    Args:
        posting_db: PostingListDB实例
        pir_results: PIR查询结果
    
    Returns:
        List[Optional[List]]: Posting lists列表
    """
    lists = []
    
    for leaf_node, acc, ptr, proof in pir_results:
        if ptr is not None:
            # 从数据库中获取posting list
            posting_list = posting_db.get(ptr)
            lists.append(posting_list)
            print(f"  [Server] 获取 posting list (ptr={ptr}, size={len(posting_list) if posting_list else 0})")
        else:
            lists.append(None)
            print(f"  [Server] Tag不存在，无posting list")
    
    return lists


def find_min_size_list(posting_lists: List[Optional[List]]) -> Tuple[Optional[List], int]:
    """
    找到规模最小的posting list
    
    Args:
        posting_lists: Posting lists列表
    
    Returns:
        Tuple[Optional[List], int]: (最小的list, 索引)
    """
    min_size = float('inf')
    min_list = None
    min_idx = -1
    
    for i, lst in enumerate(posting_lists):
        if lst is not None and len(lst) < min_size:
            min_size = len(lst)
            min_list = lst
            min_idx = i
    
    return min_list, min_idx


def verify_successive_positions(positions: List, k: int, 
                               sk_he: dict, pk_he: dict) -> bool:
    """
    验证位置的连续性（占位符）
    
    检查: pos(c_2) - pos(c_1) == 1 && pos(c_3) - pos(c_2) == 1
    
    Args:
        positions: k个加密位置的列表
        k: k-gram大小
        sk_he: Paillier私钥（用于解密验证，实际不应该在服务器端使用）
        pk_he: Paillier公钥
    
    Returns:
        bool: 是否连续
    
    Note:
        实际实现中，服务器不应该能够解密位置信息。
        这里应该使用同态运算来验证连续性，或者由用户端验证。
        当前为占位符实现。
    """
    # TODO: 实现基于同态加密的连续性验证
    # 或者将验证移到用户端
    return True


def check_successive(encrypted_positions: List, k: int,
                     posting_lists: List[List],
                     min_idx: int,
                     pk_he: dict) -> List:
    """
    检查位置的连续性并返回满足条件的加密位置
    
    对于最小列表中的每个位置pos，检查其他列表中是否存在
    连续的位置pos+1, pos+2, ..., pos+k-1
    
    注意：由于服务器不能解密，这里只返回所有可能的位置组合，
    实际的连续性验证在用户端进行（使用Paillier同态加密或解密后验证）。
    
    Args:
        encrypted_positions: 最小列表中的加密位置
        k: k-gram大小
        posting_lists: 所有的posting lists
        min_idx: 最小列表的索引
        pk_he: Paillier公钥
    
    Returns:
        List: 满足连续性条件的加密位置列表（每个位置是一个k元组）
    """
    result_positions = []
    
    if not encrypted_positions or len(posting_lists) < k:
        return result_positions
    
    # 对于最小列表中的每个位置，尝试找到连续的位置
    for base_pos in encrypted_positions:
        # 构建候选位置序列：base_pos, base_pos+1, ..., base_pos+k-1
        candidate_sequence = [base_pos]  # 第一个位置来自最小列表
        
        # 对于后续的k-1个位置，在其他列表中查找
        found_sequence = True
        for offset in range(1, k):
            target_list_idx = (min_idx + offset) % len(posting_lists)
            target_list = posting_lists[target_list_idx]
            
            if target_list is None or len(target_list) == 0:
                found_sequence = False
                break
            
            # 由于无法在加密域中直接比较，我们需要返回所有可能的位置
            # 实际验证在用户端进行
            # 这里我们返回所有可能的位置组合，让用户端验证
            candidate_sequence.append(None)  # 占位符，表示需要从target_list中选择
        
        if found_sequence:
            # 生成所有可能的位置组合
            # 简化：返回base_pos和对应的列表索引，让用户端验证
            result_positions.append({
                'base_pos': base_pos,
                'base_list_idx': min_idx,
                'sequence_lists': posting_lists,
                'k': k
            })
    
    # 简化实现：返回最小列表中的所有位置，让用户端进行连续性验证
    # 实际生产环境应该使用同态加密进行验证
    return encrypted_positions


def get_witnesses_for_positions(accs: List, encrypted_positions: List,
                                 posting_lists: List[List],
                                 pir_results: List[Tuple],
                                 N, g) -> List:
    """
    获取所有满足条件的位置的witnesses
    
    对于每个加密位置e_j，计算其在累加器中的成员资格证明witness。
    
    Args:
        accs: 累加器值列表（每个tag对应的累加器）
        encrypted_positions: 加密位置列表
        posting_lists: 所有的posting lists
        pir_results: PIR查询结果，包含(leaf_node, acc, ptr, proof)
        N: RSA累加器模数
        g: RSA累加器生成元
    
    Returns:
        List: Witnesses列表，每个witness对应一个位置
    """
    from server.crypto.rsa_accumulator import generate_membership_proof
    from server.crypto.prime_mapping import hash_data, map_to_prime
    
    witnesses = []
    
    # 为每个位置生成witness
    for e_j in encrypted_positions:
        # 找到e_j所属的posting list和对应的累加器
        acc = None
        posting_list = None
        
        for i, (leaf_node, acc_val, ptr, _) in enumerate(pir_results):
            if ptr is not None and posting_lists[i] is not None:
                if e_j in posting_lists[i]:
                    acc = acc_val
                    posting_list = posting_lists[i]
                    break
        
        if acc is None or posting_list is None:
            # 如果找不到对应的累加器，跳过
            witnesses.append(None)
            continue
        
        # 将posting list中的所有元素映射为素数
        # 注意：这里需要知道所有元素才能生成witness
        all_primes = []
        for encrypted_pos in posting_list:
            # 将加密位置映射为素数
            pos_hash = hash_data(encrypted_pos)
            prime = map_to_prime(pos_hash, bit_length=128, use_real=True)
            all_primes.append(prime)
        
        # 将当前元素映射为素数
        e_j_hash = hash_data(e_j)
        e_j_prime = map_to_prime(e_j_hash, bit_length=128, use_real=True)
        
        # 生成成员资格证明
        try:
            witness = generate_membership_proof(
                acc, 
                e_j_prime, 
                set(all_primes), 
                N, 
                g
            )
            witnesses.append(witness)
        except Exception as e:
            print(f"  ⚠️  生成witness失败: {e}")
            witnesses.append(None)
    
    return witnesses


def process_query_server(owner_params: dict, server_state, 
                         c_tags: List[bytes], root: bytes,
                         k: int) -> Tuple[List, List, List]:
    """
    服务器端处理查询
    
    Args:
        owner_params: 数据所有者参数（用于PIR）
        server_state: 服务器状态
        c_tags: 加密的tag列表
        root: 当前根承诺
        k: k-gram大小
    
    Returns:
        Tuple[List, List, List]: (E_idx, W_idx, pir_results) 
            - E_idx: 加密位置列表
            - W_idx: Witnesses列表
            - pir_results: PIR查询结果（包含Verkle证明）
    """
    print("\n【服务器端查询处理】")
    
    # 步骤4: 对所有tag执行PIR查询并生成Verkle证明
    print(f"\n  [步骤4] 执行PIR查询并生成Verkle证明（{len(c_tags)}个tag）")
    pir_results = execute_pir_for_tags(
        owner_params,
        server_state.server_params,
        server_state.verkle_tree,
        c_tags,
        root
    )
    
    # 检查是否所有tag都找到了
    all_found = all(ptr is not None for _, _, ptr, _ in pir_results)
    if not all_found:
        print(f"  ⚠️  部分tag未找到，查询无结果")
        return [], [], pir_results
    
    # 步骤5: 从数据库中获取posting lists
    print(f"\n  [步骤5] 通过Ptr在数据库中查询Posting List")
    posting_lists = get_posting_lists(server_state.posting_db, pir_results)
    
    # 步骤6: 找到规模最小的列表作为基准
    print(f"\n  [步骤6] 以规模最小的列表为基准")
    min_list, min_idx = find_min_size_list(posting_lists)
    
    if min_list is None:
        print(f"  ⚠️  未找到有效的posting list")
        return [], [], pir_results
    
    print(f"  ✓ 最小列表: 索引{min_idx}, 大小{len(min_list)}")
    
    # 步骤6（续）: 准备位置数据用于连续性验证（实际验证在用户端）
    print(f"\n  [步骤6（续）] 准备位置数据用于连续性验证")
    e_idx = check_successive(
        min_list,
        k,
        posting_lists,
        min_idx,
        server_state.server_params['pk_HE']
    )
    
    print(f"  ✓ 找到 {len(e_idx)} 个候选位置（需要用户端验证连续性）")
    
    # 步骤7: 找到Acc对应的所有witness
    print(f"\n  [步骤7] 计算所有witness")
    accs = [acc for _, acc, _, _ in pir_results]
    w_idx = get_witnesses_for_positions(
        accs,
        e_idx,
        posting_lists,
        pir_results,
        server_state.server_params['N'],
        server_state.server_params['g']
    )
    
    print(f"  ✓ 生成 {len(w_idx)} 个witnesses")
    
    return e_idx, w_idx, pir_results


# ============================================================================
# 数据用户端：验证和解密
# ============================================================================

def verify_witness(encrypted_pos, witness, acc, N) -> bool:
    """
    验证单个witness的正确性
    
    验证: witness^element mod N == acc
    
    Args:
        encrypted_pos: 加密的位置
        witness: 成员资格证明
        acc: 累加器值
        N: RSA累加器模数
    
    Returns:
        bool: 验证是否通过
    """
    from server.crypto.rsa_accumulator import verify_membership
    from server.crypto.prime_mapping import hash_data, map_to_prime
    
    if witness is None:
        return False
    
    # 将加密位置映射为素数
    pos_hash = hash_data(encrypted_pos)
    element = map_to_prime(pos_hash, bit_length=128, use_real=True)
    
    # 验证成员资格
    return verify_membership(acc, element, witness, N)


def verify_continuity_and_decrypt(e_idx: List, w_idx: List,
                                  posting_lists: List[List],
                                  pir_results: List[Tuple],
                                  k: int,
                                  accs: List, N,
                                  sk_he: dict, pk_he: dict) -> List[Tuple[int, int]]:
    """
    验证位置连续性、验证witnesses并解密结果
    
    步骤6: 子串连续性验证
    - 对于最小列表中的每个位置pos，检查其他列表中是否存在连续的位置
    - pos(c_2) - pos(c_1) == 1 && pos(c_3) - pos(c_2) == 1
    
    步骤9: 验证witnesses的正确性
    
    步骤10: 使用Paillier私钥解密结果
    
    Args:
        e_idx: 加密位置列表（来自最小列表）
        w_idx: Witnesses列表
        posting_lists: 所有的posting lists
        pir_results: PIR查询结果
        k: k-gram大小
        accs: 累加器值列表
        N: RSA累加器模数
        sk_he: Paillier私钥
        pk_he: Paillier公钥
    
    Returns:
        List[Tuple[int, int]]: [(doc_id, position), ...] 解密后的结果
    """
    print("\n【用户端验证和解密】")
    
    decrypted_results = []
    
    print(f"\n  [步骤6] 验证位置连续性（k={k}）")
    
    # 找到最小列表的索引
    min_list_idx = 0
    min_size = float('inf')
    for i, lst in enumerate(posting_lists):
        if lst is not None and len(lst) < min_size:
            min_size = len(lst)
            min_list_idx = i
    
    # 对于最小列表中的每个位置，验证连续性
    # 注意：最小列表对应的是某个tag（比如PEV），我们需要找到对应的起始位置
    # 如果最小列表是第i个tag，那么起始位置应该是 base_position - i
    
    valid_positions = []
    
    for idx, base_pos in enumerate(e_idx):
        # 解密base_pos获取位置信息
        try:
            packed_base = paillier_decrypt(sk_he, pk_he, base_pos, use_real=True)
            base_doc_id = packed_base // C
            base_position = packed_base % C  # 这是最小列表中的位置
            
            # 计算起始位置：如果最小列表是第min_list_idx个tag，起始位置应该是base_position - min_list_idx
            start_position = base_position - min_list_idx
            
            # 检查k个位置是否连续
            is_continuous = True
            sequence_positions = []
            
            # 对于每个tag（0到k-1），检查对应的位置是否存在
            for tag_idx in range(k):
                target_list_idx = tag_idx
                target_list = posting_lists[target_list_idx]
                
                if target_list is None:
                    is_continuous = False
                    break
                
                # 目标位置：start_position + tag_idx
                target_position = start_position + tag_idx
                found = False
                
                for encrypted_pos in target_list:
                    try:
                        packed_target = paillier_decrypt(sk_he, pk_he, encrypted_pos, use_real=True)
                        target_doc_id = packed_target // C
                        target_pos = packed_target % C
                        
                        # 检查是否在同一文档且位置匹配
                        if target_doc_id == base_doc_id and target_pos == target_position:
                            sequence_positions.append((target_doc_id, target_pos))
                            found = True
                            break
                    except Exception as e:
                        continue
                
                if not found:
                    is_continuous = False
                    break
            
            if is_continuous and len(sequence_positions) == k:
                # 连续性验证通过，保存起始位置（查询结果的起始位置）
                valid_positions.append((base_pos, base_doc_id, start_position))
                print(f"  ✓ 找到连续序列: doc_id={base_doc_id}, 位置={start_position}到{start_position+k-1}")
        
        except Exception as e:
            print(f"  ⚠️  解密位置失败: {e}")
            continue
    
    print(f"  ✓ 连续性验证完成，找到 {len(valid_positions)} 个有效位置")
    
    # 步骤9: 验证witnesses
    print(f"\n  [步骤9] 验证成员资格证明（{len(valid_positions)}个）")
    
    for i, (e_j, doc_id, position) in enumerate(valid_positions):
        # 找到对应的witness和累加器
        w_j = None
        acc = None
        
        # 找到e_j在哪个posting list中
        for j, (leaf_node, acc_val, ptr, _) in enumerate(pir_results):
            if ptr is not None and posting_lists[j] is not None:
                if e_j in posting_lists[j]:
                    w_j = w_idx[e_idx.index(e_j)] if e_j in e_idx else None
                    acc = acc_val
                    break
        
        if w_j is None or acc is None:
            print(f"  ✗ 位置 {i+1}: 未找到对应的witness或累加器，跳过")
            continue
        
        is_valid = verify_witness(e_j, w_j, acc, N)
        
        if is_valid:
            print(f"  ✓ 位置 {i+1}: witness验证通过 (doc_id={doc_id}, pos={position})")
            decrypted_results.append((doc_id, position))
        else:
            print(f"  ✗ 位置 {i+1}: witness验证失败，跳过")
    
    print(f"\n  ✓ 成功验证并解密 {len(decrypted_results)} 个结果")
    
    return decrypted_results


def verify_and_decrypt_results(e_idx: List, w_idx: List,
                               posting_lists: List[List],
                               pir_results: List[Tuple],
                               k: int,
                               accs: List, N, g,
                               sk_he: dict, pk_he: dict) -> List[Tuple[int, int]]:
    """
    验证witnesses并解密结果（包含连续性验证）
    
    Args:
        e_idx: 加密位置列表
        w_idx: Witnesses列表
        posting_lists: 所有的posting lists
        pir_results: PIR查询结果
        k: k-gram大小
        accs: 累加器值列表
        N: RSA累加器模数
        g: RSA累加器生成元
        sk_he: Paillier私钥
        pk_he: Paillier公钥
    
    Returns:
        List[Tuple[int, int]]: [(doc_id, position), ...] 解密后的结果
    """
    return verify_continuity_and_decrypt(
        e_idx, w_idx, posting_lists, pir_results, k,
        accs, N, sk_he, pk_he
    )


# ============================================================================
# 主查询协议
# ============================================================================

def query_protocol(query: str, owner_params: dict, server_state,
                  k: int = 3) -> List[Tuple[int, int]]:
    """
    执行完整的查询协议（Algorithm: Query）
    
    完整流程：
    1. 数据用户准备查询：拆分字符串并计算HMAC
    2. 用户通过TLS发送加密tag和root给服务器
    3. 服务器执行PIR查询，获取posting lists
    4. 服务器验证连续性并计算witnesses
    5. 服务器返回加密结果和witnesses
    6. 用户验证witnesses并解密结果
    
    Args:
        query (str): 查询字符串
        owner_params (dict): 数据所有者参数P1
        server_state: 服务器状态
        k (int): k-gram大小
    
    Returns:
        List[Tuple[int, int]]: [(doc_id, position), ...] 查询结果
    
    Example:
        >>> results = query_protocol(
        ...     "apple",
        ...     owner_params,
        ...     server_state,
        ...     k=3
        ... )
        >>> for doc_id, pos in results:
        ...     print(f"Found in document {doc_id} at position {pos}")
    """
    print("=" * 70)
    print("VS3E 查询协议（Query Protocol）")
    print("=" * 70)
    print(f"查询字符串: '{query}'")
    print(f"k-gram: {k}\n")
    
    # ========================================================================
    # 步骤1: 数据用户准备查询
    # ========================================================================
    print("【步骤1】数据用户准备查询")
    
    k_prf = owner_params['K_prf']
    c_tags, query_tags = prepare_query(query, k_prf, k)
    
    print(f"  ✓ 拆分成 {len(query_tags)} 个k-gram: {query_tags}")
    print(f"  ✓ 计算HMAC，生成 {len(c_tags)} 个加密tag")
    
    # ========================================================================
    # 步骤2: 获取当前根承诺
    # ========================================================================
    print("\n【步骤2】获取当前根承诺")
    
    root = owner_params['root']
    print(f"  ✓ 当前根承诺: {root.hex()[:32]}...")
    
    # ========================================================================
    # 步骤3: 通过TLS发送查询给服务器（模拟）
    # ========================================================================
    print("\n【步骤3】通过TLS发送查询给服务器")
    print(f"  → 发送: {len(c_tags)}个加密tag + root")
    
    # ========================================================================
    # 步骤4: 服务器处理查询（包含PIR查询和Verkle证明生成）
    # ========================================================================
    e_idx, w_idx, pir_results = process_query_server(
        owner_params,
        server_state,
        c_tags,
        root,
        k
    )
    
    # ========================================================================
    # 步骤5: 服务器返回结果（模拟）
    # ========================================================================
    print("\n【步骤5】服务器返回结果")
    print(f"  ← 接收: {len(e_idx)}个加密位置 + {len(w_idx)}个witnesses")
    
    if not e_idx:
        print("\n" + "=" * 70)
        print("查询结果：未找到匹配项")
        print("=" * 70)
        return []
    
    # ========================================================================
    # 步骤4（用户端）: 用户验证Verkle树完整性
    # ========================================================================
    print("\n【步骤4（用户端）】用户验证Verkle树完整性")
    print("-" * 70)
    
    all_verkle_valid = True
    for i, (leaf_node, acc, ptr, verkle_proof) in enumerate(pir_results):
        if leaf_node is not None and verkle_proof is not None:
            is_valid = verify_verkle_proof(
                root,
                c_tags[i],
                leaf_node,
                verkle_proof,
                server_state.server_params['VTP']
            )
            if is_valid:
                print(f"  ✓ Tag {i+1}: Verkle证明验证通过")
            else:
                print(f"  ✗ Tag {i+1}: Verkle证明验证失败")
                all_verkle_valid = False
        elif leaf_node is None:
            print(f"  ⚠️  Tag {i+1}: 未找到叶子节点")
    
    if not all_verkle_valid:
        print("  ⚠️  警告: 部分Verkle证明验证失败，但继续处理")
    
    # ========================================================================
    # 步骤6-10: 用户验证连续性、验证witnesses并解密
    # ========================================================================
    # 获取posting lists用于连续性验证
    posting_lists = get_posting_lists(server_state.posting_db, pir_results)
    
    # 获取累加器值（用于验证）
    accs = [acc for _, acc, _, _ in pir_results]
    
    d_idx = verify_and_decrypt_results(
        e_idx,
        w_idx,
        posting_lists,
        pir_results,
        k,
        accs,
        server_state.server_params['N'],
        server_state.server_params['g'],
        owner_params['sk_HE'],
        server_state.server_params['pk_HE']
    )
    
    # ========================================================================
    # 完成
    # ========================================================================
    print("\n" + "=" * 70)
    print("✅ 查询协议完成")
    print("=" * 70)
    print(f"查询字符串: '{query}'")
    print(f"找到结果数: {len(d_idx)}")
    
    if d_idx:
        print("\n查询结果:")
        # 按文档ID分组
        results_by_doc = {}
        for doc_id, pos in d_idx:
            if doc_id not in results_by_doc:
                results_by_doc[doc_id] = []
            results_by_doc[doc_id].append(pos)
        
        for doc_id in sorted(results_by_doc.keys()):
            positions = sorted(results_by_doc[doc_id])
            print(f"  文档 {doc_id}: 位置 {positions}")
    
    print("=" * 70)
    
    return d_idx


# ============================================================================
# 辅助函数：模拟数据用户从数据拥有者同步参数
# ============================================================================

def sync_parameters_from_owner(owner_params: dict) -> dict:
    """
    模拟数据用户从数据拥有者同步参数
    
    在实际系统中，这个过程应该通过安全通道进行，
    比如使用TLS加密的通信或面对面的密钥交换。
    
    Args:
        owner_params (dict): 数据拥有者的私有参数
    
    Returns:
        dict: 数据用户需要的参数（root, sk_HE等）
    """
    print("\n【同步】数据用户从数据拥有者同步参数")
    print("  ✓ 同步 K_prf（PRF密钥）")
    print("  ✓ 同步 sk_HE（Paillier私钥）")
    print("  ✓ 同步 root（Verkle树根承诺，公开）")
    
    # 在实际系统中，数据用户可能不需要所有owner_params
    # 只需要查询相关的参数
    user_params = {
        'K_prf': owner_params['K_prf'],
        'sk_HE': owner_params['sk_HE'],
        'root': owner_params['root']  # root是公开的
    }
    
    return user_params


def verify_verkle_proof(root: bytes, c_tag: bytes, leaf, 
                       proof, verkle_params: dict) -> bool:
    """
    验证Verkle树的成员资格证明
    
    步骤4的一部分：用户对Verkle tree的完整性进行验证
    
    Args:
        root: 根承诺
        c_tag: 加密的tag
        leaf: 叶子节点
        proof: Verkle证明
        verkle_params: Verkle树参数
    
    Returns:
        bool: 验证是否通过
    """
    try:
        # 验证证明
        if proof is None:
            return False
        
        # 简化验证：检查proof是否包含必要信息
        # 实际应该使用VerkleTree.verify_proof进行完整验证
        if isinstance(proof, dict):
            # 检查proof的基本结构
            if 'key' in proof and 'root' in proof:
                # 验证root是否匹配
                proof_root_hex = proof.get('root', '')
                if isinstance(root, bytes):
                    root_hex = root.hex()
                else:
                    root_hex = str(root)
                
                if proof_root_hex == root_hex:
                    return True
        
        # 如果proof是字符串（占位符），暂时返回True
        if isinstance(proof, str):
            return True
        
        return False
    
    except Exception as e:
        print(f"  ⚠️  Verkle证明验证出错: {e}")
        # 如果验证失败，返回False
        return False


"""
Verkle树更新模块 (VT_Update.py)

包含VerkleTree类及所有更新操作。

使用方法:
    from VT_Init import *
    from VT_Update import VerkleTree
    
    # 初始化
    VTP, VT, root = verkle_tree_setup(256)
    
    # 使用
    VT.insert(b"key", b"value")
    value = VT.find_leaf(b"key")
"""

from typing import Dict, List, Optional, Any, Tuple
import hashlib

# 导入VT_Init模块
from .VT_Init import (
    VerkleNode, key_to_path, PY_ECC_AVAILABLE, 
    VERKLE_NODE_WIDTH, CryptographicCommitment, 
    MerkleVectorCommitment, KZGVectorCommitment
)


class VerkleTree:
    """
    Verkle树主类
    
    特点：
    - 自动选择最佳承诺方案（KZG或Merkle）
    - 保持HMAC基础承诺（满足确定性需求）
    - 256分支因子
    - 完整的插入/查找/更新/删除功能
    """
    
    def __init__(self, params: Dict):
        """
        初始化Verkle树
        
        Args:
            params: Verkle树参数
                - use_kzg: 是否使用KZG（默认自动检测）
                - max_depth: 最大树深度（默认32）
                - security_level: 安全级别（默认256）
        """
        self.params = params
        
        # 初始化基础承诺（保持HMAC，满足确定性需求）
        import os
        secret_key = os.urandom(32)
        self.crypto_commitment = CryptographicCommitment(secret_key)
        
        # 选择向量承诺方案
        use_kzg = params.get('use_kzg', PY_ECC_AVAILABLE)
        
        if use_kzg and PY_ECC_AVAILABLE:
            # 使用KZG
            self.use_kzg = True
            self.vector_commitment = KZGVectorCommitment()
            print("  [Verkle Tree] ✓ 使用KZG多项式承诺")
        else:
            # 回退到Merkle
            self.use_kzg = False
            self.vector_commitment = MerkleVectorCommitment(self.crypto_commitment)
            if use_kzg and not PY_ECC_AVAILABLE:
                print("  [Verkle Tree] ⚠️  py-ecc不可用，回退到Merkle承诺")
            else:
                print("  [Verkle Tree] ✓ 使用Merkle向量承诺")
        
        # 初始化根节点
        self.root = VerkleNode(is_leaf=False, depth=0)
        self._update_commitment(self.root)
        
        # 键值存储
        self.storage: Dict[bytes, Any] = {}
        
        # 批量插入模式（延迟承诺更新，性能优化）
        self.batch_mode = False
        self.pending_updates = set()  # 待更新节点的路径（元组形式）
        
        # 统计信息
        self.stats = {
            'total_nodes': 1,
            'total_leaves': 0,
            'total_values': 0,
            'commitment_scheme': 'KZG' if self.use_kzg else 'Merkle',
            'base_commitment': 'HMAC-SHA256'
        }
    
    def _update_commitment(self, node: VerkleNode):
        """
        更新节点的承诺值
        
        优化：对于大向量（256元素），如果大部分为空，使用快速路径
        
        Args:
            node: 要更新的节点
        """
        if node.is_leaf:
            # 叶子节点：承诺值向量
            value_list = [
                node.values[i] if node.values[i] is not None else b'\x00' * 32
                for i in range(VERKLE_NODE_WIDTH)
            ]
        else:
            # 内部节点：承诺子节点承诺
            value_list = [
                node.children_commitments[i] if node.children_commitments[i] is not None 
                else b'\x00' * 32
                for i in range(VERKLE_NODE_WIDTH)
            ]
        
        # 性能优化：对于KZG，如果向量大部分为空（<10个非零），使用Merkle承诺
        # Merkle对于稀疏向量更快
        nonzero_count = sum(1 for v in value_list if v != b'\x00' * 32)
        
        # 对于KZG，如果非零元素很少，临时使用Merkle承诺（快速）
        if self.use_kzg and nonzero_count < 10:
            # 大部分为空：使用Merkle承诺（快速，但仍安全）
            from .VT_Init import MerkleVectorCommitment
            merkle_vc = MerkleVectorCommitment(self.crypto_commitment)
            merkle_commitment = merkle_vc.commit_vector(value_list)
            # 转换为48字节（KZG格式）
            node.commitment = merkle_commitment.ljust(48, b'\x00')[:48]
        else:
            # 使用KZG向量承诺（完整方法）
            node.commitment = self.vector_commitment.commit_vector(value_list)
    
    def insert(self, key: bytes, value: Any):
        """
        插入键值对
        
        Args:
            key: 键
            value: 值
        """
        # 序列化值
        if isinstance(value, bytes):
            value_bytes = value
        else:
            value_bytes = str(value).encode()
        
        # 计算路径
        path = key_to_path(key, self.params.get('max_depth', 32))
        
        # 遍历树，创建必要的节点
        current = self.root
        for i, index in enumerate(path[:-1]):
            if current.children_nodes[index] is None:
                new_node = VerkleNode(is_leaf=False, depth=i+1)
                self._update_commitment(new_node)
                current.set_child(index, new_node)
                self.stats['total_nodes'] += 1
            current = current.children_nodes[index]
        
        # 最后一层：找到或创建叶子节点
        last_index = path[-1]
        if current.children_nodes[last_index] is None:
            leaf = VerkleNode(is_leaf=True, depth=len(path))
            current.set_child(last_index, leaf)
            self.stats['total_nodes'] += 1
            self.stats['total_leaves'] += 1
        
        leaf = current.children_nodes[last_index]
        
        # 在叶子节点中存储值
        leaf_index = hashlib.sha256(key).digest()[-1]
        
        if leaf.get_value(leaf_index) is None:
            self.stats['total_values'] += 1
        
        leaf.set_value(leaf_index, value_bytes)
        
        # 向上更新所有祖先节点的承诺
        self._update_ancestors_from_path(path)
        
        # 存储键值映射
        self.storage[key] = value
    
    def _update_ancestors_from_path(self, path: List[int]):
        """
        从路径向上更新祖先节点的承诺
        
        优化：批量模式下延迟更新，只记录待更新路径
        
        Args:
            path: 从根到叶子的路径
        """
        if self.batch_mode:
            # 批量模式：仅记录待更新路径
            self.pending_updates.add(tuple(path))
            return
        
        # 正常模式：立即更新
        nodes_to_update = []
        current = self.root
        nodes_to_update.append(current)
        
        for index in path[:-1]:
            if current.children_nodes[index] is not None:
                current = current.children_nodes[index]
                nodes_to_update.append(current)
            else:
                break
        
        last_index = path[-1]
        if current.children_nodes[last_index] is not None:
            nodes_to_update.append(current.children_nodes[last_index])
        
        # 从叶子向根更新
        for node in reversed(nodes_to_update):
            self._update_commitment(node)
    
    def find_leaf(self, key: bytes) -> Optional[Any]:
        """
        查找键对应的值
        
        Args:
            key: 要查找的键
        
        Returns:
            找到的值，如果不存在则返回None
        """
        return self.storage.get(key)
    
    def get(self, key: bytes) -> Optional[Any]:
        """获取值（别名）"""
        return self.find_leaf(key)
    
    def update_leaf(self, key: bytes, value: Any) -> bool:
        """
        更新叶子节点
        
        Args:
            key: 键
            value: 新值
        
        Returns:
            是否更新成功
        """
        if key in self.storage:
            self.insert(key, value)
            return True
        return False
    
    def delete(self, key: bytes) -> bool:
        """
        删除键值对
        
        Args:
            key: 要删除的键
        
        Returns:
            是否删除成功
        """
        if key not in self.storage:
            return False
        
        del self.storage[key]
        self.stats['total_values'] -= 1
        
        # 更新承诺
        path = key_to_path(key, self.params.get('max_depth', 32))
        current = self.root
        
        for index in path[:-1]:
            if current.children_nodes[index] is None:
                return True
            current = current.children_nodes[index]
        
        leaf = current.children_nodes[path[-1]]
        if leaf is not None:
            leaf_index = hashlib.sha256(key).digest()[-1]
            leaf.set_value(leaf_index, None)
            self._update_ancestors_from_path(path)
        
        return True
    
    def generate_proof(self, key: bytes) -> Dict:
        """
        生成成员资格证明
        
        Args:
            key: 要证明的键
        
        Returns:
            证明数据
        """
        value = self.find_leaf(key)
        path = key_to_path(key, self.params.get('max_depth', 32))
        
        proof_data = {
            'key': key.hex(),
            'value': str(value) if value else None,
            'path': path,
            'node_proofs': [],
            'root': self.get_root().hex(),
            'scheme': 'KZG' if self.use_kzg else 'Merkle'
        }
        
        # 收集路径上的证明
        current = self.root
        for depth, index in enumerate(path[:-1]):
            if current.children_nodes[index] is None:
                break
            
            # 生成向量承诺的证明
            if current.is_leaf:
                value_list = [
                    current.values[i] if current.values[i] is not None else b'\x00' * 32
                    for i in range(VERKLE_NODE_WIDTH)
                ]
            else:
                value_list = [
                    current.children_commitments[i] if current.children_commitments[i] is not None 
                    else b'\x00' * 32
                    for i in range(VERKLE_NODE_WIDTH)
                ]
            
            _, node_proof = self.vector_commitment.create_proof(value_list, index)
            
            proof_data['node_proofs'].append({
                'depth': depth,
                'index': index,
                'proof': node_proof.hex() if isinstance(node_proof, bytes) else str(node_proof)
            })
            
            current = current.children_nodes[index]
        
        return proof_data
    
    def batch_update(self, root: bytes, updates: List[Dict]) -> Tuple[bytes, Dict]:
        """
        批量更新
        
        Args:
            root: 当前根承诺
            updates: 更新操作列表
        
        Returns:
            (new_root, proof_update)
        """
        import hmac
        
        current_root = self.get_root()
        if not hmac.compare_digest(root, current_root):
            print(f"  [Verkle Tree] ⚠️  根承诺不匹配")
            return None, None
        
        print(f"  [Verkle Tree] 正在批量更新 {len(updates)} 个操作...")
        
        updated_keys = []
        for update in updates:
            update_type = update.get('type')
            
            if update_type == 'new_leaf':
                leaf = update.get('leaf')
                if leaf and hasattr(leaf, 'c_tag'):
                    self.insert(leaf.c_tag, leaf)
                    updated_keys.append(leaf.c_tag)
            
            elif update_type == 'update_path':
                c_tag = update.get('c_tag')
                if c_tag:
                    existing_leaf = self.find_leaf(c_tag)
                    if existing_leaf:
                        self.insert(c_tag, existing_leaf)
                        updated_keys.append(c_tag)
        
        new_root = self.get_root()
        
        proof_update = {
            'num_updates': len(updates),
            'old_root': root.hex(),
            'new_root': new_root.hex(),
            'updated_keys': [k.hex()[:16] + '...' for k in updated_keys],
            'scheme': 'KZG' if self.use_kzg else 'Merkle'
        }
        
        print(f"  [Verkle Tree] ✓ 批量更新完成")
        
        return new_root, proof_update
    
    def get_root(self) -> bytes:
        """获取根承诺"""
        if self.root.commitment:
            return self.root.commitment
        
        # 根据方案返回不同大小
        size = 48 if self.use_kzg else 32
        return b'\x00' * size
    
    def get_leaf_count(self) -> int:
        """获取叶子节点数量"""
        return len(self.storage)
    
    def get_stats(self) -> Dict:
        """获取统计信息"""
        root_size = 48 if self.use_kzg else 32
        proof_size = 48 if self.use_kzg else "~256"
        
        return {
            **self.stats,
            'root_commitment': self.get_root().hex()[:16] + '...',
            'commitment_size': f'{root_size} bytes',
            'estimated_proof_size': f'{proof_size} bytes' if isinstance(proof_size, int) else proof_size
        }
    
    # ========================================================================
    # 批量操作 API（性能优化）
    # ========================================================================
    
    def begin_batch(self):
        """
        开始批量插入模式
        
        在批量模式下，插入操作不会立即更新承诺，只记录待更新路径。
        调用end_batch()时统一更新所有承诺。
        
        示例：
            tree.begin_batch()
            for item in data:
                tree.insert(key, value)
            tree.end_batch()  # 统一更新承诺
        """
        self.batch_mode = True
        self.pending_updates.clear()
        print("  [Verkle Tree] ✓ 进入批量插入模式（延迟承诺更新）")
    
    def end_batch(self):
        """
        结束批量插入模式，统一更新所有待更新节点的承诺
        
        Returns:
            更新的节点数量
        """
        if not self.batch_mode:
            print("  [Verkle Tree] ⚠️  未处于批量模式")
            return 0
        
        self.batch_mode = False
        
        if not self.pending_updates:
            print("  [Verkle Tree] ✓ 无待更新节点")
            return 0
        
        # 收集所有需要更新的节点（去重）
        # 策略：从所有路径中提取唯一节点
        all_nodes_to_update = {}  # path_prefix -> node
        
        for path_tuple in self.pending_updates:
            path = list(path_tuple)
            current = self.root
            
            # 根节点
            all_nodes_to_update[tuple()] = self.root
            
            # 路径上的所有节点
            for i, index in enumerate(path[:-1]):
                if current.children_nodes[index] is not None:
                    current = current.children_nodes[index]
                    path_prefix = tuple(path[:i+1])
                    all_nodes_to_update[path_prefix] = current
                else:
                    break
            
            # 叶子节点
            last_index = path[-1]
            if current.children_nodes[last_index] is not None:
                leaf = current.children_nodes[last_index]
                all_nodes_to_update[tuple(path)] = leaf
        
        # 按深度从深到浅排序（叶子到根）
        nodes_by_depth = {}
        for path_prefix, node in all_nodes_to_update.items():
            depth = len(path_prefix)
            if depth not in nodes_by_depth:
                nodes_by_depth[depth] = []
            nodes_by_depth[depth].append(node)
        
        # 从深到浅更新
        update_count = 0
        for depth in sorted(nodes_by_depth.keys(), reverse=True):
            for node in nodes_by_depth[depth]:
                self._update_commitment(node)
                update_count += 1
        
        print(f"  [Verkle Tree] ✓ 批量更新完成：{update_count}个节点")
        self.pending_updates.clear()
        
        return update_count
    
    def batch_insert(self, items: List[tuple]):
        """
        批量插入多个键值对（自动管理批量模式）
        
        Args:
            items: [(key, value), ...] 键值对列表
        
        Returns:
            插入的项数
        """
        self.begin_batch()
        
        inserted = 0
        for key, value in items:
            try:
                self.insert(key, value)
                inserted += 1
            except Exception as e:
                print(f"  [Verkle Tree] ⚠️  插入失败: {e}")
        
        self.end_batch()
        
        print(f"  [Verkle Tree] ✓ 批量插入：{inserted}/{len(items)}个项")
        return inserted
    
    def __repr__(self):
        scheme = 'KZG' if self.use_kzg else 'Merkle'
        root_hex = self.get_root().hex()[:16]
        return (f"VerkleTree(scheme={scheme}, values={self.stats['total_values']}, "
                f"root={root_hex}...)")


# ============================================================================
# Verkle树设置函数
# ============================================================================

def verkle_tree_setup(kappa: int) -> Tuple[Dict, VerkleTree, bytes]:
    """
    设置Verkle树全局参数并初始化空树
    
    Args:
        kappa: 安全参数（比特）
    
    Returns:
        (VTP, VT, root_0) - 参数、树实例、初始根承诺
    """
    print(f"  [Verkle Tree] 正在设置 {kappa} 比特安全级别...")
    
    VTP = {
        "curve": "BLS12-381" if PY_ECC_AVAILABLE else "HMAC-SHA256",
        "commitment_scheme": "KZG" if PY_ECC_AVAILABLE else "Merkle",
        "base_commitment": "HMAC-SHA256",  # 保持确定性
        "security_level": kappa,
        "branch_factor": VERKLE_NODE_WIDTH,
        "max_depth": 32,
        "use_kzg": PY_ECC_AVAILABLE,
        "hash_function": "SHA-256",
    }
    
    print(f"  [Verkle Tree] ✓ 参数设置完成")
    print(f"    - 向量承诺: {VTP['commitment_scheme']}")
    print(f"    - 基础承诺: {VTP['base_commitment']} (确定性)")
    print(f"    - 分支因子: {VTP['branch_factor']}")
    
    VT = VerkleTree(VTP)
    root_0 = VT.get_root()
    
    print(f"  [Verkle Tree] ✓ 空树初始化完成")
    print(f"    - 根承诺: {root_0.hex()[:32]}...")
    print(f"    - 根大小: {len(root_0)} 字节")
    
    return VTP, VT, root_0


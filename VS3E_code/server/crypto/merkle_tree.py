"""
Merkle Tree 实现 (用于与 Verkle Tree 对比)

标准的 Merkle Tree 使用哈希构建，具有：
- 构建时间: O(n)
- Proof 大小: O(log n)
- Proof 验证: O(log n)
"""

import hashlib
from typing import List, Tuple, Optional

class MerkleTree:
    """Merkle Tree 实现"""
    
    def __init__(self):
        """初始化空的 Merkle Tree"""
        self.leaves = []
        self.tree = []
        self.root = None
    
    def _hash(self, data: bytes) -> bytes:
        """计算 SHA-256 哈希"""
        return hashlib.sha256(data).digest()
    
    def _hash_pair(self, left: bytes, right: bytes) -> bytes:
        """计算两个哈希的父哈希"""
        return self._hash(left + right)
    
    def insert(self, leaf_data: bytes) -> int:
        """
        插入叶子节点
        
        Args:
            leaf_data: 叶子数据
        
        Returns:
            叶子索引
        """
        leaf_hash = self._hash(leaf_data)
        self.leaves.append(leaf_hash)
        leaf_index = len(self.leaves) - 1
        
        # 重建整棵树
        self._rebuild_tree()
        
        return leaf_index
    
    def batch_insert(self, leaf_data_list: List[bytes]) -> List[int]:
        """
        批量插入叶子节点
        
        Args:
            leaf_data_list: 叶子数据列表
        
        Returns:
            叶子索引列表
        """
        indices = []
        for data in leaf_data_list:
            leaf_hash = self._hash(data)
            self.leaves.append(leaf_hash)
            indices.append(len(self.leaves) - 1)
        
        # 只重建一次树
        self._rebuild_tree()
        
        return indices
    
    def _rebuild_tree(self):
        """
        重建整棵 Merkle Tree
        
        树结构: tree[0] = leaves, tree[1] = level 1, ..., tree[-1] = [root]
        """
        if not self.leaves:
            self.tree = []
            self.root = None
            return
        
        self.tree = [self.leaves[:]]  # 复制叶子层
        current_level = self.leaves[:]
        
        # 逐层构建，直到根节点
        while len(current_level) > 1:
            next_level = []
            
            # 成对哈希
            for i in range(0, len(current_level), 2):
                left = current_level[i]
                
                if i + 1 < len(current_level):
                    right = current_level[i + 1]
                else:
                    # 奇数节点：复制最后一个节点
                    right = current_level[i]
                
                parent = self._hash_pair(left, right)
                next_level.append(parent)
            
            self.tree.append(next_level)
            current_level = next_level
        
        self.root = current_level[0] if current_level else None
    
    def get_root(self) -> Optional[bytes]:
        """获取 Merkle 根"""
        return self.root
    
    def generate_proof(self, leaf_index: int) -> List[Tuple[bytes, str]]:
        """
        生成 Merkle Proof
        
        Args:
            leaf_index: 叶子索引
        
        Returns:
            证明路径: [(sibling_hash, 'left'/'right'), ...]
        """
        if leaf_index >= len(self.leaves):
            raise ValueError(f"Invalid leaf index: {leaf_index}")
        
        if not self.tree:
            return []
        
        proof = []
        index = leaf_index
        
        # 从叶子层向上遍历到根
        for level in range(len(self.tree) - 1):
            level_size = len(self.tree[level])
            
            # 找兄弟节点
            if index % 2 == 0:
                # 左节点，兄弟在右边
                sibling_index = index + 1
                position = 'right'
            else:
                # 右节点，兄弟在左边
                sibling_index = index - 1
                position = 'left'
            
            # 获取兄弟哈希
            if sibling_index < level_size:
                sibling_hash = self.tree[level][sibling_index]
            else:
                # 没有兄弟（奇数节点），使用自己
                sibling_hash = self.tree[level][index]
            
            proof.append((sibling_hash, position))
            
            # 移动到父节点
            index = index // 2
        
        return proof
    
    def verify_proof(self, leaf_data: bytes, leaf_index: int, proof: List[Tuple[bytes, str]]) -> bool:
        """
        验证 Merkle Proof
        
        Args:
            leaf_data: 叶子数据
            leaf_index: 叶子索引
            proof: 证明路径
        
        Returns:
            是否有效
        """
        if self.root is None:
            return False
        
        # 从叶子哈希开始
        current_hash = self._hash(leaf_data)
        
        # 沿着证明路径向上计算
        for sibling_hash, position in proof:
            if position == 'left':
                # 兄弟在左边
                current_hash = self._hash_pair(sibling_hash, current_hash)
            else:
                # 兄弟在右边
                current_hash = self._hash_pair(current_hash, sibling_hash)
        
        return current_hash == self.root
    
    def get_proof_size(self, leaf_index: int) -> int:
        """
        获取证明大小（字节）
        
        Args:
            leaf_index: 叶子索引
        
        Returns:
            证明大小（字节）
        """
        proof = self.generate_proof(leaf_index)
        # 每个证明项: 32 字节哈希 + 1 字节位置
        return len(proof) * 33
    
    def __len__(self) -> int:
        """返回叶子节点数量"""
        return len(self.leaves)
    
    def __repr__(self) -> str:
        return f"MerkleTree(leaves={len(self.leaves)}, root={self.root[:8].hex() if self.root else None}...)"


def benchmark_merkle():
    """Merkle Tree 性能基准测试"""
    import time
    
    print("=== Merkle Tree Performance Benchmark ===")
    print()
    
    # 初始化
    print("Initializing Merkle Tree...")
    merkle = MerkleTree()
    print("  No setup required")
    print()
    
    # 测试插入性能
    print("Testing insertions...")
    test_sizes = [100, 500, 1000, 5000]
    
    for size in test_sizes:
        merkle = MerkleTree()
        leaves = [f"data_{i}".encode() for i in range(size)]
        
        start = time.time()
        merkle.batch_insert(leaves)
        insert_time = time.time() - start
        
        print(f"  {size} leaves: {insert_time*1000:.2f}ms ({insert_time/size*1000000:.2f}μs per leaf)")
    
    print()
    
    # 测试证明生成和验证
    print("Testing proof generation and verification (1000 leaves)...")
    merkle = MerkleTree()
    leaves = [f"data_{i}".encode() for i in range(1000)]
    merkle.batch_insert(leaves)
    
    # 测试第一个叶子
    leaf_index = 0
    leaf_data = leaves[leaf_index]
    
    start = time.time()
    proof = merkle.generate_proof(leaf_index)
    proof_gen_time = time.time() - start
    
    start = time.time()
    is_valid = merkle.verify_proof(leaf_data, leaf_index, proof)
    verify_time = time.time() - start
    
    proof_size = merkle.get_proof_size(leaf_index)
    
    print(f"  Proof generation: {proof_gen_time*1000000:.2f}μs")
    print(f"  Proof verification: {verify_time*1000000:.2f}μs")
    print(f"  Proof size: {proof_size} bytes")
    print(f"  Verification result: {is_valid}")
    print()
    
    # 测试中间叶子
    leaf_index = 500
    leaf_data = leaves[leaf_index]
    proof = merkle.generate_proof(leaf_index)
    proof_size = merkle.get_proof_size(leaf_index)
    
    print(f"  Proof size (middle leaf): {proof_size} bytes")
    print()


if __name__ == "__main__":
    benchmark_merkle()



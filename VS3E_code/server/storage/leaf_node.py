"""
Verkle树叶子节点模块

叶子节点存储加密的tag、指向posting list的指针和RSA累加器承诺。
"""


class LeafNode:
    """
    Verkle树叶子节点
    
    叶子节点结构：
    - C_tag: 加密的tag（PRF输出）
    - Ptr: 指向posting list的指针
    - Acc: RSA累加器值（作为该节点的承诺）
    - commitment: 节点的向量承诺值
    
    RSA累加器用于高效的成员资格证明：
    - 初始值：Acc = g^p mod N，其中p是第一个元素对应的素数
    - 添加元素：Acc' = Acc^p' mod N，其中p'是新元素对应的素数
    
    Attributes:
        c_tag (bytes): 加密的tag
        ptr (int): 指向posting list的指针
        acc (int/str): RSA累加器值
        commitment (bytes): 节点的向量承诺（可选）
    """
    
    def __init__(self, c_tag, ptr, acc, commitment=None):
        """
        初始化叶子节点
        
        Args:
            c_tag (bytes): 加密的tag
            ptr (int): Posting list指针
            acc: RSA累加器值
            commitment (bytes, optional): 向量承诺值
        """
        self.c_tag = c_tag
        self.ptr = ptr
        self.acc = acc
        self.commitment = commitment
    
    def update_accumulator(self, new_acc):
        """
        更新RSA累加器值
        
        当向posting list添加新元素时，需要更新累加器值。
        
        Args:
            new_acc: 新的累加器值
        
        Example:
            >>> # 添加新元素后更新累加器
            >>> prime = map_to_prime(hash(new_doc))
            >>> new_acc = pow(leaf.acc, prime, N)
            >>> leaf.update_accumulator(new_acc)
        """
        self.acc = new_acc
    
    def update_commitment(self, new_commitment):
        """
        更新向量承诺值
        
        Args:
            new_commitment (bytes): 新的承诺值
        """
        self.commitment = new_commitment
    
    def to_dict(self):
        """
        转换为字典表示
        
        Returns:
            dict: 包含节点所有信息的字典
        """
        return {
            'c_tag': self.c_tag.hex() if isinstance(self.c_tag, bytes) else str(self.c_tag),
            'ptr': self.ptr,
            'acc': str(self.acc),
            'commitment': self.commitment.hex() if self.commitment else None
        }
    
    @classmethod
    def from_dict(cls, data):
        """
        从字典创建叶子节点
        
        Args:
            data (dict): 包含节点信息的字典
        
        Returns:
            LeafNode: 叶子节点实例
        """
        c_tag = bytes.fromhex(data['c_tag']) if isinstance(data['c_tag'], str) else data['c_tag']
        commitment = bytes.fromhex(data['commitment']) if data.get('commitment') else None
        return cls(c_tag, data['ptr'], data['acc'], commitment)
    
    def __repr__(self):
        """字符串表示"""
        c_tag_str = self.c_tag.hex()[:16] if isinstance(self.c_tag, bytes) else str(self.c_tag)[:16]
        return f"LeafNode(c_tag={c_tag_str}..., ptr={self.ptr}, acc={str(self.acc)[:16]}...)"
    
    def __eq__(self, other):
        """相等性比较"""
        if not isinstance(other, LeafNode):
            return False
        return (self.c_tag == other.c_tag and 
                self.ptr == other.ptr and 
                self.acc == other.acc)




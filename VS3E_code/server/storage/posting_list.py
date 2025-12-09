"""
Posting List数据库模块

Posting List存储加密的文档-位置索引信息。
每个tag对应一个posting list，包含多个加密的位置信息C_doc^j。
"""


class PostingListDB:
    """
    Posting List数据库
    
    存储结构：
    - 每个tag对应一个posting list
    - Posting list是加密位置信息的线性表
    - 支持快速追加和检索
    
    Attributes:
        db (dict): 存储 {pointer_id: [C_doc^j, ...]}
        next_ptr (int): 下一个可用的指针ID
    """
    
    def __init__(self):
        """初始化Posting List数据库"""
        self.db = {}  # pointer_id -> list of C_doc^j
        self.next_ptr = 1  # 从1开始分配指针
    
    def new_list(self, first_doc):
        """
        创建新的posting list并返回指针
        
        当遇到新的tag时，创建一个新的posting list来存储
        该tag对应的文档位置信息。
        
        Args:
            first_doc: 第一个加密的文档位置 C_doc^j
        
        Returns:
            int: 指向新posting list的指针ID
        
        Example:
            >>> db = PostingListDB()
            >>> ptr = db.new_list(encrypted_position)
            >>> print(f"New list at pointer {ptr}")
        """
        ptr = self.next_ptr
        self.db[ptr] = [first_doc]
        self.next_ptr += 1
        return ptr
    
    def append(self, ptr, doc):
        """
        向现有的posting list追加文档位置
        
        Args:
            ptr (int): Posting list的指针ID
            doc: 要追加的加密文档位置 C_doc^j
        
        Raises:
            KeyError: 如果指针不存在
        
        Example:
            >>> db.append(ptr, new_encrypted_position)
        """
        if ptr not in self.db:
            raise KeyError(f"Pointer {ptr} does not exist in PostingListDB")
        self.db[ptr].append(doc)
    
    def get(self, ptr):
        """
        获取指定指针的posting list
        
        Args:
            ptr (int): Posting list的指针ID
        
        Returns:
            list: 加密文档位置的列表，如果不存在则返回None
        
        Example:
            >>> posting_list = db.get(ptr)
            >>> print(f"List contains {len(posting_list)} items")
        """
        return self.db.get(ptr)
    
    def exists(self, ptr):
        """
        检查指针是否存在
        
        Args:
            ptr (int): 要检查的指针ID
        
        Returns:
            bool: 指针是否存在
        """
        return ptr in self.db
    
    def size(self, ptr):
        """
        获取posting list的大小
        
        Args:
            ptr (int): Posting list的指针ID
        
        Returns:
            int: 列表中的元素数量，如果不存在则返回0
        """
        if ptr not in self.db:
            return 0
        return len(self.db[ptr])
    
    def total_lists(self):
        """
        获取数据库中的posting list总数
        
        Returns:
            int: Posting list的数量
        """
        return len(self.db)
    
    def total_entries(self):
        """
        获取所有posting list中的总条目数
        
        Returns:
            int: 所有条目的总数
        """
        return sum(len(lst) for lst in self.db.values())
    
    def __repr__(self):
        """字符串表示"""
        return (f"PostingListDB(lists={self.total_lists()}, "
                f"entries={self.total_entries()})")




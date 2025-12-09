"""
Verkle树模块

提供Verkle树实现，包括：
- verkle_tree_setup: 初始化Verkle树
- VerkleTree: Verkle树类
"""

from .VT_Init import verkle_tree_setup
from .VT_Update import VerkleTree

__all__ = ['verkle_tree_setup', 'VerkleTree']


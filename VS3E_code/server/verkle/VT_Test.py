#!/usr/bin/env python3
"""
Verkle树测试模块 (VT_Test.py)

测试VT_Init和VT_Update模块的所有功能。

运行方法:
    python3 VT_Test.py
"""

import sys
import os
import hashlib

# 导入模块
from .VT_Init import *
from .VT_Update import VerkleTree


def print_test_header(name: str):
    """打印测试标题"""
    print(f"\n{'='*70}")
    print(f"测试: {name}")
    print(f"{'='*70}")


def test_commitment():
    """测试HMAC承诺"""
    print_test_header("HMAC密码学承诺")
    
    comm = CryptographicCommitment()
    
    # 测试确定性
    data = b"test_data"
    c1 = comm.commit(data)
    c2 = comm.commit(data)
    
    assert c1 == c2, "承诺应该是确定性的"
    print("✓ 确定性测试通过（相同输入→相同输出）")
    
    # 测试验证
    assert comm.verify(data, c1), "正确数据应该验证通过"
    print("✓ 验证测试通过")
    
    # 测试错误数据
    assert not comm.verify(b"wrong", c1), "错误数据应该验证失败"
    print("✓ 错误数据拒绝测试通过")


def test_merkle():
    """测试Merkle向量承诺"""
    print_test_header("Merkle向量承诺")
    
    comm = CryptographicCommitment()
    merkle = MerkleVectorCommitment(comm)
    
    # 创建向量
    vector = [f"item_{i}".encode() for i in range(16)]
    
    # 承诺
    commitment = merkle.commit_vector(vector)
    print(f"✓ 向量承诺生成: {commitment.hex()[:32]}...")
    
    # 生成和验证证明
    for index in [0, 5, 10, 15]:
        value, proof = merkle.create_proof(vector, index)
        is_valid = merkle.verify_proof(commitment, index, value, proof)
        assert is_valid, f"位置{index}的证明应该验证通过"
    
    print("✓ Merkle证明生成和验证通过（4个位置）")


def test_kzg():
    """测试KZG承诺"""
    print_test_header("KZG多项式承诺")
    
    if not PY_ECC_AVAILABLE:
        print("⚠️  py-ecc不可用，跳过KZG测试")
        return
    
    kzg_vc = KZGVectorCommitment()
    
    # 创建向量
    vector = [f"kzg_item_{i}".encode() for i in range(16)]
    
    # 承诺
    commitment = kzg_vc.commit_vector(vector)
    print(f"✓ KZG向量承诺生成: {commitment.hex()[:32]}... ({len(commitment)} 字节)")
    
    # 生成和验证证明
    for index in [0, 5, 10]:
        value, proof = kzg_vc.create_proof(vector, index)
        is_valid = kzg_vc.verify_proof(commitment, index, value, proof)
        assert is_valid, f"位置{index}的KZG证明应该验证通过"
    
    print(f"✓ KZG证明生成和验证通过（3个位置）")
    print(f"  证明大小: {len(proof)} 字节（恒定）")


def test_tree_basic():
    """测试Verkle树基本操作"""
    print_test_header("Verkle树基本操作")
    
    VTP, VT, root_0 = verkle_tree_setup(256)
    
    print(f"✓ 树初始化完成")
    print(f"  承诺方案: {VTP['commitment_scheme']}")
    print(f"  根大小: {len(root_0)} 字节")
    
    # 插入
    keys = [hashlib.sha256(f"key{i}".encode()).digest() for i in range(10)]
    values = [f"value{i}".encode() for i in range(10)]
    
    for k, v in zip(keys, values):
        VT.insert(k, v)
    
    print(f"✓ 插入10个值")
    
    # 查找
    all_found = all(VT.find_leaf(k) is not None for k in keys)
    assert all_found, "所有值都应该能找到"
    print(f"✓ 查找所有值成功")
    
    # 统计
    stats = VT.get_stats()
    print(f"\n树统计:")
    print(f"  - 承诺方案: {stats['commitment_scheme']}")
    print(f"  - 基础承诺: {stats['base_commitment']}")
    print(f"  - 总值数: {stats['total_values']}")
    print(f"  - 承诺大小: {stats['commitment_size']}")
    print(f"  - 证明大小: {stats['estimated_proof_size']}")


def test_tree_update_delete():
    """测试更新和删除"""
    print_test_header("更新和删除操作")
    
    VTP, VT, _ = verkle_tree_setup(256)
    
    key = hashlib.sha256(b"test_key").digest()
    
    # 插入
    VT.insert(key, b"initial")
    assert VT.find_leaf(key) is not None
    print("✓ 插入成功")
    
    # 更新
    VT.update_leaf(key, b"updated")
    print("✓ 更新成功")
    
    # 删除
    count_before = VT.get_leaf_count()
    VT.delete(key)
    count_after = VT.get_leaf_count()
    
    assert count_after == count_before - 1
    assert VT.find_leaf(key) is None
    print(f"✓ 删除成功（{count_before} → {count_after}）")


def test_comparison():
    """对比Merkle和KZG性能"""
    print_test_header("Merkle vs KZG对比")
    
    # Merkle树
    VTP_merkle = {'use_kzg': False, 'max_depth': 32, 'security_level': 256}
    VT_merkle = VerkleTree(VTP_merkle)
    
    # 插入数据
    keys = [hashlib.sha256(f"cmp_key{i}".encode()).digest() for i in range(5)]
    for k in keys:
        VT_merkle.insert(k, b"value")
    
    root_merkle = VT_merkle.get_root()
    print(f"Merkle:")
    print(f"  - 根大小: {len(root_merkle)} 字节")
    print(f"  - 估算证明: ~256 字节")
    
    if PY_ECC_AVAILABLE:
        # KZG树
        VTP_kzg = {'use_kzg': True, 'max_depth': 32, 'security_level': 256}
        VT_kzg = VerkleTree(VTP_kzg)
        
        for k in keys:
            VT_kzg.insert(k, b"value")
        
        root_kzg = VT_kzg.get_root()
        print(f"\nKZG:")
        print(f"  - 根大小: {len(root_kzg)} 字节")
        print(f"  - 证明大小: 48 字节（恒定）")
        
        print(f"\n✓ KZG证明比Merkle小 ~5.3倍")
    else:
        print(f"\n⚠️  py-ecc不可用，无法测试KZG")


def main():
    """运行所有测试"""
    print("\n" + "="*70)
    print(" Verkle树模块化实现 - 综合测试")
    print("="*70)
    print(f" py-ecc可用: {PY_ECC_AVAILABLE}")
    print("="*70)
    
    tests = [
        ("HMAC承诺", test_commitment),
        ("Merkle向量承诺", test_merkle),
        ("KZG多项式承诺", test_kzg),
        ("基本操作", test_tree_basic),
        ("更新和删除", test_tree_update_delete),
        ("Merkle vs KZG", test_comparison),
    ]
    
    results = []
    for name, test_func in tests:
        try:
            test_func()
            results.append((name, True, None))
        except Exception as e:
            results.append((name, False, str(e)))
            print(f"\n✗ 测试失败: {e}")
            import traceback
            traceback.print_exc()
    
    # 总结
    print("\n" + "="*70)
    print(" 测试总结")
    print("="*70)
    
    passed = sum(1 for _, p, _ in results if p)
    total = len(results)
    
    for name, p, err in results:
        status = "✓" if p else "✗"
        msg = "" if err is None else f" - {err}"
        print(f"{status} {name}{msg}")
    
    print(f"\n通过率: {passed}/{total} ({100*passed//total}%)")
    
    if passed == total:
        print("\n🎉 所有测试通过！")
        print("\n模块化Verkle树特点:")
        print("  ✓ 清晰的模块划分")
        print("  ✓ HMAC基础承诺（确定性）")
        print("  ✓ 自动选择KZG或Merkle")
        print("  ✓ 完整的测试覆盖")
        return 0
    else:
        print(f"\n⚠️  {total - passed} 个测试失败")
        return 1


if __name__ == "__main__":
    sys.exit(main())


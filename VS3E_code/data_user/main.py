"""
VS3E 数据用户客户端

功能：
1. 从数据拥有者获取密钥
2. 查询子串
3. 验证结果

使用方法：
    python3 data_user/main.py query --query "ATCG" --server http://localhost:8000 --verify
"""

import sys
import argparse
import json
import requests
from pathlib import Path
from typing import List, Dict, Any

# 添加路径
sys.path.insert(0, str(Path(__file__).parent.parent))
sys.path.insert(0, str(Path(__file__).parent))

from query import query_substring
# 从data_owner导入密钥初始化
sys.path.insert(0, str(Path(__file__).parent.parent / 'data_owner'))
from init import initialize_owner


class DataUserClient:
    """数据用户客户端"""
    
    def __init__(self, server_url: str, k_prf: bytes = None, sk_he: tuple = None):
        self.server_url = server_url.rstrip('/')
        self.k_prf = k_prf
        self.sk_he = sk_he
        
    def get_keys_from_owner(self, kappa: int = 128):
        """
        从数据拥有者获取密钥
        
        注意：在实际应用中，这应该通过安全通道从数据拥有者获取
        这里为了演示，直接生成
        """
        print("[警告] 直接生成密钥，实际应用中应从数据拥有者安全获取")
        owner_params = initialize_owner(kappa=kappa)
        self.k_prf = owner_params['K_prf']
        self.sk_he = owner_params['sk_HE']
        print("✓ 密钥已获取")
    
    def query(self, query_string: str, verify: bool = True) -> List[Dict[str, Any]]:
        """查询子串"""
        if not self.k_prf or not self.sk_he:
            print("错误: 未设置密钥，请先获取密钥")
            sys.exit(1)
        
        print(f"查询子串: '{query_string}'")
        
        try:
            results = query_substring(
                query_string=query_string,
                k_prf=self.k_prf,
                sk_he=self.sk_he,
                server_url=self.server_url,
                verify=verify
            )
            
            return results
            
        except Exception as e:
            print(f"错误: 查询失败")
            print(f"  {e}")
            import traceback
            traceback.print_exc()
            sys.exit(1)


def main():
    parser = argparse.ArgumentParser(description='VS3E 数据用户客户端')
    subparsers = parser.add_subparsers(dest='command', help='命令')
    
    # query命令
    query_parser = subparsers.add_parser('query', help='查询数据')
    query_parser.add_argument('--query', required=True, help='查询字符串')
    query_parser.add_argument('--server', required=True, help='服务器URL')
    query_parser.add_argument('--verify', action='store_true', help='验证结果')
    query_parser.add_argument('--kappa', type=int, default=128, help='安全参数')
    query_parser.add_argument('--output', help='输出文件（JSON格式）')
    
    args = parser.parse_args()
    
    if args.command == 'query':
        # 创建客户端
        client = DataUserClient(server_url=args.server)
        
        # 获取密钥
        print("[1/3] 获取密钥...")
        client.get_keys_from_owner(kappa=args.kappa)
        
        # 查询
        print(f"[2/3] 查询子串...")
        results = client.query(query_string=args.query, verify=args.verify)
        
        # 显示结果
        print(f"[3/3] 处理结果...")
        
        if not results:
            print("\n查询结果: 未找到匹配")
        else:
            print(f"\n查询结果: 找到 {len(results)} 个匹配")
            
            # 按文件ID分组
            by_file = {}
            for result in results:
                file_id = result.get('file_id', 'unknown')
                if file_id not in by_file:
                    by_file[file_id] = []
                by_file[file_id].append(result)
            
            # 显示
            for file_id in sorted(by_file.keys()):
                positions = [r['position'] for r in by_file[file_id]]
                verified = all(r.get('verified', False) for r in by_file[file_id])
                
                print(f"\n  文件 {file_id}:")
                print(f"    位置: {positions}")
                if args.verify:
                    print(f"    验证: {'✓ 通过' if verified else '✗ 失败'}")
            
            # 保存到文件
            if args.output:
                output_path = Path(args.output)
                with open(output_path, 'w') as f:
                    json.dump({
                        'query': args.query,
                        'total_results': len(results),
                        'results': results,
                        'verified': args.verify,
                    }, f, indent=2)
                print(f"\n✓ 结果已保存到: {output_path}")
    
    else:
        parser.print_help()


if __name__ == '__main__':
    main()



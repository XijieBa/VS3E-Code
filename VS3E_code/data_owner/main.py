"""
VS3E 数据拥有者客户端

功能：
1. 初始化密钥
2. 外包单个或批量文件
3. 验证服务器返回的root

使用方法：
    python3 data_owner/main.py outsource --file data/1.fasta --server http://localhost:8000
    python3 data_owner/main.py outsource --directory data/ --batch-size 100 --server http://localhost:8000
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

from init import initialize_owner
from outsourcing import outsource_document
from key_derivation import derive_keys


class DataOwnerClient:
    """数据拥有者客户端"""
    
    def __init__(self, server_url: str, kappa: int = 128):
        self.server_url = server_url.rstrip('/')
        self.kappa = kappa
        self.owner_params = None
        
    def initialize(self):
        """初始化客户端"""
        print(f"[1/2] 初始化客户端（kappa={self.kappa}）...")
        
        # 检查服务器状态
        try:
            response = requests.get(f"{self.server_url}/api/status", timeout=5)
            if response.status_code != 200:
                print(f"错误: 服务器状态异常")
                sys.exit(1)
        except Exception as e:
            print(f"错误: 无法连接服务器 {self.server_url}")
            print(f"  {e}")
            sys.exit(1)
        
        # 初始化密钥
        self.owner_params = initialize_owner(kappa=self.kappa)
        
        print(f"[2/2] 同步服务器参数...")
        try:
            response = requests.post(
                f"{self.server_url}/api/initialize",
                json={'kappa': self.kappa},
                timeout=30
            )
            if response.status_code != 200:
                print(f"错误: 服务器初始化失败")
                print(f"  {response.text}")
                sys.exit(1)
            
            result = response.json()
            self.owner_params['current_root'] = result['root']
            print(f"✓ 初始化完成，当前root: {result['root'][:16]}...")
            
        except Exception as e:
            print(f"错误: 服务器初始化失败")
            print(f"  {e}")
            sys.exit(1)
    
    def outsource_file(self, file_path: str) -> Dict[str, Any]:
        """外包单个文件"""
        if not self.owner_params:
            self.initialize()
        
        # 读取文件
        file_path = Path(file_path)
        if not file_path.exists():
            raise FileNotFoundError(f"文件不存在: {file_path}")
        
        print(f"外包文件: {file_path.name}")
        
        with open(file_path, 'r') as f:
            content = f.read()
        
        # 外包
        result = outsource_document(
            file_id=int(file_path.stem) if file_path.stem.isdigit() else hash(file_path.name),
            document=content,
            owner_params=self.owner_params,
            server_url=self.server_url
        )
        
        # 更新root
        if 'new_root' in result:
            self.owner_params['current_root'] = result['new_root']
        
        return result
    
    def outsource_directory(self, directory: str, batch_size: int = 100, max_files: int = None):
        """外包目录中的所有文件"""
        if not self.owner_params:
            self.initialize()
        
        directory = Path(directory)
        if not directory.exists():
            raise FileNotFoundError(f"目录不存在: {directory}")
        
        # 获取所有.fasta文件
        files = list(directory.glob("*.fasta"))
        if max_files:
            files = files[:max_files]
        
        if not files:
            print(f"警告: 目录中没有.fasta文件")
            return
        
        print(f"找到 {len(files)} 个文件，批次大小={batch_size}")
        
        total_success = 0
        total_failed = 0
        
        # 批量处理
        for i in range(0, len(files), batch_size):
            batch = files[i:i+batch_size]
            print(f"\n[批次 {i//batch_size + 1}/{(len(files)-1)//batch_size + 1}] 处理 {len(batch)} 个文件...")
            
            for file_path in batch:
                try:
                    result = self.outsource_file(file_path)
                    print(f"  ✓ {file_path.name}")
                    total_success += 1
                except Exception as e:
                    print(f"  ✗ {file_path.name}: {e}")
                    total_failed += 1
        
        print(f"\n外包完成:")
        print(f"  成功: {total_success} 个")
        print(f"  失败: {total_failed} 个")
        print(f"  当前root: {self.owner_params['current_root'][:16]}...")


def main():
    parser = argparse.ArgumentParser(description='VS3E 数据拥有者客户端')
    subparsers = parser.add_subparsers(dest='command', help='命令')
    
    # outsource命令
    outsource_parser = subparsers.add_parser('outsource', help='外包数据')
    outsource_parser.add_argument('--file', help='外包单个文件')
    outsource_parser.add_argument('--directory', help='外包目录')
    outsource_parser.add_argument('--batch-size', type=int, default=100, help='批次大小')
    outsource_parser.add_argument('--max-files', type=int, help='最大文件数')
    outsource_parser.add_argument('--server', required=True, help='服务器URL')
    outsource_parser.add_argument('--kappa', type=int, default=128, help='安全参数')
    
    args = parser.parse_args()
    
    if args.command == 'outsource':
        client = DataOwnerClient(server_url=args.server, kappa=args.kappa)
        
        if args.file:
            result = client.outsource_file(args.file)
            print(f"\n外包成功:")
            print(f"  新root: {result.get('new_root', 'N/A')[:16]}...")
            
        elif args.directory:
            client.outsource_directory(
                directory=args.directory,
                batch_size=args.batch_size,
                max_files=args.max_files
            )
        else:
            print("错误: 请指定 --file 或 --directory")
            sys.exit(1)
    else:
        parser.print_help()


if __name__ == '__main__':
    main()



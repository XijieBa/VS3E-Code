"""
VS3E 服务器主程序

功能：
1. 初始化Verkle树和RSA累加器
2. 接收数据拥有者的外包请求
3. 处理数据用户的查询请求
4. 提供RESTful API接口

部署：
python server/main.py --port 8000 --host 0.0.0.0
"""

import sys
import os
import json
import argparse
import logging
from pathlib import Path
from flask import Flask, request, jsonify
from datetime import datetime

# 添加路径
sys.path.insert(0, str(Path(__file__).parent))
sys.path.insert(0, str(Path(__file__).parent.parent))

# 注意：为提高在最小依赖环境下的可用性，这些重量级依赖改为在使用时按需导入
# from init import vsse_initialization
# from crypto.paillier import paillier_keygen
# from crypto.rsa_accumulator import rsa_accumulator_setup

# 配置日志
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

# 创建Flask应用
app = Flask(__name__)

# 全局状态
server_state = {
    'initialized': False,
    'verkle_tree': None,
    'server_params': None,
    'posting_lists': {},
    'ptr_counter': 0,
}


# ============================================================================
# 初始化API
# ============================================================================

@app.route('/api/initialize', methods=['POST'])
def initialize():
    """
    初始化服务器
    
    POST /api/initialize
    {
        "kappa": 128
    }
    
    Returns:
    {
        "status": "success",
        "server_params": {...},
        "root": "..."
    }
    """
    try:
        # 延迟导入，避免在服务器缺少可选依赖时阻塞基础服务启动
        from init import vsse_initialization
        data = request.json
        kappa = data.get('kappa', 128)
        
        logger.info(f"初始化服务器，安全参数 kappa={kappa}")
        
        # 初始化系统
        owner_params, server_params, verkle_tree = vsse_initialization(kappa=kappa)
        
        # 保存到全局状态
        server_state['initialized'] = True
        server_state['verkle_tree'] = verkle_tree
        server_state['server_params'] = server_params
        
        # 返回公共参数
        response = {
            'status': 'success',
            'server_params': {
                'N': str(server_params['N']),
                'g': str(server_params['g']),
                'pk_HE_n': str(server_params['pk_HE'].n),
            },
            'root': verkle_tree.get_root().hex(),
            'timestamp': datetime.now().isoformat(),
        }
        
        logger.info("服务器初始化成功")
        return jsonify(response)
        
    except Exception as e:
        logger.error(f"初始化失败: {e}")
        return jsonify({
            'status': 'error',
            'message': str(e)
        }), 500


# ============================================================================
# 数据外包API
# ============================================================================

@app.route('/api/outsource', methods=['POST'])
def outsource():
    """
    处理数据外包请求
    
    POST /api/outsource
    {
        "batch_data": [
            {"c_tag": "hex_string", "c_doc": "hex_string"},
            ...
        ]
    }
    
    Returns:
    {
        "status": "success",
        "new_root": "...",
        "num_inserted": 123
    }
    """
    try:
        if not server_state['initialized']:
            return jsonify({
                'status': 'error',
                'message': '服务器未初始化'
            }), 400
        
        data = request.json
        batch_data = data.get('batch_data', [])
        
        if not batch_data:
            return jsonify({
                'status': 'error',
                'message': '批次数据为空'
            }), 400
        
        logger.info(f"接收外包请求，批次大小: {len(batch_data)}")
        
        # 处理批次数据
        verkle_tree = server_state['verkle_tree']
        updates = []
        
        for item in batch_data:
            c_tag = bytes.fromhex(item['c_tag'])
            c_doc = item['c_doc']  # 保持原格式
            
            # 查找或创建posting list
            existing = verkle_tree.find_leaf(c_tag)
            if existing is None:
                ptr = server_state['ptr_counter']
                server_state['ptr_counter'] += 1
                server_state['posting_lists'][ptr] = [c_doc]
            else:
                ptr = existing if isinstance(existing, int) else existing[0]
                if ptr not in server_state['posting_lists']:
                    server_state['posting_lists'][ptr] = []
                server_state['posting_lists'][ptr].append(c_doc)
            
            updates.append((c_tag, ptr))
        
        # 批量更新Verkle树
        verkle_tree.batch_insert(updates)
        
        # 获取新root
        new_root = verkle_tree.get_root()
        
        response = {
            'status': 'success',
            'new_root': new_root.hex(),
            'num_inserted': len(batch_data),
            'timestamp': datetime.now().isoformat(),
        }
        
        logger.info(f"外包成功，插入 {len(batch_data)} 条记录")
        return jsonify(response)
        
    except Exception as e:
        logger.error(f"外包失败: {e}")
        return jsonify({
            'status': 'error',
            'message': str(e)
        }), 500


# ============================================================================
# 查询API
# ============================================================================

@app.route('/api/query', methods=['POST'])
def query():
    """
    处理查询请求
    
    POST /api/query
    {
        "encrypted_tags": ["hex_string", ...]
    }
    
    Returns:
    {
        "status": "success",
        "results": [
            {
                "c_tag": "...",
                "results": [...],
                "proof": "..."
            },
            ...
        ]
    }
    """
    try:
        if not server_state['initialized']:
            return jsonify({
                'status': 'error',
                'message': '服务器未初始化'
            }), 400
        
        data = request.json
        encrypted_tags = data.get('encrypted_tags', [])
        
        if not encrypted_tags:
            return jsonify({
                'status': 'error',
                'message': '查询标签为空'
            }), 400
        
        logger.info(f"接收查询请求，标签数量: {len(encrypted_tags)}")
        
        verkle_tree = server_state['verkle_tree']
        results = []
        
        for tag_hex in encrypted_tags:
            c_tag = bytes.fromhex(tag_hex)
            
            # 查找posting list
            ptr = verkle_tree.find_leaf(c_tag)
            
            if ptr is not None:
                if isinstance(ptr, tuple):
                    ptr = ptr[0]
                
                posting_list = server_state['posting_lists'].get(ptr, [])
                
                # 生成proof（简化版）
                proof = "verkle_proof_placeholder"
                
                results.append({
                    'c_tag': tag_hex,
                    'results': posting_list,
                    'proof': proof,
                    'num_results': len(posting_list),
                })
            else:
                results.append({
                    'c_tag': tag_hex,
                    'results': [],
                    'proof': None,
                    'num_results': 0,
                })
        
        response = {
            'status': 'success',
            'results': results,
            'root': verkle_tree.get_root().hex(),
            'timestamp': datetime.now().isoformat(),
        }
        
        logger.info(f"查询成功，返回 {len(results)} 个结果")
        return jsonify(response)
        
    except Exception as e:
        logger.error(f"查询失败: {e}")
        return jsonify({
            'status': 'error',
            'message': str(e)
        }), 500


# ============================================================================
# 状态API
# ============================================================================

@app.route('/api/status', methods=['GET'])
def status():
    """获取服务器状态"""
    return jsonify({
        'status': 'running',
        'initialized': server_state['initialized'],
        'num_posting_lists': len(server_state['posting_lists']),
        'ptr_counter': server_state['ptr_counter'],
        'timestamp': datetime.now().isoformat(),
    })


@app.route('/api/stats', methods=['GET'])
def stats():
    """获取统计信息"""
    if not server_state['initialized']:
        return jsonify({
            'status': 'error',
            'message': '服务器未初始化'
        }), 400
    
    verkle_tree = server_state['verkle_tree']
    
    total_docs = sum(len(pl) for pl in server_state['posting_lists'].values())
    
    return jsonify({
        'status': 'success',
        'stats': {
            'num_posting_lists': len(server_state['posting_lists']),
            'total_documents': total_docs,
            'verkle_tree_leaves': getattr(verkle_tree, 'get_leaf_count', lambda: 0)(),
            'root': verkle_tree.get_root().hex(),
        },
        'timestamp': datetime.now().isoformat(),
    })


# ============================================================================
# 主函数
# ============================================================================

def main():
    parser = argparse.ArgumentParser(description='VS3E 服务器')
    parser.add_argument('--host', default='0.0.0.0', help='监听地址')
    parser.add_argument('--port', type=int, default=8000, help='监听端口')
    parser.add_argument('--debug', action='store_true', help='调试模式')
    
    args = parser.parse_args()
    
    logger.info(f"启动VS3E服务器 @ {args.host}:{args.port}")
    
    app.run(
        host=args.host,
        port=args.port,
        debug=args.debug
    )


if __name__ == '__main__':
    main()


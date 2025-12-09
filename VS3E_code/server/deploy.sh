#!/bin/bash
#
# VS3E 服务器部署脚本
#
# 使用方法:
#   ./deploy.sh [选项]
#
# 选项:
#   --port PORT    指定端口（默认8000）
#   --host HOST    指定主机（默认0.0.0.0）
#   --production   生产模式部署（使用gunicorn）
#

set -e  # 遇到错误立即退出

# 颜色输出
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# 默认配置
PORT=8000
HOST="0.0.0.0"
PRODUCTION=false

# 解析参数
while [[ $# -gt 0 ]]; do
    case $1 in
        --port)
            PORT="$2"
            shift 2
            ;;
        --host)
            HOST="$2"
            shift 2
            ;;
        --production)
            PRODUCTION=true
            shift
            ;;
        *)
            echo "未知选项: $1"
            exit 1
            ;;
    esac
done

echo -e "${GREEN}======================================"
echo "VS3E 服务器部署"
echo -e "======================================${NC}"
echo ""

# 获取脚本目录
SCRIPT_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"

cd "$PROJECT_ROOT"

echo -e "${YELLOW}[1/5] 检查Python环境...${NC}"
if ! command -v python3 &> /dev/null; then
    echo -e "${RED}错误: 未找到python3${NC}"
    exit 1
fi
PYTHON_VERSION=$(python3 --version)
echo "  ✓ $PYTHON_VERSION"

echo -e "${YELLOW}[2/5] 创建虚拟环境...${NC}"
if [ ! -d "venv" ]; then
    python3 -m venv venv
    echo "  ✓ 虚拟环境已创建"
else
    echo "  ✓ 虚拟环境已存在"
fi

echo -e "${YELLOW}[3/5] 激活虚拟环境并安装依赖...${NC}"
source venv/bin/activate
pip install --upgrade pip > /dev/null 2>&1
pip install -r server/requirements.txt
echo "  ✓ 依赖已安装"

echo -e "${YELLOW}[4/5] 检查配置...${NC}"
echo "  - 主机: $HOST"
echo "  - 端口: $PORT"
echo "  - 模式: $([ "$PRODUCTION" = true ] && echo "生产" || echo "开发")"

echo -e "${YELLOW}[5/5] 启动服务器...${NC}"
echo ""

if [ "$PRODUCTION" = true ]; then
    # 生产模式：使用gunicorn
    echo -e "${GREEN}使用gunicorn启动服务器（生产模式）${NC}"
    
    # 检查并安装gunicorn
    if ! command -v gunicorn &> /dev/null; then
        echo "  安装gunicorn..."
        pip install gunicorn
    fi
    
    # 启动gunicorn
    cd server
    gunicorn -w 4 -b $HOST:$PORT --timeout 300 --access-logfile - --error-logfile - main:app
else
    # 开发模式：使用Flask开发服务器
    echo -e "${GREEN}使用Flask开发服务器启动${NC}"
    echo -e "${YELLOW}注意: 开发服务器不适合生产环境！${NC}"
    echo ""
    python3 server/main.py --host $HOST --port $PORT --debug
fi



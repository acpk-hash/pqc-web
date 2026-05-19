#!/bin/bash
set -e
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ALGO_DIR="$SCRIPT_DIR/../底层算法系统"

echo "=== 启动前端展示系统 ==="
echo "底层算法路径: $ALGO_DIR"

# 设置环境
export LD_LIBRARY_PATH="$ALGO_DIR/lib:$LD_LIBRARY_PATH"
export PYTHONPATH="$ALGO_DIR:$SCRIPT_DIR/server:$PYTHONPATH"
export PQC_LIB_PATH="$ALGO_DIR/lib"
export PQC_ANALYZER_PATH="$ALGO_DIR/estimator"

# 检查依赖
if ! python3 -c "import fastapi" 2>/dev/null; then
    echo "安装 Web 框架依赖..."
    pip3 install -r "$SCRIPT_DIR/requirements.txt" -q
fi

echo "服务地址: http://0.0.0.0:8081"
echo "按 Ctrl+C 停止"
echo ""

cd "$SCRIPT_DIR/server"
python3 -m uvicorn app:app --host 0.0.0.0 --port 8081

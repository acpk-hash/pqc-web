#!/bin/bash
set -e
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
LIB_DIR="$SCRIPT_DIR/lib"

echo "=== 后量子密码算法系统 安装程序 ==="
echo ""

# 检查 Python
if ! command -v python3 &>/dev/null; then
    echo "错误: 未找到 python3，请先安装 Python 3.8+"
    exit 1
fi

# 设置库路径
export LD_LIBRARY_PATH="$LIB_DIR:$LD_LIBRARY_PATH"

# 安装 Python 依赖
echo "[1/3] 安装 Python 依赖..."
pip3 install -r "$SCRIPT_DIR/requirements.txt" -q

# 验证库文件
echo "[2/3] 验证密码库..."
if [ -f "$LIB_DIR/libpqccore.so" ]; then
    echo "  ✓ libpqccore.so 已就绪"
else
    echo "  ✗ 错误: libpqccore.so 未找到"
    exit 1
fi

# 验证 Python 绑定
echo "[3/3] 验证 Python 绑定..."
PYTHONPATH="$SCRIPT_DIR:$PYTHONPATH" python3 -c "
import sys; sys.path.insert(0, '$SCRIPT_DIR')
from pqcrypto.engine import KeyEncapsulation
print('  ✓ pqcrypto 绑定正常')
" 2>/dev/null || echo "  ⚠ 绑定验证需要设置 LD_LIBRARY_PATH"

echo ""
echo "=== 安装完成 ==="
echo ""
echo "使用前请设置环境变量:"
echo "  export LD_LIBRARY_PATH=$LIB_DIR:\$LD_LIBRARY_PATH"
echo "  export PYTHONPATH=$SCRIPT_DIR:\$PYTHONPATH"
echo ""
echo "快速测试:"
echo "  python3 -c \"from core import run_kem; r=run_kem('ML-KEM-768'); print(f'KEM 测试: match={r.match}')\""

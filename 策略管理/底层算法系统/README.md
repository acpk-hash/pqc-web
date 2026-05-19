# 后量子密码核心算法系统 — 策略管理模块

## 概述

本系统为自研后量子密码算法运行环境，提供格基、编码基、哈希基等多类后量子密码算法的统一调用接口。

## 目录结构

```
├── lib/              自研密码核心库 (libpqccore)
├── pqcrypto/         Python 密码绑定层
├── core/             算法引擎与策略管理逻辑
├── install.sh        一键安装脚本
└── README.md
```

## 支持的算法

### KEM (密钥封装)
- ML-KEM-512/768/1024 (格基, NIST Level 1/3/5)
- FrodoKEM-640/976/1344 (格基, NIST Level 1/3/5)
- Classic-McEliece (编码基, NIST Level 1/3/5)
- BIKE-L1/L3/L5 (编码基, NIST Level 1/3/5)

### 数字签名
- ML-DSA-44/65/87 (格基, NIST Level 2/3/5)
- Falcon-512/1024 (格基, NIST Level 1/5)
- SLH-DSA (哈希基, NIST Level 1/3/5)
- MAYO-1/2/3/5 (多变量, NIST Level 1/3/5)

### 高级密码原语
- 同态加密 (BFV/CKKS/BGV)
- 零知识证明 (格基/哈希基)
- 混合密钥交换 (X25519 + ML-KEM)
- 门限签名 (t-of-n)

## 安装

```bash
chmod +x install.sh
./install.sh
```

## 使用示例

```python
import os
os.environ["LD_LIBRARY_PATH"] = "./lib:" + os.environ.get("LD_LIBRARY_PATH", "")

from core import run_kem, run_signature

# KEM 密钥封装
result = run_kem("ML-KEM-768")
print(f"密钥匹配: {result.match}, 耗时: {result.keygen_ms:.2f}ms")

# 数字签名
sig_result = run_signature("ML-DSA-65", message=b"Hello PQC")
print(f"签名验证: {sig_result.verified}")
```

## 技术规格

- 核心库: libpqccore (C 语言实现, 23MB)
- Python 绑定: pqcrypto (ctypes 接口)
- 支持平台: Linux x86_64
- Python 版本: 3.8+

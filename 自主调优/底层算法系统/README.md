# 后量子密码核心算法系统 — 安全验证与调优模块

## 概述

本系统为自研后量子密码算法运行环境，提供安全属性验证、路径测试、参数调优、性能基准等功能的底层算法支撑。

## 安装

```bash
chmod +x install.sh && ./install.sh
```

## 核心功能

- 安全属性形式化验证 (机密性/认证性/前向安全)
- 协议执行路径覆盖测试 (目标 ≥ 92%)
- 密码参数灵敏度分析与调优
- 多算法性能基准对比测试
- KEM/签名算法执行与验证

## 使用示例

```python
from core import run_kem, run_signature
from core.tuning_engine import verify_security_properties, run_benchmark

# 安全属性验证
result = verify_security_properties("tls13-pq", ["confidentiality", "authentication"])

# 性能基准
bench = run_benchmark(["ML-KEM-768", "ML-DSA-65"], iterations=10)
```

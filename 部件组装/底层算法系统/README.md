# 后量子密码核心算法系统 — 协议组装模块

## 概述

本系统为自研后量子密码算法运行环境，提供协议组件库管理、模板装配、依赖检测等功能的底层算法支撑。

## 安装

```bash
chmod +x install.sh && ./install.sh
```

## 核心功能

- 密码组件多维筛选 (按类别/协议/等级/假设)
- 协议模板装配 (TLS 1.3 / IKEv2 / SSH / SIGMA)
- 依赖环路检测 (DFS 图算法)
- 迁移策略生成 (经典→后量子)
- KEM/签名算法执行与验证

## 使用示例

```python
from core import run_kem
from core.assembly_engine import filter_components, assemble_protocol

# 筛选 NIST Level 3 的 KEM 组件
components = filter_components(security_level=3, algorithm_category="kem")

# 执行 KEM 验证
result = run_kem("ML-KEM-768")
```

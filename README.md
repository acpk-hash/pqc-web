# 后量子密码协议平台 (PQC Protocol Platform)

## 在线访问

| 项目 | 域名 |
|------|------|
| 策略管理平台 | https://pqc-policy.acprtech.com |
| 协议组装平台 | https://pqc-assembly.acprtech.com |
| 安全验证与调优平台 | https://pqc-tuning.acprtech.com |

## 部署命令

### 环境要求
- Linux x86_64
- Python 3.8+
- pip

### 一键部署

```bash
# 克隆仓库
git clone https://github.com/acpk-hash/pqc-web.git
cd pqc-web

# 安装依赖（三个项目共用）
pip install fastapi uvicorn pydantic

# 启动策略管理平台 (端口 8080)
cd 策略管理/底层算法系统 && bash install.sh
cd ../前端展示系统 && bash start.sh &

# 启动协议组装平台 (端口 8081)
cd ../../部件组装/底层算法系统 && bash install.sh
cd ../前端展示系统 && bash start.sh &

# 启动安全验证与调优平台 (端口 8082)
cd ../../自主调优/底层算法系统 && bash install.sh
cd ../前端展示系统 && bash start.sh &
```

### 使用 Cloudflare Tunnel 暴露到公网

```bash
# 安装 cloudflared
# 配置 config.yml 指向三个端口
cloudflared tunnel --config cloudflared-config.yml run
```

## 项目结构

```
├── 策略管理/           # 抗量子密码策略管理平台
│   ├── 底层算法系统/   # 核心密码库 + Python 绑定 + 算法引擎
│   └── 前端展示系统/   # FastAPI 服务 + Web 前端
├── 部件组装/           # 后量子密码协议组装平台
│   ├── 底层算法系统/
│   └── 前端展示系统/
├── 自主调优/           # 密码协议安全验证与调优系统
│   ├── 底层算法系统/
│   └── 前端展示系统/
├── 项目总览.md         # 详细项目文档
└── cloudflared-config.yml  # Tunnel 配置
```

## 技术规格

- 支持 18 种后量子密码算法，36 组参数集
- KEM: ML-KEM, FrodoKEM, Classic-McEliece, BIKE
- 签名: ML-DSA, Falcon, SLH-DSA, MAYO
- 高级原语: 同态加密, 零知识证明, 混合KEM, 门限签名
- NIST Level 1-5 全覆盖
- 21 种困难假设

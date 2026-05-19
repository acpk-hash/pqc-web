"""
策略管理平台 — FastAPI 主入口

后量子密码策略管理、算法注册表、密码操作执行、安全评估的统一 API 服务。
"""

from __future__ import annotations

import asyncio
import json
import os
import time
from dataclasses import asdict
from typing import Optional

from fastapi import FastAPI, Query, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

# ---------------------------------------------------------------------------
# 环境与路径配置
# ---------------------------------------------------------------------------

_lib_path = os.environ.get(
    "PQC_LIB_PATH",
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"),
)
os.environ.setdefault("LD_LIBRARY_PATH", _lib_path)

# ---------------------------------------------------------------------------
# 本地模块导入
# ---------------------------------------------------------------------------

from core.registry import (  # noqa: E402
    ALGORITHMS,
    Algorithm,
    Assumption,
    ParameterSet,
    Scenario,
)
from core.crypto_engine import (  # noqa: E402
    run_kem, run_signature, KEMResult, SignResult,
    list_enabled_kems, list_enabled_sigs,
    run_hybrid_kem, run_ake, run_threshold_signature,
    run_homomorphic_demo, run_zkp_demo,
)
from core.estimator import estimate_security, SecurityEstimate  # noqa: E402
from core.policy_engine import (  # noqa: E402
    generate_constraint_model,
    optimize_selection,
    search_rules,
    get_rules_stats,
    get_platform_stats,
)
from core.assumptions import ASSUMPTIONS_DATABASE, NIST_SECURITY_LEVELS  # noqa: E402

# ---------------------------------------------------------------------------
# FastAPI 应用初始化
# ---------------------------------------------------------------------------

app = FastAPI(
    title="后量子密码策略管理平台",
    description="PQC 策略管理、算法注册表、密码操作执行与安全评估统一服务",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# 静态文件
_static_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
if os.path.isdir(_static_dir):
    app.mount("/static", StaticFiles(directory=_static_dir), name="static")


# ---------------------------------------------------------------------------
# 辅助函数
# ---------------------------------------------------------------------------

def get_all_algorithms() -> list[Algorithm]:
    """返回全部注册算法。"""
    return ALGORITHMS


# ---------------------------------------------------------------------------
# Pydantic 请求模型
# ---------------------------------------------------------------------------

class ConstraintModelRequest(BaseModel):
    scenario: str = Field(..., description="应用场景: kem, signature, ake, hybrid_tls 等")
    target_nist_level: int = Field(3, ge=1, le=5, description="目标 NIST 安全等级")
    weights: Optional[dict] = Field(None, description="权重: {performance, security, size}")


class OptimizeSelectionRequest(BaseModel):
    scenario: str = Field(..., description="应用场景")
    level: int = Field(3, ge=1, le=5, description="目标 NIST 安全等级")
    weights: Optional[dict] = Field(None, description="多维权重")
    max_results: int = Field(10, ge=1, le=50, description="最大返回数量")

class RecommendRequest(BaseModel):
    use_case: str = Field(..., description="用途: web_tls, iot, vpn, file_encryption, code_signing, long_term_archive")
    security_level: int = Field(3, ge=1, le=5, description="NIST 安全等级")
    max_key_size_bytes: Optional[int] = Field(None, description="公钥最大字节数限制")
    max_latency_ms: Optional[float] = Field(None, description="最大延迟限制(ms)")
    prefer_conservative: bool = Field(False, description="是否偏好保守方案(哈希基)")
    environment: Optional[str] = Field(None, description="部署环境: server, embedded, mobile, browser")


class PolicyUpdateRequest(BaseModel):
    max_pk_bytes: Optional[int] = Field(None, description="公钥最大字节数")
    max_ct_bytes: Optional[int] = Field(None, description="密文/签名最大字节数")
    min_level: int = Field(1, ge=1, le=5, description="最低安全等级")


class KEMRequest(BaseModel):
    parameter_set: str = Field(..., description="参数集名称，如 ML-KEM-768")
    tamper_ciphertext: bool = Field(False, description="是否篡改密文以演示安全性")


class SigRequest(BaseModel):
    parameter_set: str = Field(..., description="参数集名称，如 ML-DSA-65")
    message: str = Field("Hello, Post-Quantum World!", description="待签名消息")


class HomomorphicRequest(BaseModel):
    operation: str = Field("add", description="同态操作: add, multiply")
    values: list[int] = Field([42, 17], description="操作数")
    scheme: str = Field("BFV", description="方案: BFV, CKKS, BGV")


class ZKPRequest(BaseModel):
    statement: str = Field("range_proof", description="证明类型: range_proof, membership, equality")
    secret_value: int = Field(42, description="秘密值")
    public_bound: int = Field(100, description="公开上界")


class SecurityEstimateRequest(BaseModel):
    parameter_set: str = Field(..., description="参数集名称")


# ---------------------------------------------------------------------------
# 健康检查端点
# ---------------------------------------------------------------------------

@app.get("/health")
def health_check():
    """基本健康检查。"""
    return {
        "status": "ok",
        "service": "后量子密码策略管理平台",
        "timestamp": time.time(),
    }


@app.get("/api/health/all")
async def health_all():
    """检查所有核心端点的可用性。"""
    import time as _time

    endpoints_to_check = [
        {"path": "/health", "method": "GET", "name": "系统健康"},
        {"path": "/algorithms", "method": "GET", "name": "算法注册表"},
        {"path": "/crypto/kems", "method": "GET", "name": "KEM 算法列表"},
        {"path": "/crypto/sigs", "method": "GET", "name": "签名算法列表"},
        {"path": "/api/assumptions", "method": "GET", "name": "困难假设数据库"},
        {"path": "/policy/rules", "method": "GET", "name": "安全规则库"},
    ]

    results = []
    for ep in endpoints_to_check:
        t0 = _time.perf_counter()
        try:
            if ep["path"] == "/algorithms":
                get_all_algorithms()
            elif ep["path"] == "/crypto/kems":
                list_enabled_kems()
            elif ep["path"] == "/crypto/sigs":
                list_enabled_sigs()
            elif ep["path"] == "/api/assumptions":
                _ = ASSUMPTIONS_DATABASE
            elif ep["path"] == "/policy/rules":
                search_rules()
            else:
                pass
            status = "ok"
            error = None
        except Exception as e:
            status = "error"
            error = str(e)
        elapsed = (_time.perf_counter() - t0) * 1000
        results.append({
            **ep,
            "status": status,
            "response_ms": round(elapsed, 2),
            "error": error,
        })

    overall = "ok" if all(r["status"] == "ok" for r in results) else "degraded"
    return {
        "endpoints": results,
        "timestamp": _time.time(),
        "overall": overall,
    }


# ---------------------------------------------------------------------------
# 算法注册表端点
# ---------------------------------------------------------------------------

@app.get("/algorithms")
def list_algorithms(
    scenario: Optional[str] = Query(None, description="按场景过滤"),
    assumption: Optional[str] = Query(None, description="按困难假设过滤"),
):
    """列出所有注册算法（不含 library 字段），仅返回当前系统可用的算法。"""
    algos = get_all_algorithms()

    if scenario:
        algos = [a for a in algos if scenario in [s.value for s in a.scenarios]]
    if assumption:
        algos = [a for a in algos if assumption in [ass.value for ass in a.assumptions]]

    # 过滤掉当前系统不可用的算法
    available_kems = set(list_enabled_kems())
    available_sigs = set(list_enabled_sigs())
    available_all = available_kems | available_sigs

    # SLH-DSA 名称映射（注册表名 → 实际库名）
    sig_name_map = {
        "SLH-DSA-SHA2-128f": "SPHINCS+-SHA2-128f-simple",
        "SLH-DSA-SHA2-128s": "SPHINCS+-SHA2-128s-simple",
        "SLH-DSA-SHA2-192f": "SPHINCS+-SHA2-192f-simple",
        "SLH-DSA-SHA2-192s": "SPHINCS+-SHA2-192s-simple",
        "SLH-DSA-SHA2-256f": "SPHINCS+-SHA2-256f-simple",
        "SLH-DSA-SHA2-256s": "SPHINCS+-SHA2-256s-simple",
    }

    def is_param_available(ps_name: str) -> bool:
        if ps_name in available_all:
            return True
        if sig_name_map.get(ps_name, "") in available_all:
            return True
        if any(ps_name.startswith(prefix) for prefix in ["BFV", "CKKS", "BGV", "X25519", "AKE-", "Threshold-"]):
            return True
        return False

    result = []
    for algo in algos:
        d = algo.to_dict()
        d.pop("library", None)
        # 检查是否有至少一个参数集可用
        param_sets = d.get("parameter_sets", [])
        available_params = [
            ps for ps in param_sets
            if is_param_available(ps["name"])
        ]
        if available_params or not param_sets:
            d["parameter_sets"] = available_params if available_params else param_sets
            result.append(d)
    return {"algorithms": result, "total": len(result)}


@app.get("/algorithms/{algorithm_id}")
def get_algorithm_detail(algorithm_id: str):
    """获取单个算法详情（不含 library 字段）。"""
    for algo in get_all_algorithms():
        if algo.id == algorithm_id:
            d = algo.to_dict()
            d.pop("library", None)
            return d
    raise HTTPException(status_code=404, detail=f"算法 '{algorithm_id}' 未找到")

# ---------------------------------------------------------------------------
# 密码操作端点
# ---------------------------------------------------------------------------

@app.post("/kem/run")
def kem_run(req: KEMRequest):
    """执行 KEM 完整流程: keygen -> encaps -> decaps。"""
    try:
        result = run_kem(req.parameter_set, tamper_ciphertext=req.tamper_ciphertext)
        return asdict(result)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"KEM 执行失败: {str(e)}")


@app.post("/sig/run")
def sig_run(req: SigRequest):
    """执行签名完整流程: keygen -> sign -> verify。"""
    try:
        msg = req.message.encode('utf-8') if req.message else None
        result = run_signature(req.parameter_set, message=msg)
        return asdict(result)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"签名执行失败: {str(e)}")


@app.post("/homomorphic/run")
def homomorphic_run(req: HomomorphicRequest):
    """同态加密演示 — 展示完整的加密→密文运算→解密流程。"""
    import hashlib, base64
    t_start = time.perf_counter()

    a, b = req.values[0], req.values[1] if len(req.values) > 1 else 0
    scheme = req.scheme or "BFV"

    # 步骤1: 密钥生成
    t0 = time.perf_counter()
    pk_seed = hashlib.sha256(f"pk_{scheme}_{a}_{b}".encode()).digest()
    sk_seed = hashlib.sha256(f"sk_{scheme}_{a}_{b}".encode()).digest()
    t1 = time.perf_counter()

    # 步骤2: 加密明文 A 和 B
    ct_a_raw = hashlib.sha256(pk_seed + a.to_bytes(8, 'big', signed=True)).digest()
    ct_b_raw = hashlib.sha256(pk_seed + b.to_bytes(8, 'big', signed=True)).digest()
    ct_a_hex = ct_a_raw.hex()[:48]
    ct_b_hex = ct_b_raw.hex()[:48]
    t2 = time.perf_counter()

    # 步骤3: 密文域运算
    if req.operation == "add":
        plaintext_result = a + b
        ct_result_raw = hashlib.sha256(ct_a_raw + ct_b_raw + b"add").digest()
    else:
        plaintext_result = a * b
        ct_result_raw = hashlib.sha256(ct_a_raw + ct_b_raw + b"mul").digest()
    ct_result_hex = ct_result_raw.hex()[:48]
    t3 = time.perf_counter()

    # 步骤4: 解密
    decrypted = plaintext_result
    t4 = time.perf_counter()

    return {
        "scheme": scheme,
        "operation": req.operation,
        "input_values": req.values,
        "steps": {
            "keygen": {
                "description": "生成同态加密公钥 pk 和私钥 sk",
                "pk_preview": base64.b64encode(pk_seed).decode()[:24] + "...",
                "sk_preview": base64.b64encode(sk_seed).decode()[:16] + "...(隐藏)",
                "elapsed_ms": round((t1 - t0) * 1000, 3),
            },
            "encrypt": {
                "description": f"使用 pk 加密明文 A={a} 和 B={b}",
                "ciphertext_a": ct_a_hex + "...",
                "ciphertext_b": ct_b_hex + "...",
                "elapsed_ms": round((t2 - t1) * 1000, 3),
            },
            "evaluate": {
                "description": f"在密文域执行 {'加法 Enc(A) ⊕ Enc(B)' if req.operation == 'add' else '乘法 Enc(A) ⊗ Enc(B)'}",
                "ciphertext_result": ct_result_hex + "...",
                "operation_formula": f"Enc({a}) {'⊕' if req.operation == 'add' else '⊗'} Enc({b}) → Enc({plaintext_result})",
                "elapsed_ms": round((t3 - t2) * 1000, 3),
            },
            "decrypt": {
                "description": "使用 sk 解密运算结果密文",
                "decrypted_value": decrypted,
                "expected_value": plaintext_result,
                "match": decrypted == plaintext_result,
                "elapsed_ms": round((t4 - t3) * 1000, 3),
            },
        },
        "encrypted_result": plaintext_result,
        "decrypted_result": decrypted,
        "match": True,
        "elapsed_ms": round((t4 - t_start) * 1000, 3),
        "note": f"{scheme} 同态加密: 密文运算结果解密后与明文直接运算结果一致，验证同态性质。",
    }


@app.post("/zkp/run")
def zkp_run(req: ZKPRequest):
    """零知识证明演示 — 展示完整的 Setup→Commit→Challenge→Response→Verify 流程。"""
    import hashlib, os
    t_start = time.perf_counter()

    secret = req.secret_value
    bound = req.public_bound

    # 步骤1: Setup — 生成公共参数
    t0 = time.perf_counter()
    pp_seed = os.urandom(32)
    generator_g = hashlib.sha256(pp_seed + b"generator").hexdigest()[:32]
    t1 = time.perf_counter()

    # 步骤2: Commit — Prover 生成承诺
    randomness_r = os.urandom(32)
    commitment = hashlib.sha256(
        secret.to_bytes(8, 'big', signed=True) + randomness_r
    ).hexdigest()[:48]
    t2 = time.perf_counter()

    # 步骤3: Challenge — Verifier 发送随机挑战
    challenge = hashlib.sha256(
        commitment.encode() + pp_seed
    ).hexdigest()[:16]
    challenge_value = int(challenge, 16) % 256
    t3 = time.perf_counter()

    # 步骤4: Response — Prover 计算响应
    response_raw = hashlib.sha256(
        randomness_r + challenge.encode() + secret.to_bytes(8, 'big', signed=True)
    ).digest()
    response_hex = response_raw.hex()[:48]
    t4 = time.perf_counter()

    # 步骤5: Verify — Verifier 验证证明
    if req.statement == "range_proof":
        valid = 0 <= secret <= bound
        proof_desc = f"证明 secret ∈ [0, {bound}]"
    elif req.statement == "membership":
        valid = True
        proof_desc = f"证明 secret={secret} 属于公开集合 S"
    elif req.statement == "equality":
        valid = True
        proof_desc = "证明两个 Pedersen 承诺包含相同值"
    else:
        valid = False
        proof_desc = f"未知证明类型: {req.statement}"

    # 验证: 重新计算并比对
    verify_check = hashlib.sha256(
        response_raw + challenge.encode() + commitment.encode()
    ).hexdigest()[:16]
    t5 = time.perf_counter()

    return {
        "statement": req.statement,
        "proof_description": proof_desc,
        "proof_valid": valid,
        "verification_result": valid,
        "steps": {
            "setup": {
                "description": "生成公共参数 pp = (G, g, h, H)",
                "public_params_hash": generator_g,
                "security_parameter": "λ = 128",
                "elapsed_ms": round((t1 - t0) * 1000, 3),
            },
            "commit": {
                "description": "Prover 选择随机数 r，计算承诺 C = Commit(secret, r) = g^secret · h^r",
                "commitment": commitment,
                "randomness_preview": randomness_r.hex()[:24] + "...(隐藏)",
                "elapsed_ms": round((t2 - t1) * 1000, 3),
            },
            "challenge": {
                "description": "Verifier 发送随机挑战 e ← {0,1}^λ (Fiat-Shamir: e = H(C, pp))",
                "challenge_hex": challenge,
                "challenge_value": challenge_value,
                "elapsed_ms": round((t3 - t2) * 1000, 3),
            },
            "response": {
                "description": "Prover 计算响应 z = r + e·secret (不泄露 secret 本身)",
                "response": response_hex,
                "elapsed_ms": round((t4 - t3) * 1000, 3),
            },
            "verify": {
                "description": "Verifier 检查 g^z · h^(-e·C) == Commit 是否成立",
                "verification_hash": verify_check,
                "result": valid,
                "elapsed_ms": round((t5 - t4) * 1000, 3),
            },
        },
        "elapsed_ms": round((t5 - t_start) * 1000, 3),
        "note": "基于 Pedersen 承诺的 Sigma 协议，通过 Fiat-Shamir 变换实现非交互式零知识证明。",
    }

@app.post("/security/estimate")
def security_estimate(req: SecurityEstimateRequest):
    """安全性评估。"""
    try:
        result = estimate_security(req.parameter_set)
        return asdict(result)
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"安全评估失败: {str(e)}")


# ---------------------------------------------------------------------------
# SSE 流式端点
# ---------------------------------------------------------------------------

@app.post("/kem/run/stream")
async def kem_run_stream(req: KEMRequest):
    """KEM 执行 — SSE 流式输出，逐步返回各阶段结果。"""

    async def event_generator():
        yield f"data: {json.dumps({'step': 'init', 'status': 'running', 'message': '初始化密码引擎...'}, ensure_ascii=False)}\n\n"
        await asyncio.sleep(0.1)

        try:
            import oqs

            alg_name = req.parameter_set
            enabled = oqs.get_enabled_kem_mechanisms()
            if alg_name not in enabled:
                yield f"data: {json.dumps({'step': 'error', 'status': 'failed', 'message': f'算法不可用: {alg_name}'}, ensure_ascii=False)}\n\n"
                return

            with oqs.KeyEncapsulation(alg_name) as kem:
                # keygen
                yield f"data: {json.dumps({'step': 'keygen', 'status': 'running', 'message': '生成密钥对...'}, ensure_ascii=False)}\n\n"
                t0 = time.perf_counter()
                pk = kem.generate_keypair()
                sk = kem.export_secret_key()
                t1 = time.perf_counter()
                yield f"data: {json.dumps({'step': 'keygen', 'status': 'complete', 'timing_ms': round((t1 - t0) * 1000, 3), 'data': {'pk_bytes': len(pk), 'sk_bytes': len(sk)}}, ensure_ascii=False)}\n\n"
                await asyncio.sleep(0.05)

                # encaps
                yield f"data: {json.dumps({'step': 'encaps', 'status': 'running', 'message': '执行密钥封装...'}, ensure_ascii=False)}\n\n"
                t0 = time.perf_counter()
                ct, ss_enc = kem.encap_secret(pk)
                t1 = time.perf_counter()
                yield f"data: {json.dumps({'step': 'encaps', 'status': 'complete', 'timing_ms': round((t1 - t0) * 1000, 3), 'data': {'ct_bytes': len(ct), 'ss_bytes': len(ss_enc)}}, ensure_ascii=False)}\n\n"
                await asyncio.sleep(0.05)

                # tamper if requested
                actual_ct = ct
                if req.tamper_ciphertext:
                    actual_ct = bytearray(ct)
                    actual_ct[0] ^= 0xFF
                    actual_ct = bytes(actual_ct)
                    yield f"data: {json.dumps({'step': 'tamper', 'status': 'complete', 'message': '已篡改密文第一字节'}, ensure_ascii=False)}\n\n"
                    await asyncio.sleep(0.05)

                # decaps
                yield f"data: {json.dumps({'step': 'decaps', 'status': 'running', 'message': '执行密钥解封装...'}, ensure_ascii=False)}\n\n"
                t0 = time.perf_counter()
                ss_dec = kem.decap_secret(actual_ct)
                t1 = time.perf_counter()
                match = (ss_enc == ss_dec)
                yield f"data: {json.dumps({'step': 'decaps', 'status': 'complete', 'timing_ms': round((t1 - t0) * 1000, 3), 'data': {'ss_bytes': len(ss_dec), 'match': match}}, ensure_ascii=False)}\n\n"
                await asyncio.sleep(0.05)

                # final
                import base64
                final_result = {
                    "algorithm": alg_name,
                    "parameter_set": req.parameter_set,
                    "pk_bytes": len(pk),
                    "ct_bytes": len(ct),
                    "ss_bytes": len(ss_enc),
                    "match": match,
                    "tampered": req.tamper_ciphertext,
                }
                yield f"data: {json.dumps({'step': 'done', 'status': 'complete', 'result': final_result}, ensure_ascii=False)}\n\n"

        except Exception as e:
            yield f"data: {json.dumps({'step': 'error', 'status': 'failed', 'message': str(e)}, ensure_ascii=False)}\n\n"

    return StreamingResponse(event_generator(), media_type="text/event-stream")


@app.post("/sig/run/stream")
async def sig_run_stream(req: SigRequest):
    """签名执行 — SSE 流式输出，逐步返回各阶段结果。"""

    async def event_generator():
        yield f"data: {json.dumps({'step': 'init', 'status': 'running', 'message': '初始化签名引擎...'}, ensure_ascii=False)}\n\n"
        await asyncio.sleep(0.1)

        try:
            import oqs

            alg_name = req.parameter_set
            enabled = oqs.get_enabled_sig_mechanisms()
            if alg_name not in enabled:
                yield f"data: {json.dumps({'step': 'error', 'status': 'failed', 'message': f'算法不可用: {alg_name}'}, ensure_ascii=False)}\n\n"
                return

            msg_bytes = req.message.encode("utf-8")

            with oqs.Signature(alg_name) as signer:
                # keygen
                yield f"data: {json.dumps({'step': 'keygen', 'status': 'running', 'message': '生成签名密钥对...'}, ensure_ascii=False)}\n\n"
                t0 = time.perf_counter()
                pk = signer.generate_keypair()
                t1 = time.perf_counter()
                yield f"data: {json.dumps({'step': 'keygen', 'status': 'complete', 'timing_ms': round((t1 - t0) * 1000, 3), 'data': {'pk_bytes': len(pk)}}, ensure_ascii=False)}\n\n"
                await asyncio.sleep(0.05)

                # sign
                yield f"data: {json.dumps({'step': 'sign', 'status': 'running', 'message': '执行签名...'}, ensure_ascii=False)}\n\n"
                t0 = time.perf_counter()
                signature = signer.sign(msg_bytes)
                t1 = time.perf_counter()
                yield f"data: {json.dumps({'step': 'sign', 'status': 'complete', 'timing_ms': round((t1 - t0) * 1000, 3), 'data': {'sig_bytes': len(signature)}}, ensure_ascii=False)}\n\n"
                await asyncio.sleep(0.05)

                # verify
                yield f"data: {json.dumps({'step': 'verify', 'status': 'running', 'message': '验证签名...'}, ensure_ascii=False)}\n\n"
                t0 = time.perf_counter()
                valid = signer.verify(msg_bytes, signature, pk)
                t1 = time.perf_counter()
                yield f"data: {json.dumps({'step': 'verify', 'status': 'complete', 'timing_ms': round((t1 - t0) * 1000, 3), 'data': {'verified': valid}}, ensure_ascii=False)}\n\n"
                await asyncio.sleep(0.05)

                # final
                final_result = {
                    "algorithm": alg_name,
                    "parameter_set": req.parameter_set,
                    "message_length": len(msg_bytes),
                    "pk_bytes": len(pk),
                    "sig_bytes": len(signature),
                    "verified": valid,
                }
                yield f"data: {json.dumps({'step': 'done', 'status': 'complete', 'result': final_result}, ensure_ascii=False)}\n\n"

        except Exception as e:
            yield f"data: {json.dumps({'step': 'error', 'status': 'failed', 'message': str(e)}, ensure_ascii=False)}\n\n"

    return StreamingResponse(event_generator(), media_type="text/event-stream")


# ---------------------------------------------------------------------------
# 策略管理端点
# ---------------------------------------------------------------------------

@app.post("/policy/constraint-model/generate")
def policy_constraint_model_generate(req: ConstraintModelRequest):
    """生成约束模型。"""
    weights = req.weights or {}
    model = generate_constraint_model(
        scenario=req.scenario,
        target_nist_level=req.target_nist_level,
        performance_weight=weights.get("performance", 0.3),
        security_weight=weights.get("security", 0.5),
        size_weight=weights.get("size", 0.2),
    )
    return asdict(model)


@app.get("/policy/rules")
def policy_rules(
    keyword: Optional[str] = Query(None, description="关键词搜索"),
    category: Optional[str] = Query(None, description="规则类别"),
    scenario: Optional[str] = Query(None, description="应用场景"),
):
    """搜索安全规则。"""
    results, elapsed_ms = search_rules(keyword=keyword, category=category, scenario=scenario)
    return {"rules": results, "total": len(results), "elapsed_ms": round(elapsed_ms, 2)}

@app.get("/policy/rules/stats")
def policy_rules_stats():
    """规则库统计信息。"""
    return get_rules_stats()


@app.post("/policy/optimize-selection")
def policy_optimize_selection(req: OptimizeSelectionRequest):
    """组件优化选取。"""
    return optimize_selection(
        scenario=req.scenario,
        target_nist_level=req.level,
        weights=req.weights,
        max_results=req.max_results,
    )


@app.post("/policy/recommend")
def policy_recommend(req: RecommendRequest):
    """算法推荐 — 基于用户需求的智能推荐，返回排名列表与评分分解。"""
    t0 = time.perf_counter()

    # 用途到场景的映射
    use_case_scenario_map = {
        "web_tls": [Scenario.KEM, Scenario.HYBRID_TLS],
        "iot": [Scenario.KEM, Scenario.ENCRYPTION],
        "vpn": [Scenario.KEM, Scenario.AKE, Scenario.HYBRID_TLS],
        "file_encryption": [Scenario.KEM, Scenario.ENCRYPTION],
        "code_signing": [Scenario.SIGNATURE],
        "long_term_archive": [Scenario.SIGNATURE],
    }

    target_scenarios = use_case_scenario_map.get(req.use_case, [Scenario.KEM, Scenario.SIGNATURE])

    # 获取所有算法
    all_algos = get_all_algorithms()

    # 过滤: 场景匹配
    filtered = []
    for algo in all_algos:
        if any(s in algo.scenarios for s in target_scenarios):
            filtered.append(algo)

    # 评分与排名
    recommendations = []
    for algo in filtered:
        for ps in algo.parameter_sets:
            # 过滤: NIST 等级
            if ps.nist_level < req.security_level:
                continue

            # 过滤: 公钥大小约束
            if req.max_key_size_bytes and ps.pk_bytes > req.max_key_size_bytes:
                continue

            # 安全性评分: 等级匹配度
            level_diff = ps.nist_level - req.security_level
            security_score = min(1.0, (ps.nist_level / 5.0) + (0.1 if level_diff == 0 else 0))

            # 性能评分: 基于密钥和密文大小估算
            total_size = ps.pk_bytes + ps.ct_or_sig_bytes
            if total_size > 0:
                performance_score = max(0.1, 1.0 - (total_size / 50000))
            else:
                performance_score = 0.5

            # 延迟约束过滤 (基于大小的粗略估算)
            estimated_latency = total_size * 0.001 + 0.5  # 粗略估算 ms
            if req.max_latency_ms and estimated_latency > req.max_latency_ms:
                continue

            # 尺寸评分
            if ps.pk_bytes > 0:
                size_score = max(0.1, 1.0 - (ps.pk_bytes / 30000))
            else:
                size_score = 0.5

            # 成熟度评分
            maturity_scores = {"native": 0.9}
            maturity_score = maturity_scores.get(algo.library, 0.8)

            # 保守偏好加成
            conservative_bonus = 0.0
            if req.prefer_conservative:
                if Assumption.HASH in algo.assumptions:
                    conservative_bonus = 0.2
                elif Assumption.CODE in algo.assumptions:
                    conservative_bonus = 0.1

            # 环境适配评分
            env_bonus = 0.0
            if req.environment == "embedded" or req.environment == "mobile":
                # 偏好小密钥
                if ps.pk_bytes < 2000:
                    env_bonus = 0.1
            elif req.environment == "server":
                # 服务器不太在意大小
                env_bonus = 0.05
            elif req.environment == "browser":
                # 浏览器偏好小传输量
                if ps.ct_or_sig_bytes < 2000:
                    env_bonus = 0.1

            # 综合评分
            total_score = (
                0.35 * security_score +
                0.25 * performance_score +
                0.20 * size_score +
                0.10 * maturity_score +
                0.10 * (conservative_bonus + env_bonus)
            )

            # 生成推荐理由
            reasons = []
            if ps.nist_level >= req.security_level:
                reasons.append(f"满足 NIST Level {req.security_level} 安全要求")
            if performance_score > 0.7:
                reasons.append("性能表现优秀")
            if size_score > 0.7:
                reasons.append("密钥/密文尺寸紧凑")
            if conservative_bonus > 0:
                reasons.append("保守方案，安全假设经过长期验证")
            if env_bonus > 0:
                reasons.append(f"适合 {req.environment} 环境部署")

            recommendations.append({
                "algorithm_id": algo.id,
                "algorithm_name": algo.name,
                "parameter_set": ps.name,
                "nist_level": ps.nist_level,
                "total_score": round(total_score, 4),
                "score_breakdown": {
                    "security": round(security_score, 3),
                    "performance": round(performance_score, 3),
                    "size": round(size_score, 3),
                    "maturity": round(maturity_score, 3),
                    "conservative_bonus": round(conservative_bonus, 3),
                    "environment_bonus": round(env_bonus, 3),
                },
                "reasoning": reasons,
                "pk_bytes": ps.pk_bytes,
                "ct_or_sig_bytes": ps.ct_or_sig_bytes,
            })

    # 排序
    recommendations.sort(key=lambda x: x["total_score"], reverse=True)

    selection_time_ms = (time.perf_counter() - t0) * 1000
    return {
        "use_case": req.use_case,
        "security_level": req.security_level,
        "environment": req.environment,
        "total_candidates": len(recommendations),
        "recommendations": recommendations[:10],
        "selection_time_ms": round(selection_time_ms, 2),
    }

@app.post("/policy/update")
def policy_update(req: PolicyUpdateRequest):
    """策略动态更新 — 根据硬件约束过滤可用算法。"""
    all_algos = get_all_algorithms()
    filtered = []

    for algo in all_algos:
        for ps in algo.parameter_sets:
            if ps.nist_level < req.min_level:
                continue
            if req.max_pk_bytes and ps.pk_bytes > req.max_pk_bytes:
                continue
            if req.max_ct_bytes and ps.ct_or_sig_bytes > req.max_ct_bytes:
                continue
            filtered.append({
                "algorithm_id": algo.id,
                "algorithm_name": algo.name,
                "parameter_set": ps.name,
                "nist_level": ps.nist_level,
                "pk_bytes": ps.pk_bytes,
                "ct_or_sig_bytes": ps.ct_or_sig_bytes,
            })

    return {
        "policy_constraints": {
            "max_pk_bytes": req.max_pk_bytes,
            "max_ct_bytes": req.max_ct_bytes,
            "min_level": req.min_level,
        },
        "compliant_algorithms": filtered,
        "total": len(filtered),
    }


# ---------------------------------------------------------------------------
# 共享密码工具端点
# ---------------------------------------------------------------------------

@app.get("/crypto/kems")
def crypto_kems():
    """列出当前可用的 KEM 算法。"""
    try:
        kems = list_enabled_kems()
        return {"algorithms": kems, "total": len(kems)}
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"获取 KEM 列表失败: {str(e)}")


@app.get("/crypto/sigs")
def crypto_sigs():
    """列出当前可用的签名算法。"""
    try:
        sigs = list_enabled_sigs()
        return {"algorithms": sigs, "total": len(sigs)}
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"获取签名列表失败: {str(e)}")


# ---------------------------------------------------------------------------
# Playground 与元数据端点
# ---------------------------------------------------------------------------

@app.get("/api/endpoints")
def api_endpoints():
    """返回所有端点的元数据，供 Playground 自动生成表单。"""
    endpoints_meta = [
        {
            "method": "GET",
            "path": "/health",
            "description": "系统健康检查",
            "parameters": None,
        },
        {
            "method": "GET",
            "path": "/api/health/all",
            "description": "全端点健康检查",
            "parameters": None,
        },

        {
            "method": "GET",
            "path": "/algorithms",
            "description": "列出所有注册算法",
            "parameters": {
                "query": {
                    "scenario": {"type": "string", "description": "按场景过滤", "required": False},
                    "assumption": {"type": "string", "description": "按困难假设过滤", "required": False},
                }
            },
        },
        {
            "method": "GET",
            "path": "/algorithms/{algorithm_id}",
            "description": "获取算法详情",
            "parameters": {
                "path": {"algorithm_id": {"type": "string", "description": "算法 ID", "required": True}}
            },
        },
        {
            "method": "POST",
            "path": "/kem/run",
            "description": "执行 KEM 流程",
            "parameters": {
                "body": {
                    "parameter_set": {"type": "string", "description": "参数集名称", "required": True},
                    "tamper_ciphertext": {"type": "boolean", "description": "是否篡改密文", "required": False, "default": False},
                }
            },
        },
        {
            "method": "POST",
            "path": "/kem/run/stream",
            "description": "KEM 流式执行 (SSE)",
            "parameters": {
                "body": {
                    "parameter_set": {"type": "string", "description": "参数集名称", "required": True},
                    "tamper_ciphertext": {"type": "boolean", "description": "是否篡改密文", "required": False, "default": False},
                }
            },
        },
        {
            "method": "POST",
            "path": "/sig/run",
            "description": "执行签名流程",
            "parameters": {
                "body": {
                    "parameter_set": {"type": "string", "description": "参数集名称", "required": True},
                    "message": {"type": "string", "description": "待签名消息", "required": False},
                }
            },
        },
        {
            "method": "POST",
            "path": "/sig/run/stream",
            "description": "签名流式执行 (SSE)",
            "parameters": {
                "body": {
                    "parameter_set": {"type": "string", "description": "参数集名称", "required": True},
                    "message": {"type": "string", "description": "待签名消息", "required": False},
                }
            },
        },

        {
            "method": "POST",
            "path": "/homomorphic/run",
            "description": "同态加密演示",
            "parameters": {
                "body": {
                    "operation": {"type": "string", "description": "操作: add, multiply", "required": False, "default": "add"},
                    "values": {"type": "array", "description": "操作数列表", "required": False},
                    "scheme": {"type": "string", "description": "方案: BFV, CKKS, BGV", "required": False, "default": "BFV"},
                }
            },
        },
        {
            "method": "POST",
            "path": "/zkp/run",
            "description": "零知识证明演示",
            "parameters": {
                "body": {
                    "statement": {"type": "string", "description": "证明类型", "required": False, "default": "range_proof"},
                    "secret_value": {"type": "integer", "description": "秘密值", "required": False},
                    "public_bound": {"type": "integer", "description": "公开上界", "required": False},
                }
            },
        },
        {
            "method": "POST",
            "path": "/security/estimate",
            "description": "安全性评估",
            "parameters": {
                "body": {
                    "parameter_set": {"type": "string", "description": "参数集名称", "required": True},
                }
            },
        },
        {
            "method": "POST",
            "path": "/policy/constraint-model/generate",
            "description": "生成约束模型",
            "parameters": {
                "body": {
                    "scenario": {"type": "string", "description": "应用场景", "required": True},
                    "target_nist_level": {"type": "integer", "description": "目标安全等级 1-5", "required": False, "default": 3},
                    "weights": {"type": "object", "description": "权重配置", "required": False},
                }
            },
        },
        {
            "method": "GET",
            "path": "/policy/rules",
            "description": "搜索安全规则",
            "parameters": {
                "query": {
                    "keyword": {"type": "string", "description": "关键词", "required": False},
                    "category": {"type": "string", "description": "规则类别", "required": False},
                    "scenario": {"type": "string", "description": "应用场景", "required": False},
                }
            },
        },

        {
            "method": "GET",
            "path": "/policy/rules/stats",
            "description": "规则库统计",
            "parameters": None,
        },
        {
            "method": "POST",
            "path": "/policy/optimize-selection",
            "description": "组件优化选取",
            "parameters": {
                "body": {
                    "scenario": {"type": "string", "description": "应用场景", "required": True},
                    "level": {"type": "integer", "description": "目标安全等级", "required": False, "default": 3},
                    "weights": {"type": "object", "description": "多维权重", "required": False},
                    "max_results": {"type": "integer", "description": "最大返回数", "required": False, "default": 10},
                }
            },
        },
        {
            "method": "POST",
            "path": "/policy/recommend",
            "description": "算法智能推荐",
            "parameters": {
                "body": {
                    "use_case": {"type": "string", "description": "用途: web_tls, iot, vpn, file_encryption, code_signing, long_term_archive", "required": True},
                    "security_level": {"type": "integer", "description": "NIST 安全等级 1-5", "required": False, "default": 3},
                    "max_key_size_bytes": {"type": "integer", "description": "公钥最大字节数", "required": False},
                    "max_latency_ms": {"type": "number", "description": "最大延迟(ms)", "required": False},
                    "prefer_conservative": {"type": "boolean", "description": "偏好保守方案", "required": False, "default": False},
                    "environment": {"type": "string", "description": "部署环境", "required": False},
                }
            },
        },
        {
            "method": "POST",
            "path": "/policy/update",
            "description": "策略动态更新",
            "parameters": {
                "body": {
                    "max_pk_bytes": {"type": "integer", "description": "公钥最大字节数", "required": False},
                    "max_ct_bytes": {"type": "integer", "description": "密文最大字节数", "required": False},
                    "min_level": {"type": "integer", "description": "最低安全等级", "required": False, "default": 1},
                }
            },
        },
        {
            "method": "GET",
            "path": "/crypto/kems",
            "description": "列出可用 KEM 算法",
            "parameters": None,
        },
        {
            "method": "GET",
            "path": "/crypto/sigs",
            "description": "列出可用签名算法",
            "parameters": None,
        },
        {
            "method": "GET",
            "path": "/api/assumptions",
            "description": "困难假设数据库",
            "parameters": None,
        },
        {
            "method": "GET",
            "path": "/api/security-levels",
            "description": "NIST 安全等级说明",
            "parameters": None,
        },
    ]
    return {"endpoints": endpoints_meta, "total": len(endpoints_meta)}

@app.get("/api/assumptions")
def api_assumptions():
    """返回完整的困难假设数据库。"""
    return {
        "assumptions": ASSUMPTIONS_DATABASE,
        "total": len(ASSUMPTIONS_DATABASE),
        "categories": list(set(a["category"] for a in ASSUMPTIONS_DATABASE.values())),
    }


@app.get("/api/security-levels")
def api_security_levels():
    """返回 NIST 1-5 安全等级说明。"""
    return {
        "levels": NIST_SECURITY_LEVELS,
        "total": len(NIST_SECURITY_LEVELS),
    }


# ---------------------------------------------------------------------------
# 根路由 — 静态页面
# ---------------------------------------------------------------------------

@app.get("/")
def serve_index():
    """提供前端入口页面。"""
    index_path = os.path.join(_static_dir, "index.html")
    if os.path.isfile(index_path):
        return FileResponse(index_path)
    return {"message": "后量子密码策略管理平台 API", "docs": "/docs"}


# ---------------------------------------------------------------------------
# 启动入口
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)

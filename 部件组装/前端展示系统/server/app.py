"""后量子密码协议组装平台 — FastAPI 主入口"""

from __future__ import annotations
import os, sys, json, time, asyncio
from dataclasses import asdict
from pathlib import Path
from typing import Optional
from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, StreamingResponse
from pydantic import BaseModel

_lib_path = os.environ.get("PQC_LIB_PATH", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "底层算法系统", "lib"))
os.environ.setdefault("LD_LIBRARY_PATH", _lib_path)

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from core.registry import Scenario, Assumption, get_all_algorithms, get_by_id, get_scenario_tree
from core.crypto_engine import (run_kem, run_signature, list_enabled_kems, list_enabled_sigs,
    run_hybrid_kem, run_ake, run_threshold_signature, run_homomorphic_demo, run_zkp_demo)
from core.estimator import estimate_security
from core.assembly_engine import (get_templates, filter_components, assemble_protocol,
    detect_dependency_cycles, generate_migration_plan)
from core.assumptions import ASSUMPTIONS_DATABASE, NIST_SECURITY_LEVELS

app = FastAPI(title="PQC Protocol Assembly Platform", description="后量子密码协议组装平台", version="1.0.0")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True, allow_methods=["*"], allow_headers=["*"])

STATIC_DIR = Path(__file__).parent / "static"


# ---------------------------------------------------------------------------
# Pydantic Models
# ---------------------------------------------------------------------------

class KEMRequest(BaseModel):
    parameter_set: str
    mode: str = "normal"  # normal, hybrid, ake
    hybrid_classical: Optional[str] = None
    ake_identity_a: Optional[str] = None
    ake_identity_b: Optional[str] = None


class SignRequest(BaseModel):
    parameter_set: str
    message: str = "Hello PQC"
    mode: str = "normal"  # normal, threshold
    threshold_n: Optional[int] = None
    threshold_t: Optional[int] = None


class HomomorphicRequest(BaseModel):
    scheme: str = "BFV"
    operation: str = "add"
    operands: list[int] = [42, 17]


class ZKPRequest(BaseModel):
    protocol: str = "lattice"
    statement: str = "range_proof"
    witness_hint: Optional[str] = None
    secret_value: Optional[int] = 42
    public_bound: Optional[int] = 100

class SecurityEstimateRequest(BaseModel):
    parameter_set: str
    attack_model: str = "quantum"


class ComponentFilterRequest(BaseModel):
    algorithm_category: Optional[str] = None
    protocol_type: Optional[str] = None
    security_level: Optional[int] = None
    assumption: Optional[str] = None
    max_pk_bytes: Optional[int] = None


class AssembleRequest(BaseModel):
    template_id: str
    assignments: dict[str, str]


class DependencyDetectRequest(BaseModel):
    protocol_components: Optional[list[str]] = None


class MigrationPlanRequest(BaseModel):
    current_algorithms: Optional[list[str]] = None
    target_scenario: str = "hybrid_tls"


# ---------------------------------------------------------------------------
# Static / Root
# ---------------------------------------------------------------------------

@app.get("/", include_in_schema=False)
def root():
    return FileResponse(STATIC_DIR / "index.html")


# ---------------------------------------------------------------------------
# Algorithm Endpoints
# ---------------------------------------------------------------------------

@app.get("/algorithms")
def list_algorithms(
    scenario: Optional[str] = Query(None, description="筛选场景"),
    assumption: Optional[str] = Query(None, description="筛选困难假设"),
):
    """列出所有算法，可按场景或困难假设筛选。仅返回当前系统可用的算法。"""
    algos = get_all_algorithms()

    # 获取可用算法列表
    available_kems = set(list_enabled_kems())
    available_sigs = set(list_enabled_sigs())
    available_all = available_kems | available_sigs
    sig_name_map = {
        "SLH-DSA-SHA2-128f": "SPHINCS+-SHA2-128f-simple",
        "SLH-DSA-SHA2-128s": "SPHINCS+-SHA2-128s-simple",
        "SLH-DSA-SHA2-192f": "SPHINCS+-SHA2-192f-simple",
        "SLH-DSA-SHA2-256f": "SPHINCS+-SHA2-256f-simple",
    }

    def is_available(ps_name):
        if ps_name in available_all:
            return True
        if sig_name_map.get(ps_name, "") in available_all:
            return True
        if any(ps_name.startswith(p) for p in ["BFV", "CKKS", "BGV", "X25519", "AKE-", "Threshold-"]):
            return True
        return False

    results = []
    for algo in algos:
        if scenario:
            try:
                s = Scenario(scenario)
                if s not in algo.scenarios:
                    continue
            except ValueError:
                pass
        if assumption:
            try:
                a = Assumption(assumption)
                if a not in algo.assumptions:
                    continue
            except ValueError:
                pass
        # 过滤不可用的参数集
        available_ps = [ps for ps in algo.parameter_sets if is_available(ps.name)]
        if not available_ps and algo.parameter_sets:
            continue
        item = {
            "id": algo.id,
            "name": algo.name,
            "description": algo.description,
            "scenarios": [s.value for s in algo.scenarios],
            "assumptions": [a.value for a in algo.assumptions],
            "parameter_sets": [
                {
                    "name": ps.name,
                    "nist_level": ps.nist_level,
                    "pk_bytes": ps.pk_bytes,
                    "sk_bytes": ps.sk_bytes,
                    "ct_or_sig_bytes": ps.ct_or_sig_bytes,
                    "ss_bytes": ps.ss_bytes,
                }
                for ps in available_ps
            ],
        }
        results.append(item)
    return {"algorithms": results, "total": len(results)}

@app.get("/algorithms/{algorithm_id}")
def get_algorithm_detail(algorithm_id: str):
    """获取单个算法详情。"""
    algo = get_by_id(algorithm_id)
    if not algo:
        raise HTTPException(status_code=404, detail=f"算法 '{algorithm_id}' 不存在")
    return {
        "id": algo.id,
        "name": algo.name,
        "description": algo.description,
        "scenarios": [s.value for s in algo.scenarios],
        "assumptions": [a.value for a in algo.assumptions],
        "parameter_sets": [
            {
                "name": ps.name,
                "nist_level": ps.nist_level,
                "pk_bytes": ps.pk_bytes,
                "sk_bytes": ps.sk_bytes,
                "ct_or_sig_bytes": ps.ct_or_sig_bytes,
                "ss_bytes": ps.ss_bytes,
            }
            for ps in algo.parameter_sets
        ],
    }


# ---------------------------------------------------------------------------
# KEM Endpoints
# ---------------------------------------------------------------------------

@app.post("/kem/run")
def kem_run(req: KEMRequest):
    """执行 KEM 操作。"""
    try:
        if req.mode == "hybrid":
            result = run_hybrid_kem(req.parameter_set)
        elif req.mode == "ake":
            result = run_ake(req.parameter_set)
        else:
            result = run_kem(req.parameter_set)
        return asdict(result)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/kem/run/stream")
async def kem_run_stream(req: KEMRequest):
    """SSE 流式执行 KEM 操作。"""
    async def generate():
        import pqcrypto as oqs
        alg = req.parameter_set
        yield f"data: {json.dumps({'step': 'init', 'status': 'running', 'message': '初始化密码引擎...'})}\n\n"
        await asyncio.sleep(0.05)
        try:
            with oqs.KeyEncapsulation(alg) as kem:
                yield f"data: {json.dumps({'step': 'keygen', 'status': 'running', 'message': '生成密钥对...'})}\n\n"
                t0 = time.perf_counter()
                pk = kem.generate_keypair()
                t1 = time.perf_counter()
                import base64
                yield f"data: {json.dumps({'step': 'keygen', 'status': 'complete', 'timing_ms': round((t1 - t0) * 1000, 3), 'data': {'pk_bytes': len(pk), 'pk_preview': base64.b64encode(pk[:32]).decode() + '...'}})}\n\n"
                await asyncio.sleep(0.05)

                yield f"data: {json.dumps({'step': 'encaps', 'status': 'running', 'message': '执行密钥封装...'})}\n\n"
                ct, ss = kem.encap_secret(pk)
                t2 = time.perf_counter()
                yield f"data: {json.dumps({'step': 'encaps', 'status': 'complete', 'timing_ms': round((t2 - t1) * 1000, 3), 'data': {'ct_bytes': len(ct), 'ss_bytes': len(ss)}})}\n\n"
                await asyncio.sleep(0.05)

                yield f"data: {json.dumps({'step': 'decaps', 'status': 'running', 'message': '执行密钥解封装...'})}\n\n"
                ss2 = kem.decap_secret(ct)
                t3 = time.perf_counter()
                match = (ss == ss2)
                yield f"data: {json.dumps({'step': 'decaps', 'status': 'complete', 'timing_ms': round((t3 - t2) * 1000, 3), 'data': {'match': match, 'ss_bytes': len(ss2)}})}\n\n"

                yield f"data: {json.dumps({'step': 'done', 'status': 'complete', 'result': {'algorithm': alg, 'match': match, 'total_ms': round((t3 - t0) * 1000, 3), 'pk_bytes': len(pk), 'ct_bytes': len(ct), 'ss_bytes': len(ss)}})}\n\n"
        except Exception as e:
            yield f"data: {json.dumps({'step': 'error', 'status': 'error', 'message': str(e)})}\n\n"

    return StreamingResponse(generate(), media_type="text/event-stream")

# ---------------------------------------------------------------------------
# Signature Endpoints
# ---------------------------------------------------------------------------

@app.post("/sig/run")
def sig_run(req: SignRequest):
    """执行签名操作。"""
    try:
        msg = req.message.encode("utf-8") if req.message else None
        # 自动检测门限签名
        if req.mode == "threshold" or req.parameter_set.startswith("Threshold-"):
            result = run_threshold_signature(
                req.parameter_set, msg,
            )
        else:
            result = run_signature(req.parameter_set, msg)
        return asdict(result)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/sig/run/stream")
async def sig_run_stream(req: SignRequest):
    """SSE 流式执行签名操作。"""
    async def generate():
        alg = req.parameter_set
        msg = req.message.encode()
        yield f"data: {json.dumps({'step': 'init', 'status': 'running', 'message': '初始化签名引擎...'})}\n\n"
        await asyncio.sleep(0.05)
        try:
            with oqs.Signature(alg) as signer:
                yield f"data: {json.dumps({'step': 'keygen', 'status': 'running', 'message': '生成签名密钥对...'})}\n\n"
                t0 = time.perf_counter()
                pk = signer.generate_keypair()
                t1 = time.perf_counter()
                import base64
                yield f"data: {json.dumps({'step': 'keygen', 'status': 'complete', 'timing_ms': round((t1 - t0) * 1000, 3), 'data': {'pk_bytes': len(pk), 'pk_preview': base64.b64encode(pk[:32]).decode() + '...'}})}\n\n"
                await asyncio.sleep(0.05)

                yield f"data: {json.dumps({'step': 'sign', 'status': 'running', 'message': '执行签名...'})}\n\n"
                sig = signer.sign(msg)
                t2 = time.perf_counter()
                yield f"data: {json.dumps({'step': 'sign', 'status': 'complete', 'timing_ms': round((t2 - t1) * 1000, 3), 'data': {'sig_bytes': len(sig), 'sig_preview': base64.b64encode(sig[:32]).decode() + '...'}})}\n\n"
                await asyncio.sleep(0.05)

                yield f"data: {json.dumps({'step': 'verify', 'status': 'running', 'message': '验证签名...'})}\n\n"
                valid = signer.verify(msg, sig, pk)
                t3 = time.perf_counter()
                yield f"data: {json.dumps({'step': 'verify', 'status': 'complete', 'timing_ms': round((t3 - t2) * 1000, 3), 'data': {'valid': valid}})}\n\n"

                yield f"data: {json.dumps({'step': 'done', 'status': 'complete', 'result': {'algorithm': alg, 'valid': valid, 'total_ms': round((t3 - t0) * 1000, 3), 'pk_bytes': len(pk), 'sig_bytes': len(sig)}})}\n\n"
        except Exception as e:
            yield f"data: {json.dumps({'step': 'error', 'status': 'error', 'message': str(e)})}\n\n"

    return StreamingResponse(generate(), media_type="text/event-stream")

# ---------------------------------------------------------------------------
# Advanced Crypto Endpoints
# ---------------------------------------------------------------------------

@app.post("/homomorphic/run")
def homomorphic_run(req: HomomorphicRequest):
    """执行同态加密演示。"""
    try:
        a = req.operands[0] if req.operands else 42
        b = req.operands[1] if len(req.operands) > 1 else 17
        param_set = f"{req.scheme}-4096-128"
        result = run_homomorphic_demo(param_set, input_a=a, input_b=b)
        return result
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/zkp/run")
def zkp_run(req: ZKPRequest):
    """执行零知识证明演示。"""
    try:
        zkp_type = req.protocol if req.protocol in ("lattice", "hash") else "lattice"
        result = run_zkp_demo(zkp_type)
        return result
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


# ---------------------------------------------------------------------------
# Security Estimation
# ---------------------------------------------------------------------------

@app.post("/security/estimate")
def security_estimate(req: SecurityEstimateRequest):
    """评估算法安全性。"""
    try:
        from dataclasses import asdict
        result = estimate_security(req.parameter_set)
        return asdict(result)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


# ---------------------------------------------------------------------------
# Health Endpoints
# ---------------------------------------------------------------------------

@app.get("/health")
def health():
    """系统健康检查。"""
    return {
        "status": "ok",
        "timestamp": time.time(),
        "version": "1.0.0",
        "service": "PQC Protocol Assembly Platform",
    }


@app.get("/api/health/all")
async def health_all():
    """检查所有端点状态。"""
    checks = [
        {"path": "/health", "method": "GET", "name": "系统健康"},
        {"path": "/algorithms", "method": "GET", "name": "算法注册表"},
        {"path": "/crypto/kems", "method": "GET", "name": "KEM算法列表"},
        {"path": "/crypto/sigs", "method": "GET", "name": "签名算法列表"},
        {"path": "/assembly/templates", "method": "GET", "name": "协议模板"},
        {"path": "/api/assumptions", "method": "GET", "name": "困难假设库"},
    ]
    results = []
    for ep in checks:
        t0 = time.perf_counter()
        try:
            if "algorithms" in ep["path"]:
                get_all_algorithms()
            elif "kems" in ep["path"]:
                list_enabled_kems()
            elif "sigs" in ep["path"]:
                list_enabled_sigs()
            elif "templates" in ep["path"]:
                get_templates()
            else:
                pass
            status = "ok"
            error = None
        except Exception as e:
            status = "error"
            error = str(e)
        elapsed = (time.perf_counter() - t0) * 1000
        results.append({**ep, "status": status, "response_ms": round(elapsed, 2), "error": error})
    return {
        "endpoints": results,
        "timestamp": time.time(),
        "overall": "ok" if all(r["status"] == "ok" for r in results) else "degraded",
    }

# ---------------------------------------------------------------------------
# API Metadata Endpoints
# ---------------------------------------------------------------------------

@app.get("/api/endpoints")
def api_endpoints():
    """返回所有端点元数据，供前端 Playground 自动生成表单。"""
    endpoints = [
        {
            "path": "/algorithms",
            "method": "GET",
            "description": "列出所有后量子算法",
            "parameters": [
                {"name": "scenario", "type": "string", "required": False, "description": "筛选场景 (kem/signature/hybrid)"},
                {"name": "assumption", "type": "string", "required": False, "description": "筛选困难假设"},
            ],
        },
        {
            "path": "/algorithms/{algorithm_id}",
            "method": "GET",
            "description": "获取单个算法详情",
            "parameters": [
                {"name": "algorithm_id", "type": "string", "required": True, "description": "算法 ID"},
            ],
        },
        {
            "path": "/kem/run",
            "method": "POST",
            "description": "执行 KEM 密钥封装操作",
            "parameters": [
                {"name": "parameter_set", "type": "string", "required": True, "description": "参数集名称 (如 ML-KEM-768)"},
                {"name": "mode", "type": "string", "required": False, "description": "模式: normal/hybrid/ake"},
                {"name": "hybrid_classical", "type": "string", "required": False, "description": "混合模式经典算法"},
                {"name": "ake_identity_a", "type": "string", "required": False, "description": "AKE 发起方身份"},
                {"name": "ake_identity_b", "type": "string", "required": False, "description": "AKE 响应方身份"},
            ],
        },
        {
            "path": "/sig/run",
            "method": "POST",
            "description": "执行数字签名操作",
            "parameters": [
                {"name": "parameter_set", "type": "string", "required": True, "description": "参数集名称 (如 ML-DSA-65)"},
                {"name": "message", "type": "string", "required": False, "description": "待签名消息"},
                {"name": "mode", "type": "string", "required": False, "description": "模式: normal/threshold"},
                {"name": "threshold_n", "type": "integer", "required": False, "description": "门限总参与方数"},
                {"name": "threshold_t", "type": "integer", "required": False, "description": "门限阈值"},
            ],
        },
        {
            "path": "/homomorphic/run",
            "method": "POST",
            "description": "执行同态加密演示",
            "parameters": [
                {"name": "scheme", "type": "string", "required": False, "description": "方案: BFV/CKKS/BGV"},
                {"name": "operation", "type": "string", "required": False, "description": "操作: add/multiply/compare"},
                {"name": "operands", "type": "array", "required": False, "description": "操作数列表"},
            ],
        },
        {
            "path": "/zkp/run",
            "method": "POST",
            "description": "执行零知识证明演示",
            "parameters": [
                {"name": "protocol", "type": "string", "required": False, "description": "协议: schnorr_pq/bulletproof_pq/stark"},
                {"name": "statement", "type": "string", "required": False, "description": "证明声明"},
                {"name": "witness_hint", "type": "string", "required": False, "description": "见证提示"},
            ],
        },
        {
            "path": "/security/estimate",
            "method": "POST",
            "description": "评估算法安全强度",
            "parameters": [
                {"name": "algorithm", "type": "string", "required": True, "description": "算法名称"},
                {"name": "parameter_set", "type": "string", "required": False, "description": "参数集"},
                {"name": "attack_model", "type": "string", "required": False, "description": "攻击模型: classical/quantum/hybrid"},
            ],
        },
        {
            "path": "/kem/run/stream",
            "method": "POST",
            "description": "SSE 流式执行 KEM 操作",
            "parameters": [
                {"name": "parameter_set", "type": "string", "required": True, "description": "参数集名称"},
                {"name": "mode", "type": "string", "required": False, "description": "模式: normal/hybrid/ake"},
            ],
        },
        {
            "path": "/sig/run/stream",
            "method": "POST",
            "description": "SSE 流式执行签名操作",
            "parameters": [
                {"name": "parameter_set", "type": "string", "required": True, "description": "参数集名称"},
                {"name": "message", "type": "string", "required": False, "description": "待签名消息"},
            ],
        },
        {
            "path": "/crypto/kems",
            "method": "GET",
            "description": "获取已启用的 KEM 算法列表",
            "parameters": [],
        },
        {
            "path": "/crypto/sigs",
            "method": "GET",
            "description": "获取已启用的签名算法列表",
            "parameters": [],
        },
        {
            "path": "/assembly/templates",
            "method": "GET",
            "description": "获取协议模板列表",
            "parameters": [],
        },
        {
            "path": "/assembly/components/filter",
            "method": "POST",
            "description": "多维筛选组件候选集",
            "parameters": [
                {"name": "algorithm_category", "type": "string", "required": False, "description": "算法类别"},
                {"name": "protocol_type", "type": "string", "required": False, "description": "协议类型"},
                {"name": "security_level", "type": "integer", "required": False, "description": "最低安全等级 (1-5)"},
                {"name": "assumption", "type": "string", "required": False, "description": "困难假设"},
                {"name": "max_pk_bytes", "type": "integer", "required": False, "description": "最大公钥字节数"},
            ],
        },
        {
            "path": "/assembly/assemble",
            "method": "POST",
            "description": "将组件装配到协议模板",
            "parameters": [
                {"name": "template_id", "type": "string", "required": True, "description": "模板 ID"},
                {"name": "assignments", "type": "object", "required": True, "description": "槽位分配 {slot_id: parameter_set}"},
            ],
        },
        {
            "path": "/assembly/dependencies/detect",
            "method": "POST",
            "description": "检测协议组件依赖环路",
            "parameters": [
                {"name": "protocol_components", "type": "array", "required": False, "description": "组件列表"},
            ],
        },
        {
            "path": "/assembly/migration/plan",
            "method": "POST",
            "description": "生成后量子迁移计划",
            "parameters": [
                {"name": "current_algorithms", "type": "array", "required": False, "description": "当前使用的算法"},
                {"name": "target_scenario", "type": "string", "required": False, "description": "目标场景"},
            ],
        },
        {
            "path": "/api/assumptions",
            "method": "GET",
            "description": "获取困难假设数据库",
            "parameters": [],
        },
        {
            "path": "/api/security-levels",
            "method": "GET",
            "description": "获取 NIST 安全等级定义",
            "parameters": [],
        },
        {
            "path": "/health",
            "method": "GET",
            "description": "系统健康检查",
            "parameters": [],
        },
        {
            "path": "/api/health/all",
            "method": "GET",
            "description": "检查所有端点状态",
            "parameters": [],
        },
    ]
    return {"endpoints": endpoints, "total": len(endpoints)}

# ---------------------------------------------------------------------------
# Data Endpoints
# ---------------------------------------------------------------------------

@app.get("/api/assumptions")
def api_assumptions():
    """返回困难假设数据库。"""
    return {"assumptions": ASSUMPTIONS_DATABASE, "total": len(ASSUMPTIONS_DATABASE)}


@app.get("/api/security-levels")
def api_security_levels():
    """返回 NIST 安全等级定义。"""
    return {"levels": NIST_SECURITY_LEVELS, "total": len(NIST_SECURITY_LEVELS)}


# ---------------------------------------------------------------------------
# Crypto Engine Endpoints
# ---------------------------------------------------------------------------

@app.get("/crypto/kems")
def crypto_kems():
    """获取已启用的 KEM 算法列表。"""
    try:
        kems = list_enabled_kems()
        return {"kems": kems, "total": len(kems)}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/crypto/sigs")
def crypto_sigs():
    """获取已启用的签名算法列表。"""
    try:
        sigs = list_enabled_sigs()
        return {"signatures": sigs, "total": len(sigs)}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


# ---------------------------------------------------------------------------
# Assembly Endpoints
# ---------------------------------------------------------------------------

@app.post("/assembly/components/filter")
def assembly_filter(req: ComponentFilterRequest):
    """多维筛选组件候选集。"""
    try:
        result = filter_components(
            algorithm_category=req.algorithm_category,
            protocol_type=req.protocol_type,
            security_level=req.security_level,
            assumption=req.assumption,
            max_pk_bytes=req.max_pk_bytes,
        )
        return result
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/assembly/templates")
def assembly_templates():
    """获取协议模板列表。"""
    try:
        templates = get_templates()
        return {"templates": templates, "total": len(templates)}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/assembly/assemble")
def assembly_assemble(req: AssembleRequest):
    """将组件装配到协议模板。"""
    try:
        result = assemble_protocol(req.template_id, req.assignments)
        return result
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/assembly/dependencies/detect")
def assembly_dependencies(req: DependencyDetectRequest):
    """检测协议组件依赖环路。"""
    try:
        result = detect_dependency_cycles(req.protocol_components)
        return result
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/assembly/migration/plan")
def assembly_migration(req: MigrationPlanRequest):
    """生成后量子迁移计划。"""
    try:
        result = generate_migration_plan(req.current_algorithms, req.target_scenario)
        return result
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

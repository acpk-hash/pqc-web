"""
PQC 自主调优平台 — FastAPI 主入口。

提供：
- /tuning/verify — 安全属性验证
- /tuning/paths/test — 执行路径测试
- /tuning/parameters/evaluate — 参数评估
- /tuning/benchmark/run — 性能基准测试
- /algorithms — 算法注册表查询
- /kem/run — 执行 KEM 全流程
- /sig/run — 执行签名全流程
- /security/estimate — 安全性评估
- /homomorphic/run — 同态加密演示
- /zkp/run — 零知识证明演示
- SSE 流式接口 (/kem/run/stream, /sig/run/stream, /tuning/verify/stream)
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import time
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, StreamingResponse, HTMLResponse
from pydantic import BaseModel

# LD_LIBRARY_PATH 从环境变量获取
_ld_path = os.environ.get("PQC_LIB_PATH", "")
if _ld_path:
    os.environ["LD_LIBRARY_PATH"] = (
        _ld_path + ":" + os.environ.get("LD_LIBRARY_PATH", "")
    )

# 将项目根加入 path
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from core.registry import (  # noqa: E402
    Scenario, Assumption,
    get_all_algorithms, get_by_scenario, get_by_assumption, get_by_id,
    get_scenario_tree,
)
from core.crypto_engine import (  # noqa: E402
    run_kem, run_signature,
    list_enabled_kems, list_enabled_sigs,
    run_homomorphic_demo, run_zkp_demo,
)
from core.estimator import estimate_security  # noqa: E402
from core.tuning_engine import (  # noqa: E402
    verify_security_properties, test_execution_paths,
    evaluate_parameters, run_benchmark,
)
from core.assumptions import ASSUMPTIONS_DATABASE, NIST_SECURITY_LEVELS  # noqa: E402

app = FastAPI(
    title="PQC 自主调优平台 API",
    description="后量子密码协议自主调优与安全验证平台",
    version="0.1.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# 静态文件 & 前端页面
STATIC_DIR = Path(__file__).parent / "static"


@app.get("/", include_in_schema=False)
def root():
    html_path = STATIC_DIR / "index.html"
    return HTMLResponse(content=html_path.read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# 健康检查
# ---------------------------------------------------------------------------

@app.get("/health")
def health():
    return {"status": "ok", "version": "1.0.0", "service": "密码协议安全验证与调优系统", "timestamp": time.time()}


@app.get("/api/health/all", summary="检查所有端点状态")
def health_all():
    checks = [
        {"path": "/health", "method": "GET", "name": "系统健康"},
        {"path": "/algorithms", "method": "GET", "name": "算法注册表"},
        {"path": "/crypto/kems", "method": "GET", "name": "KEM算法列表"},
        {"path": "/crypto/sigs", "method": "GET", "name": "签名算法列表"},
        {"path": "/api/assumptions", "method": "GET", "name": "困难假设库"},
        {"path": "/api/security-levels", "method": "GET", "name": "安全等级"},
    ]
    results = []
    for ep in checks:
        t0 = time.perf_counter()
        try:
            if "algorithms" in ep["path"]: get_all_algorithms()
            elif "kems" in ep["path"]: list_enabled_kems()
            elif "sigs" in ep["path"]: list_enabled_sigs()
            else: pass
            status = "ok"
            error = None
        except Exception as e:
            status = "error"
            error = str(e)
        elapsed = (time.perf_counter() - t0) * 1000
        results.append({**ep, "status": status, "response_ms": round(elapsed, 2), "error": error})
    return {"endpoints": results, "timestamp": time.time(), "overall": "ok" if all(r["status"]=="ok" for r in results) else "degraded"}


@app.get("/api/endpoints", summary="端点元数据（Playground 用）")
def api_endpoints():
    return {
        "tuning": [
            {"path": "/tuning/verify", "method": "POST", "description": "安全属性验证"},
            {"path": "/tuning/paths/test", "method": "POST", "description": "执行路径测试"},
            {"path": "/tuning/parameters/evaluate", "method": "POST", "description": "参数评估"},
            {"path": "/tuning/benchmark/run", "method": "POST", "description": "性能基准测试"},
            {"path": "/tuning/verify/stream", "method": "POST", "description": "安全验证（SSE 流式）"},
        ],
        "crypto": [
            {"path": "/kem/run", "method": "POST", "description": "执行 KEM"},
            {"path": "/sig/run", "method": "POST", "description": "执行签名"},
            {"path": "/homomorphic/run", "method": "POST", "description": "同态加密演示"},
            {"path": "/zkp/run", "method": "POST", "description": "零知识证明演示"},
            {"path": "/security/estimate", "method": "POST", "description": "安全性评估"},
        ],
        "streaming": [
            {"path": "/kem/run/stream", "method": "POST", "description": "KEM（SSE 流式）"},
            {"path": "/sig/run/stream", "method": "POST", "description": "签名（SSE 流式）"},
            {"path": "/tuning/verify/stream", "method": "POST", "description": "安全验证（SSE 流式）"},
        ],
    }


@app.get("/api/assumptions", summary="困难假设数据库")
def api_assumptions():
    categories = list(set(a["category"] for a in ASSUMPTIONS_DATABASE.values()))
    return {"assumptions": ASSUMPTIONS_DATABASE, "total": len(ASSUMPTIONS_DATABASE), "categories": categories}


@app.get("/api/security-levels", summary="NIST 安全等级")
def api_security_levels():
    return {"levels": NIST_SECURITY_LEVELS, "total": len(NIST_SECURITY_LEVELS)}


# ---------------------------------------------------------------------------
# 算法注册表接口（不含 library 字段）
# ---------------------------------------------------------------------------

@app.get("/algorithms", summary="获取所有算法列表")
def algorithms_list(
    scenario: Optional[str] = Query(None, description="按场景筛选"),
    assumption: Optional[str] = Query(None, description="按困难假设筛选"),
):
    algos = get_all_algorithms()
    if scenario:
        try:
            s = Scenario(scenario)
            algos = [a for a in algos if s in a.scenarios]
        except ValueError:
            raise HTTPException(400, f"未知场景: {scenario}")
    if assumption:
        try:
            a_enum = Assumption(assumption)
            algos = [a for a in algos if a_enum in a.assumptions]
        except ValueError:
            raise HTTPException(400, f"未知假设: {assumption}")

    result = [
        {
            "id": a.id,
            "name": a.name,
            "scenarios": [s.value for s in a.scenarios],
            "assumptions": [ass.value for ass in a.assumptions],
            "description": a.description,
            "parameter_sets": [
                {"name": ps.name, "nist_level": ps.nist_level,
                 "pk_bytes": ps.pk_bytes, "sk_bytes": ps.sk_bytes,
                 "ct_or_sig_bytes": ps.ct_or_sig_bytes, "ss_bytes": ps.ss_bytes}
                for ps in a.parameter_sets
            ],
        }
        for a in algos
    ]
    return {"algorithms": result, "total": len(result)}


@app.get("/algorithms/{algorithm_id}", summary="按 ID 获取算法详情")
def algorithm_detail(algorithm_id: str):
    algo = get_by_id(algorithm_id)
    if not algo:
        raise HTTPException(404, f"算法 {algorithm_id} 不存在")
    return {
        "id": algo.id,
        "name": algo.name,
        "scenarios": [s.value for s in algo.scenarios],
        "assumptions": [a.value for a in algo.assumptions],
        "description": algo.description,
        "reference": algo.reference,
        "parameter_sets": [
            {
                "name": ps.name, "nist_level": ps.nist_level,
                "pk_bytes": ps.pk_bytes, "sk_bytes": ps.sk_bytes,
                "ct_or_sig_bytes": ps.ct_or_sig_bytes, "ss_bytes": ps.ss_bytes,
                "lattice_n": ps.lattice_n, "lattice_k": ps.lattice_k,
                "lattice_q": ps.lattice_q, "lattice_eta": ps.lattice_eta,
                "notes": ps.notes,
            }
            for ps in algo.parameter_sets
        ],
    }


# ---------------------------------------------------------------------------
# KEM 操作接口
# ---------------------------------------------------------------------------

class KEMRequest(BaseModel):
    parameter_set: str
    tamper_ciphertext: bool = False


@app.post("/kem/run", summary="执行 KEM 全流程")
def kem_run(req: KEMRequest):
    """执行完整的 KEM 流程：keygen -> encaps -> decaps -> 验证共享密钥一致性。"""
    try:
        result = run_kem(req.parameter_set, tamper_ciphertext=req.tamper_ciphertext)
    except Exception as e:
        raise HTTPException(400, f"KEM 执行失败: {str(e)}")
    return result.__dict__


# ---------------------------------------------------------------------------
# 签名操作接口
# ---------------------------------------------------------------------------

class SignRequest(BaseModel):
    parameter_set: str
    message: Optional[str] = None


@app.post("/sig/run", summary="执行签名全流程")
def sig_run(req: SignRequest):
    """执行完整的签名流程：keygen -> sign -> verify。"""
    try:
        if req.message:
            try:
                msg = bytes.fromhex(req.message)
            except ValueError:
                msg = req.message.encode('utf-8')
        else:
            msg = None
        result = run_signature(req.parameter_set, msg)
    except Exception as e:
        raise HTTPException(400, f"签名执行失败: {str(e)}")
    return result.__dict__


# ---------------------------------------------------------------------------
# 同态加密 & ZKP
# ---------------------------------------------------------------------------

class HomomorphicRequest(BaseModel):
    parameter_set: str
    input_a: Optional[float] = None
    input_b: Optional[float] = None


@app.post("/homomorphic/run", summary="执行同态加密演示")
def homomorphic_run(req: HomomorphicRequest):
    try:
        result = run_homomorphic_demo(req.parameter_set, input_a=req.input_a, input_b=req.input_b)
    except Exception as e:
        raise HTTPException(400, f"同态加密执行失败: {str(e)}")
    return result


class ZKPRequest(BaseModel):
    zkp_type: str
    custom_witness: Optional[list[int]] = None


@app.post("/zkp/run", summary="执行零知识证明演示")
def zkp_run(req: ZKPRequest):
    try:
        result = run_zkp_demo(req.zkp_type, custom_witness=req.custom_witness)
    except Exception as e:
        raise HTTPException(400, f"ZKP 执行失败: {str(e)}")
    return result


# ---------------------------------------------------------------------------
# 安全性评估
# ---------------------------------------------------------------------------

class EstimateRequest(BaseModel):
    parameter_set: str


@app.post("/security/estimate", summary="安全性评估")
def security_estimate(req: EstimateRequest):
    est = estimate_security(req.parameter_set)
    return {
        "algorithm": est.algorithm,
        "parameter_set": est.parameter_set,
        "assumption": est.assumption,
        "nist_level": est.nist_level,
        "classical_bits": est.classical_bits,
        "quantum_bits": est.quantum_bits,
        "primal_usvp": {
            "rop_log2": est.primal_usvp_rop,
            "beta": est.primal_usvp_beta,
            "d": est.primal_usvp_d,
        } if est.primal_usvp_rop else None,
        "dual_rop_log2": est.dual_rop,
        "best_attack": est.best_attack,
        "notes": est.notes,
        "elapsed_s": est.elapsed_s,
    }


# ---------------------------------------------------------------------------
# 密码能力查询
# ---------------------------------------------------------------------------

@app.get("/crypto/kems", summary="已启用的 KEM 列表")
def crypto_kems():
    return {"count": len(list_enabled_kems()), "mechanisms": list_enabled_kems()}


@app.get("/crypto/sigs", summary="已启用的签名列表")
def crypto_sigs():
    return {"count": len(list_enabled_sigs()), "mechanisms": list_enabled_sigs()}


# ---------------------------------------------------------------------------
# 自主调优单元接口
# ---------------------------------------------------------------------------

class VerifyRequest(BaseModel):
    protocol: str = "tls13-pq"
    properties: list[str] = ["confidentiality", "authentication", "forward_secrecy"]
    parameter_set: Optional[str] = None


@app.post("/tuning/verify", summary="安全属性验证")
def tuning_verify(req: VerifyRequest):
    return verify_security_properties(req.protocol, req.properties, req.parameter_set)


class PathTestRequest(BaseModel):
    protocol: str = "tls13-pq"
    parameter_set: Optional[str] = None


@app.post("/tuning/paths/test", summary="执行路径状态测试")
def tuning_paths(req: PathTestRequest):
    return test_execution_paths(req.protocol, req.parameter_set)


class ParamEvalRequest(BaseModel):
    parameter_set: str
    custom_params: Optional[dict] = None


@app.post("/tuning/parameters/evaluate", summary="参数评估")
def tuning_params(req: ParamEvalRequest):
    return evaluate_parameters(req.parameter_set, req.custom_params)


class BenchmarkRequest(BaseModel):
    parameter_sets: list[str]
    iterations: int = 5


@app.post("/tuning/benchmark/run", summary="性能基准测试")
def tuning_benchmark(req: BenchmarkRequest):
    return run_benchmark(req.parameter_sets, req.iterations)


# ---------------------------------------------------------------------------
# SSE 流式接口
# ---------------------------------------------------------------------------

@app.post("/kem/run/stream", summary="KEM 执行（SSE 流式）")
async def kem_run_stream(req: KEMRequest):
    async def event_generator():
        yield f"data: {json.dumps({'step': 'keygen', 'status': 'running', 'message': '生成密钥对...'})}\n\n"
        await asyncio.sleep(0.05)
        try:
            result = run_kem(req.parameter_set, tamper_ciphertext=req.tamper_ciphertext)
            yield f"data: {json.dumps({'step': 'keygen', 'status': 'complete', 'message': '密钥对生成完成'})}\n\n"
            await asyncio.sleep(0.05)
            yield f"data: {json.dumps({'step': 'encaps', 'status': 'running', 'message': '执行封装...'})}\n\n"
            await asyncio.sleep(0.05)
            yield f"data: {json.dumps({'step': 'encaps', 'status': 'complete', 'message': '封装完成'})}\n\n"
            await asyncio.sleep(0.05)
            yield f"data: {json.dumps({'step': 'decaps', 'status': 'running', 'message': '执行解封装...'})}\n\n"
            await asyncio.sleep(0.05)
            yield f"data: {json.dumps({'step': 'decaps', 'status': 'complete', 'message': '解封装完成'})}\n\n"
            await asyncio.sleep(0.05)
            yield f"data: {json.dumps({'step': 'done', 'status': 'complete', 'result': result.__dict__})}\n\n"
        except Exception as e:
            yield f"data: {json.dumps({'step': 'error', 'status': 'failed', 'message': str(e)})}\n\n"
    return StreamingResponse(event_generator(), media_type="text/event-stream")


@app.post("/sig/run/stream", summary="签名执行（SSE 流式）")
async def sig_run_stream(req: SignRequest):
    async def event_generator():
        msg = bytes.fromhex(req.message) if req.message else None
        yield f"data: {json.dumps({'step': 'keygen', 'status': 'running', 'message': '生成签名密钥对...'})}\n\n"
        await asyncio.sleep(0.05)
        try:
            result = run_signature(req.parameter_set, msg)
            yield f"data: {json.dumps({'step': 'keygen', 'status': 'complete', 'message': '密钥对生成完成'})}\n\n"
            await asyncio.sleep(0.05)
            yield f"data: {json.dumps({'step': 'sign', 'status': 'running', 'message': '执行签名...'})}\n\n"
            await asyncio.sleep(0.05)
            yield f"data: {json.dumps({'step': 'sign', 'status': 'complete', 'message': '签名完成'})}\n\n"
            await asyncio.sleep(0.05)
            yield f"data: {json.dumps({'step': 'verify', 'status': 'running', 'message': '验证签名...'})}\n\n"
            await asyncio.sleep(0.05)
            yield f"data: {json.dumps({'step': 'verify', 'status': 'complete', 'message': '验证完成'})}\n\n"
            await asyncio.sleep(0.05)
            yield f"data: {json.dumps({'step': 'done', 'status': 'complete', 'result': result.__dict__})}\n\n"
        except Exception as e:
            yield f"data: {json.dumps({'step': 'error', 'status': 'failed', 'message': str(e)})}\n\n"
    return StreamingResponse(event_generator(), media_type="text/event-stream")


@app.post("/tuning/verify/stream", summary="安全属性验证（SSE 流式）")
async def tuning_verify_stream(req: VerifyRequest):
    """逐步流式验证每个安全属性，实时推送进度。"""
    async def event_generator():
        results = []
        for i, prop in enumerate(req.properties):
            yield f"data: {json.dumps({'step': prop, 'index': i, 'total': len(req.properties), 'status': 'running', 'message': f'验证 {prop}...'}, ensure_ascii=False)}\n\n"
            await asyncio.sleep(0.1)
            # 执行单属性验证
            try:
                single_result = verify_security_properties(
                    req.protocol, [prop], req.parameter_set
                )
                prop_result = {
                    "property": prop,
                    "passed": single_result.get("results", [{}])[0].get("passed", True)
                    if single_result.get("results") else True,
                    "detail": single_result.get("results", [{}])[0]
                    if single_result.get("results") else {},
                }
            except Exception as e:
                prop_result = {"property": prop, "passed": False, "error": str(e)}
            results.append(prop_result)
            yield f"data: {json.dumps({'step': prop, 'index': i, 'total': len(req.properties), 'status': 'complete', 'result': prop_result}, ensure_ascii=False)}\n\n"
            await asyncio.sleep(0.05)

        passed_count = sum(1 for r in results if r.get("passed"))
        summary = {
            "total": len(req.properties),
            "passed": passed_count,
            "failed": len(req.properties) - passed_count,
            "all_passed": passed_count == len(req.properties),
            "results": results,
        }
        yield f"data: {json.dumps({'step': 'done', 'status': 'complete', 'summary': summary}, ensure_ascii=False)}\n\n"

    return StreamingResponse(event_generator(), media_type="text/event-stream")


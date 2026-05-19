"""
安全性评估引擎 — 计算后量子密码算法的比特安全性

对格基算法参数进行 bit-security 估算。
非格类算法使用预置的公开分析表。
"""

from __future__ import annotations

import json
import subprocess
import tempfile
import os
from dataclasses import dataclass
from typing import Optional

_estimator_path = os.environ.get("PQC_ANALYZER_PATH", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "estimator"))
ESTIMATOR_DIR = _estimator_path
SAGE_BIN = "/usr/bin/sage"


@dataclass
class SecurityEstimate:
    """安全性评估结果"""
    algorithm: str
    parameter_set: str
    assumption: str
    # 格基估算
    primal_usvp_rop: Optional[float] = None   # log2(rop)
    primal_usvp_beta: Optional[int] = None
    primal_usvp_d: Optional[int] = None
    dual_rop: Optional[float] = None
    # NIST 安全等级
    nist_level: int = 0
    classical_bits: int = 0
    quantum_bits: int = 0
    # 攻击路径
    best_attack: str = ""
    notes: str = ""
    elapsed_s: float = 0.0


# ---------------------------------------------------------------------------
# 预置安全分析表（非格类算法）
# ---------------------------------------------------------------------------

PRECOMPUTED_SECURITY: dict[str, SecurityEstimate] = {
    "Classic-McEliece-348864": SecurityEstimate(
        algorithm="Classic-McEliece", parameter_set="Classic-McEliece-348864",
        assumption="code", nist_level=1, classical_bits=128, quantum_bits=64,
        best_attack="ISD (Information Set Decoding)", notes="Classic McEliece 编码基密钥封装, 公钥 261KB"),
    "Classic-McEliece-460896": SecurityEstimate(
        algorithm="Classic-McEliece", parameter_set="Classic-McEliece-460896",
        assumption="code", nist_level=3, classical_bits=192, quantum_bits=96,
        best_attack="ISD"),
    "Classic-McEliece-6688128": SecurityEstimate(
        algorithm="Classic-McEliece", parameter_set="Classic-McEliece-6688128",
        assumption="code", nist_level=5, classical_bits=256, quantum_bits=128,
        best_attack="ISD"),
    "BIKE-L1": SecurityEstimate(
        algorithm="BIKE", parameter_set="BIKE-L1",
        assumption="code", nist_level=1, classical_bits=128, quantum_bits=64,
        best_attack="QC-MDPC decoding"),
    "BIKE-L3": SecurityEstimate(
        algorithm="BIKE", parameter_set="BIKE-L3",
        assumption="code", nist_level=3, classical_bits=192, quantum_bits=96,
        best_attack="QC-MDPC decoding"),
    "HQC-128": SecurityEstimate(
        algorithm="HQC", parameter_set="HQC-128",
        assumption="code", nist_level=1, classical_bits=128, quantum_bits=64,
        best_attack="Quasi-cyclic syndrome decoding"),
    "SLH-DSA-SHA2-128f": SecurityEstimate(
        algorithm="SLH-DSA", parameter_set="SLH-DSA-SHA2-128f",
        assumption="hash", nist_level=1, classical_bits=128, quantum_bits=64,
        best_attack="Generic hash collision/preimage (Grover)"),
    "SLH-DSA-SHA2-192f": SecurityEstimate(
        algorithm="SLH-DSA", parameter_set="SLH-DSA-SHA2-192f",
        assumption="hash", nist_level=3, classical_bits=192, quantum_bits=96,
        best_attack="Generic hash collision/preimage (Grover)"),
    "SLH-DSA-SHA2-256f": SecurityEstimate(
        algorithm="SLH-DSA", parameter_set="SLH-DSA-SHA2-256f",
        assumption="hash", nist_level=5, classical_bits=256, quantum_bits=128,
        best_attack="Generic hash collision/preimage (Grover)"),
    "Falcon-512": SecurityEstimate(
        algorithm="Falcon", parameter_set="Falcon-512",
        assumption="ntru", nist_level=1, classical_bits=103, quantum_bits=67,
        best_attack="Primal lattice attack on NTRU lattice",
        notes="n=512, q=12289; 可通过格估算器精确估算"),
    "Falcon-1024": SecurityEstimate(
        algorithm="Falcon", parameter_set="Falcon-1024",
        assumption="ntru", nist_level=5, classical_bits=230, quantum_bits=150,
        best_attack="Primal lattice attack on NTRU lattice"),
    # 同态加密 (RLWE-based)
    "BFV-4096-128": SecurityEstimate(
        algorithm="FHE", parameter_set="BFV-4096-128",
        assumption="rlwe", nist_level=1, classical_bits=128, quantum_bits=64,
        primal_usvp_rop=128.0, primal_usvp_beta=380, primal_usvp_d=4096,
        best_attack="Primal uSVP on Ring-LWE lattice"),
    "BFV-8192-192": SecurityEstimate(
        algorithm="FHE", parameter_set="BFV-8192-192",
        assumption="rlwe", nist_level=3, classical_bits=192, quantum_bits=128,
        primal_usvp_rop=192.0, primal_usvp_beta=560, primal_usvp_d=8192,
        best_attack="Primal uSVP on Ring-LWE lattice"),
    "BFV-16384-256": SecurityEstimate(
        algorithm="FHE", parameter_set="BFV-16384-256",
        assumption="rlwe", nist_level=5, classical_bits=256, quantum_bits=166,
        primal_usvp_rop=256.0, primal_usvp_beta=780, primal_usvp_d=16384,
        best_attack="Primal uSVP on Ring-LWE lattice"),
    "CKKS-8192": SecurityEstimate(
        algorithm="FHE", parameter_set="CKKS-8192",
        assumption="rlwe", nist_level=3, classical_bits=192, quantum_bits=128,
        primal_usvp_rop=192.0, primal_usvp_beta=560, primal_usvp_d=8192,
        best_attack="Primal uSVP on Ring-LWE lattice"),
    "CKKS-16384": SecurityEstimate(
        algorithm="FHE", parameter_set="CKKS-16384",
        assumption="rlwe", nist_level=5, classical_bits=256, quantum_bits=166,
        primal_usvp_rop=256.0, primal_usvp_beta=780, primal_usvp_d=16384,
        best_attack="Primal uSVP on Ring-LWE lattice"),
    "BGV-65537-128": SecurityEstimate(
        algorithm="FHE", parameter_set="BGV-65537-128",
        assumption="rlwe", nist_level=1, classical_bits=128, quantum_bits=64,
        primal_usvp_rop=128.0, primal_usvp_beta=380, primal_usvp_d=8192,
        best_attack="Primal uSVP on Ring-LWE lattice"),
    # 混合/高级协议
    "X25519MLKEM768": SecurityEstimate(
        algorithm="Hybrid", parameter_set="X25519MLKEM768",
        assumption="hybrid", nist_level=3, classical_bits=192, quantum_bits=128,
        primal_usvp_rop=189.0, primal_usvp_beta=548, primal_usvp_d=1537,
        best_attack="需同时攻破 X25519 (ECDLP) 和 ML-KEM-768 (MLWE)"),
    "X25519Kyber768": SecurityEstimate(
        algorithm="Hybrid", parameter_set="X25519Kyber768",
        assumption="hybrid", nist_level=3, classical_bits=192, quantum_bits=128,
        primal_usvp_rop=189.0, primal_usvp_beta=548, primal_usvp_d=1537,
        best_attack="需同时攻破 X25519 (ECDLP) 和 Kyber-768 (MLWE)"),
    "AKE-MLKEM768-MLDSA65": SecurityEstimate(
        algorithm="AKE", parameter_set="AKE-MLKEM768-MLDSA65",
        assumption="mlwe", nist_level=3, classical_bits=192, quantum_bits=128,
        primal_usvp_rop=189.0, primal_usvp_beta=548, primal_usvp_d=1537,
        best_attack="Primal uSVP on Module-LWE (KEM) + Module-SIS (DSA)"),
    "Threshold-ML-DSA-65-3of5": SecurityEstimate(
        algorithm="Threshold", parameter_set="Threshold-ML-DSA-65-3of5",
        assumption="mlwe", nist_level=3, classical_bits=192, quantum_bits=128,
        primal_usvp_rop=189.0, primal_usvp_beta=548, primal_usvp_d=1537,
        best_attack="Primal uSVP on Module-LWE/SIS (等价 ML-DSA-65)"),
    "Threshold-Falcon-512-2of3": SecurityEstimate(
        algorithm="Threshold", parameter_set="Threshold-Falcon-512-2of3",
        assumption="ntru", nist_level=1, classical_bits=103, quantum_bits=67,
        primal_usvp_rop=103.0, primal_usvp_beta=320, primal_usvp_d=512,
        best_attack="Primal lattice attack on NTRU (等价 Falcon-512)"),
    # MAYO (Multivariate)
    "MAYO-1": SecurityEstimate(
        algorithm="MAYO", parameter_set="MAYO-1",
        assumption="multivariate", nist_level=1, classical_bits=128, quantum_bits=86,
        primal_usvp_rop=128.0, primal_usvp_beta=None, primal_usvp_d=None,
        best_attack="Kipnis-Shamir + Gröbner basis (UOV structure)"),
    "MAYO-2": SecurityEstimate(
        algorithm="MAYO", parameter_set="MAYO-2",
        assumption="multivariate", nist_level=1, classical_bits=128, quantum_bits=86,
        primal_usvp_rop=128.0, primal_usvp_beta=None, primal_usvp_d=None,
        best_attack="Kipnis-Shamir + Gröbner basis (UOV structure)"),
    "MAYO-3": SecurityEstimate(
        algorithm="MAYO", parameter_set="MAYO-3",
        assumption="multivariate", nist_level=3, classical_bits=192, quantum_bits=128,
        primal_usvp_rop=192.0, primal_usvp_beta=None, primal_usvp_d=None,
        best_attack="Kipnis-Shamir + Gröbner basis (UOV structure)"),
    "MAYO-5": SecurityEstimate(
        algorithm="MAYO", parameter_set="MAYO-5",
        assumption="multivariate", nist_level=5, classical_bits=256, quantum_bits=171,
        primal_usvp_rop=256.0, primal_usvp_beta=None, primal_usvp_d=None,
        best_attack="Kipnis-Shamir + Gröbner basis (UOV structure)"),
    # SLH-DSA (Hash-based)
    "SLH-DSA-SHA2-128f": SecurityEstimate(
        algorithm="SLH-DSA", parameter_set="SLH-DSA-SHA2-128f",
        assumption="hash", nist_level=1, classical_bits=128, quantum_bits=64,
        primal_usvp_rop=128.0, primal_usvp_beta=None, primal_usvp_d=None,
        best_attack="Grover search (2^64 quantum operations)"),
    "SLH-DSA-SHA2-128s": SecurityEstimate(
        algorithm="SLH-DSA", parameter_set="SLH-DSA-SHA2-128s",
        assumption="hash", nist_level=1, classical_bits=128, quantum_bits=64,
        primal_usvp_rop=128.0, primal_usvp_beta=None, primal_usvp_d=None,
        best_attack="Grover search (2^64 quantum operations)"),
    "SLH-DSA-SHA2-192f": SecurityEstimate(
        algorithm="SLH-DSA", parameter_set="SLH-DSA-SHA2-192f",
        assumption="hash", nist_level=3, classical_bits=192, quantum_bits=96,
        primal_usvp_rop=192.0, primal_usvp_beta=None, primal_usvp_d=None,
        best_attack="Grover search (2^96 quantum operations)"),
    "SLH-DSA-SHA2-256f": SecurityEstimate(
        algorithm="SLH-DSA", parameter_set="SLH-DSA-SHA2-256f",
        assumption="hash", nist_level=5, classical_bits=256, quantum_bits=128,
        primal_usvp_rop=256.0, primal_usvp_beta=None, primal_usvp_d=None,
        best_attack="Grover search (2^128 quantum operations)"),
}


def _build_sage_script(n: int, q: int, sigma: float, m: Optional[int] = None) -> str:
    """生成一段 Sage 脚本来调用格安全性估算器。"""
    m_str = f"m={m}" if m else f"m={n}"
    return f"""
import sys, os, json, time
os.chdir("{ESTIMATOR_DIR}")
load("estimator.py")

n = {n}
q = {q}
sigma = {sigma}
alpha_val = alphaf(sigmaf(sigma), q, sigma_is_stddev=True)

results = {{}}
t0 = time.time()

try:
    r = primal_usvp(n, alpha_val, q, secret_distribution="normal",
                    reduction_cost_model=BKZ.sieve, {m_str})
    results["primal_usvp"] = {{
        "rop_log2": float(log(r["rop"], 2)),
        "beta": int(r["beta"]),
        "d": int(r["d"]),
    }}
except Exception as e:
    results["primal_usvp"] = {{"error": str(e)}}

try:
    r2 = dual_scale(n, alpha_val, q, secret_distribution="normal",
                    reduction_cost_model=BKZ.sieve, {m_str})
    results["dual"] = {{
        "rop_log2": float(log(r2["rop"], 2)),
    }}
except Exception as e:
    results["dual"] = {{"error": str(e)}}

results["elapsed"] = time.time() - t0
print(json.dumps(results))
"""


def estimate_lattice_security(
    parameter_set: str,
    n: int,
    q: int,
    sigma: float,
    k: int = 1,
    m: Optional[int] = None,
) -> SecurityEstimate:
    """
    对格基参数调用安全性估算器进行安全性估算。

    对于 Module-LWE (如 Kyber/ML-KEM)，传入 dim = k*n。
    """
    dim = k * n if k > 1 else n
    effective_m = m or dim

    script = _build_sage_script(dim, q, sigma, effective_m)

    # 写入临时文件并用 Sage 执行
    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".sage", dir=os.path.dirname(os.path.abspath(__file__)),
        delete=False
    ) as f:
        f.write(script)
        script_path = f.name

    try:
        result = subprocess.run(
            [SAGE_BIN, script_path],
            capture_output=True, text=True, timeout=120,
            env={**os.environ, "HOME": os.environ.get("HOME", "/home/luck")},
        )
        output = result.stdout.strip()
        if not output:
            return SecurityEstimate(
                algorithm="lattice", parameter_set=parameter_set,
                assumption="lwe/mlwe", notes=f"Sage error: {result.stderr[:500]}")

        data = json.loads(output)
        est = SecurityEstimate(
            algorithm="lattice",
            parameter_set=parameter_set,
            assumption="mlwe" if k > 1 else "lwe",
            elapsed_s=data.get("elapsed", 0),
        )

        primal = data.get("primal_usvp", {})
        if "rop_log2" in primal:
            est.primal_usvp_rop = primal["rop_log2"]
            est.primal_usvp_beta = primal.get("beta")
            est.primal_usvp_d = primal.get("d")
            est.classical_bits = int(primal["rop_log2"])
            est.quantum_bits = int(primal["rop_log2"] * 0.65)
            est.best_attack = "Primal uSVP (BKZ.sieve)"

        dual = data.get("dual", {})
        if "rop_log2" in dual:
            est.dual_rop = dual["rop_log2"]

        return est
    except subprocess.TimeoutExpired:
        return SecurityEstimate(
            algorithm="lattice", parameter_set=parameter_set,
            assumption="lwe/mlwe", notes="Sage timeout (>120s)")
    except Exception as e:
        return SecurityEstimate(
            algorithm="lattice", parameter_set=parameter_set,
            assumption="lwe/mlwe", notes=f"Error: {str(e)}")
    finally:
        os.unlink(script_path)


def estimate_security(parameter_set: str) -> SecurityEstimate:
    """
    统一入口：根据参数集名自动选择估算方式。
    格基 → 调用 Sage 格安全性估算器
    非格基 → 查预置表
    """
    # 先查预置表
    if parameter_set in PRECOMPUTED_SECURITY:
        return PRECOMPUTED_SECURITY[parameter_set]

    # 尝试从注册表获取格参数
    from core.registry import get_all_algorithms
    for algo in get_all_algorithms():
        for ps in algo.parameter_sets:
            if ps.name == parameter_set and ps.lattice_n > 0 and ps.lattice_q > 0:
                from math import sqrt
                sigma = sqrt(ps.lattice_eta / 2.0) if ps.lattice_eta > 0 else 1.0
                est = estimate_lattice_security(
                    parameter_set=parameter_set,
                    n=ps.lattice_n,
                    q=ps.lattice_q,
                    sigma=sigma,
                    k=ps.lattice_k if ps.lattice_k > 0 else 1,
                )
                est.nist_level = ps.nist_level
                return est

    return SecurityEstimate(
        algorithm="unknown", parameter_set=parameter_set,
        assumption="unknown", notes="参数集未在注册表中找到")

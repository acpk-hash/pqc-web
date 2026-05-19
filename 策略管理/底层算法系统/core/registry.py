"""
AlgorithmRegistry — 后量子密码算法注册表。

映射关系：场景(Scenario) × 困难假设(Assumption) × 算法(Algorithm) × 参数集(ParameterSet)

设计目标：
1. 前端可通过 /algorithms 接口获取完整的场景→假设→算法→参数集树
2. 后端执行层根据 (algorithm_id, parameter_set) 路由到具体的算法实现调用
3. 安全评估层根据 assumption + parameters 路由到 lwe-estimator 或公开分析表
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class Scenario(str, Enum):
    """应用场景"""
    ENCRYPTION = "encryption"           # 公钥加密/解密
    KEM = "kem"                         # 密钥封装
    SIGNATURE = "signature"             # 数字签名/验签
    AKE = "ake"                         # 认证密钥交换
    THRESHOLD_SIGNATURE = "threshold_signature"  # 门限签名
    HOMOMORPHIC = "homomorphic"         # 同态加密
    HYBRID_TLS = "hybrid_tls"           # 混合 TLS/VPN 协议


class Assumption(str, Enum):
    """底层困难假设"""
    LWE = "lwe"             # Learning With Errors
    MLWE = "mlwe"           # Module-LWE (Kyber/ML-KEM, Dilithium/ML-DSA)
    RLWE = "rlwe"           # Ring-LWE (NewHope, FrodoKEM 用标准 LWE 但常归此类)
    SIS = "sis"             # Short Integer Solution
    NTRU = "ntru"           # NTRU lattice
    CODE = "code"           # Code-based (McEliece, HQC, BIKE)
    HASH = "hash"           # Hash-based (SPHINCS+/SLH-DSA, XMSS, LMS)
    ISOGENY = "isogeny"     # Isogeny-based (SIKE — broken, CSIDH — research)
    MULTIVARIATE = "multivariate"  # Multivariate (MAYO, UOV, SNOVA)
    MQ = "mq"              # MQ-based (MQOM, CROSS)
    HYBRID = "hybrid"       # 经典+PQ 混合 (X25519+ML-KEM, ECDSA+ML-DSA)
    # 扩展困难假设
    RING_SIS = "ring_sis"               # Ring-SIS
    MODULE_SIS = "module_sis"           # Module-SIS
    CSIDH = "csidh"                     # CSIDH
    SYNDROME_DECODING = "syndrome_decoding"  # Syndrome-Decoding
    RANK_METRIC = "rank_metric"         # Rank-Metric
    MINRANK = "minrank"                 # MinRank
    UOV = "uov"                         # UOV
    LPN = "lpn"                         # LPN
    LATTICE_ISOMORPHISM = "lattice_isomorphism"  # Lattice-Isomorphism
    GEMSS = "gemss"                     # GeMSS


@dataclass
class ParameterSet:
    """一组具体参数"""
    name: str                       # e.g. "ML-KEM-768"
    nist_level: int                 # 1/2/3/4/5
    pk_bytes: int = 0
    sk_bytes: int = 0
    ct_or_sig_bytes: int = 0        # ciphertext (KEM) or signature (SIG)
    ss_bytes: int = 0               # shared secret (KEM only)
    # LWE/MLWE 参数（供 lwe-estimator 使用）
    lattice_n: int = 0              # ring dimension
    lattice_k: int = 0              # module rank
    lattice_q: int = 0              # modulus
    lattice_eta: int = 0            # CBD parameter
    notes: str = ""


@dataclass
class Algorithm:
    """一个具体算法"""
    id: str                         # 唯一标识，如 "ml-kem"
    name: str                       # 显示名，如 "ML-KEM (Kyber)"
    scenarios: list[Scenario]
    assumptions: list[Assumption]
    parameter_sets: list[ParameterSet] = field(default_factory=list)
    library: str = "native"         # 底层实现
    oqs_name_prefix: str = ""       # 算法名前缀
    description: str = ""
    reference: str = ""             # 标准/论文引用

    def to_dict(self) -> dict:
        """序列化为字典，library 字段输出为 '自研实现'。"""
        return {
            "id": self.id,
            "name": self.name,
            "scenarios": [s.value for s in self.scenarios],
            "assumptions": [a.value for a in self.assumptions],
            "parameter_sets": [
                {
                    "name": ps.name,
                    "nist_level": ps.nist_level,
                    "pk_bytes": ps.pk_bytes,
                    "sk_bytes": ps.sk_bytes,
                    "ct_or_sig_bytes": ps.ct_or_sig_bytes,
                    "ss_bytes": ps.ss_bytes,
                    "lattice_n": ps.lattice_n,
                    "lattice_k": ps.lattice_k,
                    "lattice_q": ps.lattice_q,
                    "lattice_eta": ps.lattice_eta,
                    "notes": ps.notes,
                }
                for ps in self.parameter_sets
            ],
            "library": "自研实现",
            "description": self.description,
            "reference": self.reference,
        }


# ---------------------------------------------------------------------------
# 全局注册表
# ---------------------------------------------------------------------------

ALGORITHMS: list[Algorithm] = [
    # ======================== KEM ========================
    Algorithm(
        id="ml-kem",
        name="ML-KEM (Kyber)",
        scenarios=[Scenario.KEM, Scenario.AKE, Scenario.HYBRID_TLS, Scenario.ENCRYPTION],
        assumptions=[Assumption.MLWE],
        library="native",
        oqs_name_prefix="ML-KEM",
        description="格基密钥封装机制，基于模格带误差学习问题",
        reference="FIPS 203",
        parameter_sets=[
            ParameterSet("ML-KEM-512", 1, 800, 1632, 768, 32,
                         lattice_n=256, lattice_k=2, lattice_q=3329, lattice_eta=3),
            ParameterSet("ML-KEM-768", 3, 1184, 2400, 1088, 32,
                         lattice_n=256, lattice_k=3, lattice_q=3329, lattice_eta=2),
            ParameterSet("ML-KEM-1024", 5, 1568, 3168, 1568, 32,
                         lattice_n=256, lattice_k=4, lattice_q=3329, lattice_eta=2),
        ],
    ),
    Algorithm(
        id="frodokem",
        name="FrodoKEM",
        scenarios=[Scenario.KEM, Scenario.ENCRYPTION],
        assumptions=[Assumption.LWE],
        library="native",
        oqs_name_prefix="FrodoKEM",
        description="基于标准 LWE 的保守 KEM，无环结构",
        reference="NIST Round 3 alternate",
        parameter_sets=[
            ParameterSet("FrodoKEM-640-AES", 1, 9616, 19888, 9752, 16,
                         lattice_n=640, lattice_q=32768, lattice_eta=0,
                         notes="sigma=2.8, 无环结构"),
            ParameterSet("FrodoKEM-976-AES", 3, 15632, 31296, 15768, 24,
                         lattice_n=976, lattice_q=65536, lattice_eta=0),
            ParameterSet("FrodoKEM-1344-AES", 5, 21520, 43088, 21656, 32,
                         lattice_n=1344, lattice_q=65536, lattice_eta=0),
        ],
    ),
    Algorithm(
        id="classic-mceliece",
        name="Classic McEliece",
        scenarios=[Scenario.KEM],
        assumptions=[Assumption.CODE],
        library="native",
        oqs_name_prefix="Classic-McEliece",
        description="基于 Goppa 码的 KEM，公钥极大但密文极小",
        reference="NIST Round 4",
        parameter_sets=[
            ParameterSet("Classic-McEliece-348864", 1, 261120, 6492, 96, 32),
            ParameterSet("Classic-McEliece-460896", 3, 524160, 13608, 156, 32),
            ParameterSet("Classic-McEliece-6688128", 5, 1044992, 13932, 208, 32),
        ],
    ),
    Algorithm(
        id="bike",
        name="BIKE",
        scenarios=[Scenario.KEM],
        assumptions=[Assumption.CODE],
        library="native",
        oqs_name_prefix="BIKE",
        description="基于 QC-MDPC 码的 KEM",
        reference="NIST Round 4",
        parameter_sets=[
            ParameterSet("BIKE-L1", 1, 1541, 3749, 1573, 32),
            ParameterSet("BIKE-L3", 3, 3083, 7467, 3115, 32),
            ParameterSet("BIKE-L5", 5, 5122, 12427, 5154, 32),
        ],
    ),
    Algorithm(
        id="hqc",
        name="HQC",
        scenarios=[Scenario.KEM],
        assumptions=[Assumption.CODE],
        library="native",
        oqs_name_prefix="HQC",
        description="基于准循环码的 KEM",
        reference="NIST Round 4 → standardization",
        parameter_sets=[
            ParameterSet("HQC-128", 1, 2249, 2289, 4497, 64,
                         notes="准循环码 KEM"),
            ParameterSet("HQC-192", 3, 4522, 4562, 9042, 64,
                         notes="准循环码 KEM"),
            ParameterSet("HQC-256", 5, 7245, 7285, 14469, 64,
                         notes="准循环码 KEM"),
        ],
    ),
    Algorithm(
        id="ntru",
        name="NTRU",
        scenarios=[Scenario.KEM, Scenario.ENCRYPTION],
        assumptions=[Assumption.NTRU],
        library="native",
        oqs_name_prefix="NTRU",
        description="基于 NTRU 格的 KEM",
        reference="NIST Round 3",
        parameter_sets=[
            ParameterSet("NTRU-HPS-2048-509", 1, 699, 935, 699, 32),
            ParameterSet("NTRU-HPS-2048-677", 3, 930, 1234, 930, 32),
            ParameterSet("NTRU-HRSS-701", 3, 1138, 1450, 1138, 32),
        ],
    ),

    # ======================== SIGNATURE ========================
    Algorithm(
        id="ml-dsa",
        name="ML-DSA (Dilithium)",
        scenarios=[Scenario.SIGNATURE, Scenario.THRESHOLD_SIGNATURE],
        assumptions=[Assumption.MLWE, Assumption.SIS],
        library="native",
        oqs_name_prefix="ML-DSA",
        description="格基数字签名方案，基于模格 LWE 和 SIS 问题",
        reference="FIPS 204",
        parameter_sets=[
            ParameterSet("ML-DSA-44", 2, 1312, 2560, 2420, 0,
                         lattice_n=256, lattice_k=4, lattice_q=8380417, lattice_eta=2),
            ParameterSet("ML-DSA-65", 3, 1952, 4032, 3309, 0,
                         lattice_n=256, lattice_k=6, lattice_q=8380417, lattice_eta=4),
            ParameterSet("ML-DSA-87", 5, 2592, 4896, 4627, 0,
                         lattice_n=256, lattice_k=8, lattice_q=8380417, lattice_eta=2),
        ],
    ),
    Algorithm(
        id="falcon",
        name="Falcon",
        scenarios=[Scenario.SIGNATURE, Scenario.THRESHOLD_SIGNATURE],
        assumptions=[Assumption.NTRU],
        library="native",
        oqs_name_prefix="Falcon",
        description="基于 NTRU 格的紧凑签名（使用 GPV 框架）",
        reference="NIST Round 3 selected",
        parameter_sets=[
            ParameterSet("Falcon-512", 1, 897, 1281, 752, 0,
                         lattice_n=512, lattice_q=12289),
            ParameterSet("Falcon-1024", 5, 1793, 2305, 1462, 0,
                         lattice_n=1024, lattice_q=12289),
        ],
    ),
    Algorithm(
        id="slh-dsa",
        name="SLH-DSA (SPHINCS+)",
        scenarios=[Scenario.SIGNATURE],
        assumptions=[Assumption.HASH],
        library="native",
        oqs_name_prefix="SLH-DSA",
        description="无状态哈希基签名方案，安全性仅依赖哈希函数",
        reference="FIPS 205",
        parameter_sets=[
            ParameterSet("SLH-DSA-SHA2-128f", 1, 32, 64, 17088, 0),
            ParameterSet("SLH-DSA-SHA2-128s", 1, 32, 64, 7856, 0),
            ParameterSet("SLH-DSA-SHA2-192f", 3, 48, 96, 35664, 0),
            ParameterSet("SLH-DSA-SHA2-256f", 5, 64, 128, 49856, 0),
        ],
    ),
    Algorithm(
        id="mayo",
        name="MAYO",
        scenarios=[Scenario.SIGNATURE],
        assumptions=[Assumption.MULTIVARIATE],
        library="native",
        oqs_name_prefix="MAYO",
        description="基于多变量二次方程的签名方案",
        reference="NIST additional signatures",
        parameter_sets=[
            ParameterSet("MAYO-1", 1, 1168, 24, 321, 0),
            ParameterSet("MAYO-2", 1, 5488, 24, 180, 0),
            ParameterSet("MAYO-3", 3, 2656, 32, 577, 0),
            ParameterSet("MAYO-5", 5, 5008, 40, 838, 0),
        ],
    ),

    # ======================== HOMOMORPHIC ENCRYPTION ========================
    Algorithm(
        id="seal-bfv",
        name="BFV 同态加密",
        scenarios=[Scenario.HOMOMORPHIC],
        assumptions=[Assumption.RLWE],
        library="native",
        description="BFV 方案，支持整数同态运算",
        reference="Fan-Vercauteren 2012",
        parameter_sets=[
            ParameterSet("BFV-4096-128", 1, 0, 0, 0, 0,
                         lattice_n=4096, lattice_q=0, notes="poly_modulus_degree=4096"),
            ParameterSet("BFV-8192-192", 3, 0, 0, 0, 0,
                         lattice_n=8192, lattice_q=0, notes="poly_modulus_degree=8192"),
            ParameterSet("BFV-16384-256", 5, 0, 0, 0, 0,
                         lattice_n=16384, lattice_q=0, notes="poly_modulus_degree=16384"),
        ],
    ),
    Algorithm(
        id="seal-ckks",
        name="CKKS 同态加密",
        scenarios=[Scenario.HOMOMORPHIC],
        assumptions=[Assumption.RLWE],
        library="native",
        description="CKKS 方案，支持近似实数同态运算",
        reference="Cheon-Kim-Kim-Song 2017",
        parameter_sets=[
            ParameterSet("CKKS-8192", 3, 0, 0, 0, 0,
                         lattice_n=8192, notes="poly_modulus_degree=8192, scale=2^40"),
            ParameterSet("CKKS-16384", 5, 0, 0, 0, 0,
                         lattice_n=16384, notes="poly_modulus_degree=16384, scale=2^40"),
        ],
    ),
    Algorithm(
        id="openfhe-bgv",
        name="BGV 同态加密",
        scenarios=[Scenario.HOMOMORPHIC],
        assumptions=[Assumption.RLWE],
        library="native",
        description="BGV 方案，支持精确整数同态运算",
        reference="Brakerski-Gentry-Vaikuntanathan 2012",
        parameter_sets=[
            ParameterSet("BGV-65537-128", 1, 0, 0, 0, 0,
                         lattice_n=8192, notes="plaintext_modulus=65537"),
        ],
    ),

    # ======================== HYBRID TLS / VPN ========================
    Algorithm(
        id="hybrid-x25519-mlkem768",
        name="X25519+ML-KEM-768 (Hybrid TLS)",
        scenarios=[Scenario.HYBRID_TLS, Scenario.AKE],
        assumptions=[Assumption.HYBRID, Assumption.MLWE],
        library="native",
        description="经典 X25519 + ML-KEM-768 混合密钥交换，用于 TLS 1.3",
        reference="draft-ietf-tls-hybrid-design, Chrome/Firefox 已部署",
        parameter_sets=[
            ParameterSet("X25519MLKEM768", 3, 1216, 2432, 1120, 32,
                         notes="TLS named group 0x11EC (Chrome) / 0x6399 (experimental)"),
        ],
    ),
    Algorithm(
        id="hybrid-x25519-kyber768",
        name="X25519+Kyber-768 (Legacy Hybrid)",
        scenarios=[Scenario.HYBRID_TLS, Scenario.AKE],
        assumptions=[Assumption.HYBRID, Assumption.MLWE],
        library="native",
        description="经典 X25519 + Kyber-768 混合（过渡期兼容）",
        parameter_sets=[
            ParameterSet("X25519Kyber768", 3, 1216, 2432, 1120, 32),
        ],
    ),

    # ======================== AKE (standalone) ========================
    Algorithm(
        id="lattice-ake",
        name="格基认证密钥交换 (Lattice AKE)",
        scenarios=[Scenario.AKE],
        assumptions=[Assumption.MLWE, Assumption.RLWE],
        library="native",
        description="基于 ML-KEM + ML-DSA 组合的认证密钥交换协议（SIGMA-like）",
        reference="技术协议-自主调优单元",
        parameter_sets=[
            ParameterSet("AKE-MLKEM768-MLDSA65", 3, 0, 0, 0, 32,
                         notes="KEM=ML-KEM-768, SIG=ML-DSA-65, 双向认证"),
        ],
    ),

    # ======================== THRESHOLD SIGNATURE ========================
    Algorithm(
        id="threshold-ml-dsa",
        name="门限 ML-DSA (Threshold Dilithium)",
        scenarios=[Scenario.THRESHOLD_SIGNATURE],
        assumptions=[Assumption.MLWE, Assumption.SIS],
        library="native",
        description="基于 Shamir 秘密共享的 ML-DSA 门限签名（t-of-n）",
        reference="Research: Cozzo-Smart 2023, Damgård et al. 2024",
        parameter_sets=[
            ParameterSet("Threshold-ML-DSA-65-3of5", 3, 0, 0, 0, 0,
                         notes="t=3, n=5, 基于 ML-DSA-65"),
        ],
    ),
    Algorithm(
        id="threshold-falcon",
        name="门限 Falcon (Threshold Falcon)",
        scenarios=[Scenario.THRESHOLD_SIGNATURE],
        assumptions=[Assumption.NTRU],
        library="native",
        description="基于 Falcon 的门限签名变体",
        reference="Research: del Pino et al. 2024",
        parameter_sets=[
            ParameterSet("Threshold-Falcon-512-2of3", 1, 0, 0, 0, 0,
                         notes="t=2, n=3, 基于 Falcon-512"),
        ],
    ),
]


# ---------------------------------------------------------------------------
# 查询辅助函数
# ---------------------------------------------------------------------------

def get_all_algorithms() -> list[Algorithm]:
    return ALGORITHMS


def get_by_scenario(scenario: Scenario) -> list[Algorithm]:
    return [a for a in ALGORITHMS if scenario in a.scenarios]


def get_by_assumption(assumption: Assumption) -> list[Algorithm]:
    return [a for a in ALGORITHMS if assumption in a.assumptions]


def get_by_id(algorithm_id: str) -> Optional[Algorithm]:
    for a in ALGORITHMS:
        if a.id == algorithm_id:
            return a
    return None


def get_scenario_tree() -> dict:
    """返回 场景 → 假设 → 算法 的嵌套树，供前端渲染。"""
    tree: dict = {}
    for scenario in Scenario:
        algos = get_by_scenario(scenario)
        assumptions_map: dict = {}
        for algo in algos:
            for assumption in algo.assumptions:
                if assumption.value not in assumptions_map:
                    assumptions_map[assumption.value] = []
                assumptions_map[assumption.value].append({
                    "id": algo.id,
                    "name": algo.name,
                    "parameter_sets": [
                        {"name": ps.name, "nist_level": ps.nist_level}
                        for ps in algo.parameter_sets
                    ],
                })
        tree[scenario.value] = assumptions_map
    return tree

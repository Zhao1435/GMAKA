import struct
import time
import statistics
from typing import Optional, Tuple, List, Dict, Any
from dataclasses import dataclass, field

from crypto.sm2 import SM2, ECPoint
from crypto.sm3 import SM3


@dataclass
class KeyAgreementResult:
    """密钥协商结果"""
    shared_key: bytes  # 32字节共享密钥
    dh_results: Tuple[bytes, bytes, bytes]  # 三次DH计算结果
    computation_time_ms: float = 0.0  # 计算耗时

    def __str__(self):
        return f"SharedKey({self.shared_key.hex()[:16]}..., time={self.computation_time_ms:.2f}ms)"


@dataclass
class DeviceKeys:
    """设备密钥集合"""
    device_id: str
    device_type: str  # "ground_station" 或 "drone"

    # 三对密钥
    identity_private: int
    identity_public: ECPoint

    periodic_private: Optional[int] = None
    periodic_public: Optional[ECPoint] = None

    ephemeral_private: Optional[int] = None
    ephemeral_public: Optional[ECPoint] = None

    # 对端密钥（从认证消息中获取）
    peer_identity_public: Optional[ECPoint] = None
    peer_periodic_public: Optional[ECPoint] = None
    peer_ephemeral_public: Optional[ECPoint] = None

    def generate_periodic_keys(self):
        """生成定期密钥对"""
        self.periodic_private, self.periodic_public = SM2.generate_keypair()
        return self.periodic_public

    def generate_ephemeral_keys(self):
        """生成临时密钥对"""
        self.ephemeral_private, self.ephemeral_public = SM2.generate_keypair()
        return self.ephemeral_public

    def set_peer_keys(self, identity_pub: ECPoint, periodic_pub: ECPoint, ephemeral_pub: ECPoint):
        """设置对端公钥"""
        self.peer_identity_public = identity_pub
        self.peer_periodic_public = periodic_pub
        self.peer_ephemeral_public = ephemeral_pub


class TripleKeyAgreement:
    """三对密钥协商 - 实现NAXOS技巧"""

    def __init__(self, debug: bool = True):
        self.debug = debug
        self.profiler = KeyAgreementProfiler()

    def _hkdf_derive(self, salt: bytes, ikm: bytes, info: bytes, length: int) -> bytes:
        """HKDF密钥派生函数 - 用于NAXOS技巧"""
        return SM3.hkdf(
            salt=salt,
            ikm=ikm,
            info=info,
            length=length
        )

    def _derive_effective_key(self, identity_private: int, temporary_private: int, info: bytes) -> int:
        """
        NAXOS技巧：派生有效临时私钥
        
        根据流程图：
        - edg = Hk(eds, d) 或 tdu_derived = Hk(tdu, d_uav)
        
        Args:
            identity_private: 身份私钥
            temporary_private: 临时/定期私钥
            info: 标识类型 ("td" 或 "ed")
        
        Returns:
            派生的有效私钥
        """
        id_priv_bytes = identity_private.to_bytes(32, 'big')
        temp_priv_bytes = temporary_private.to_bytes(32, 'big')
        
        # 有效私钥 = HKDF(空, 临时私钥 || 身份私钥, info, 32)
        derived_bytes = self._hkdf_derive(
            salt=b"",
            ikm=temp_priv_bytes + id_priv_bytes,
            info=info,
            length=32
        )
        
        return int.from_bytes(derived_bytes, 'big')

    def compute_shared_key(self, local_keys: DeviceKeys, peer_keys: DeviceKeys) -> Optional[KeyAgreementResult]:
        """
        计算共享密钥

        Args:
            local_keys: 本地设备密钥
            peer_keys: 对端设备密钥

        Returns:
            KeyAgreementResult: 密钥协商结果
        """
        start_time = time.perf_counter()

        try:
            if self.debug:
                print(f"\n[三对密钥协商] 开始计算共享密钥")
                print(f"本地设备: {local_keys.device_id} ({local_keys.device_type})")
                print(f"对端设备: {peer_keys.device_id} ({peer_keys.device_type})")

            # 验证必要的密钥是否存在
            required_keys = []
            if local_keys.device_type == "ground_station":
                required_keys = [
                    (local_keys.identity_private, "本地身份私钥"),
                    (local_keys.ephemeral_private, "本地临时私钥"),
                    (peer_keys.identity_public, "对端身份公钥"),
                    (peer_keys.periodic_public, "对端定期公钥"),
                    (peer_keys.ephemeral_public, "对端临时公钥")
                ]
            else:  # drone
                required_keys = [
                    (local_keys.identity_private, "本地身份私钥"),
                    (local_keys.periodic_private, "本地定期私钥"),
                    (local_keys.ephemeral_private, "本地临时私钥"),
                    (peer_keys.identity_public, "对端身份公钥"),
                    (peer_keys.ephemeral_public, "对端临时公钥")
                ]

            # 检查所有必要密钥
            for key, desc in required_keys:
                if key is None:
                    raise ValueError(f"缺少必要的密钥: {desc}")

            # 执行三次DH计算（使用NAXOS技巧）
            dh_results = []

            if local_keys.device_type == "ground_station":
                # 地面站计算方式 - 使用NAXOS技巧
                if self.debug:
                    print("  计算方式：地面站 (使用NAXOS技巧)")

                # NAXOS技巧：派生有效临时私钥和有效定期私钥
                # edg = Hk(eds, d), tdg = Hk(tds, d)
                if local_keys.periodic_private is not None:
                    effective_td = self._derive_effective_key(
                        local_keys.identity_private,
                        local_keys.periodic_private,
                        b"Hk"
                    )
                else:
                    effective_td = local_keys.identity_private  # 如果没有定期密钥，使用身份密钥
                
                effective_ed = self._derive_effective_key(
                    local_keys.identity_private,
                    local_keys.ephemeral_private,
                    b"Hk"
                )

                if self.debug:
                    print("    NAXOS派生完成: 有效定期私钥、有效临时私钥")

                # 1. 有效定期私钥 × 对端定期公钥 (DH1)
                dh1 = self._compute_dh(
                    effective_td,
                    peer_keys.periodic_public,
                    "有效定期私钥 × 对端定期公钥 (NAXOS)"
                )

                # 2. 有效临时私钥 × 对端临时公钥 (DH2)
                dh2 = self._compute_dh(
                    effective_ed,
                    peer_keys.ephemeral_public,
                    "有效临时私钥 × 对端临时公钥 (NAXOS)"
                )

                # 3. 有效临时私钥 × 对端临时公钥 (DH3) - 与DH2相同
                dh3 = self._compute_dh(
                    effective_ed,
                    peer_keys.ephemeral_public,
                    "有效临时私钥 × 对端临时公钥 (NAXOS)"
                )

            else:  # 无人机计算方式 - 使用NAXOS技巧
                if self.debug:
                    print("  计算方式：无人机 (使用NAXOS技巧)")

                # NAXOS技巧：派生有效临时私钥和有效定期私钥
                # tdu_derived = Hk(tdu, d_uav), edu_derived = Hk(edu, d_uav)
                effective_tdu = self._derive_effective_key(
                    local_keys.identity_private,
                    local_keys.periodic_private,
                    b"Hk"
                )
                
                effective_edu = self._derive_effective_key(
                    local_keys.identity_private,
                    local_keys.ephemeral_private,
                    b"Hk"
                )

                if self.debug:
                    print("    NAXOS派生完成: 有效定期私钥、有效临时私钥")

                # 1. 有效定期私钥 × 对端定期公钥 (DH1) - 地面站发送的TPg
                dh1 = self._compute_dh(
                    effective_tdu,
                    peer_keys.periodic_public,
                    "有效定期私钥 × 对端定期公钥 (NAXOS)"
                )

                # 2. 有效临时私钥 × 对端临时公钥 (DH2) - 地面站发送的EPg
                dh2 = self._compute_dh(
                    effective_edu,
                    peer_keys.ephemeral_public,
                    "有效临时私钥 × 对端临时公钥 (NAXOS)"
                )

                # 3. 有效临时私钥 × 对端临时公钥 (DH3) - 与DH2相同
                dh3 = self._compute_dh(
                    effective_edu,
                    peer_keys.ephemeral_public,
                    "有效临时私钥 × 对端临时公钥 (NAXOS)"
                )

            dh_results = (dh1, dh2, dh3)

            # 合并DH结果并派生共享密钥
            combined = dh1 + dh2 + dh3
            shared_key = self._kdf(combined, 32)

            end_time = time.perf_counter()
            computation_time_ms = (end_time - start_time) * 1000

            # 记录性能指标
            self.profiler.record_computation(
                local_keys.device_type,
                local_keys.device_id,
                computation_time_ms,
                True
            )

            result = KeyAgreementResult(
                shared_key=shared_key,
                dh_results=dh_results,
                computation_time_ms=computation_time_ms
            )

            if self.debug:
                print(f"  ✅ 共享密钥生成成功！")
                print(f"    共享密钥: {shared_key.hex()[:16]}...")
                print(f"    计算耗时: {computation_time_ms:.2f} ms")
                print(f"    DH结果1: {dh1.hex()[:8]}...")
                print(f"    DH结果2: {dh2.hex()[:8]}...")
                print(f"    DH结果3: {dh3.hex()[:8]}...")

            return result

        except Exception as e:
            end_time = time.perf_counter()
            computation_time_ms = (end_time - start_time) * 1000

            self.profiler.record_computation(
                local_keys.device_type,
                local_keys.device_id,
                computation_time_ms,
                False
            )

            if self.debug:
                print(f"  ❌ 密钥协商失败: {e}")
            return None

    def _compute_dh(self, private_key: int, public_key: ECPoint, desc: str = "") -> bytes:
        """计算椭圆曲线DH"""
        if private_key is None or public_key is None:
            raise ValueError("DH计算参数不能为空")

        start_time = time.perf_counter()
        shared_point = SM2.scalar_mult(private_key, public_key)

        # 确保共享点有效
        if shared_point is None or shared_point.is_infinity:
            raise ValueError("DH计算失败：无效的共享点")

        dh_output = shared_point.x.to_bytes(32, 'big') + shared_point.y.to_bytes(32, 'big')
        end_time = time.perf_counter()

        computation_time = (end_time - start_time) * 1000
        self.profiler.record_dh_computation(desc, computation_time)

        if self.debug and desc:
            print(f"  [{desc}] {dh_output.hex()[:8]}... ({computation_time:.2f}ms)")

        return dh_output

    def _kdf(self, z: bytes, klen: int) -> bytes:
        """SM3-KDF密钥派生函数"""
        if klen == 0:
            return b''

        start_time = time.perf_counter()
        ct = 1
        ha = b''

        while len(ha) < klen:
            ct_bytes = struct.pack('>I', ct)
            hash_val = SM3.hash(z + ct_bytes)
            ha += hash_val
            ct += 1

        end_time = time.perf_counter()
        computation_time = (end_time - start_time) * 1000
        self.profiler.record_kdf_computation(klen, computation_time)

        result = ha[:klen]

        if self.debug:
            print(f"  [KDF] 派生 {klen} 字节密钥: {result.hex()[:8]}... ({computation_time:.2f}ms)")

        return result

    def get_performance_stats(self) -> Dict[str, Any]:
        """获取性能统计"""
        return self.profiler.get_stats()


class KeyAgreementProfiler:
    """密钥协商性能分析器"""

    def __init__(self):
        self.dh_computations: List[Dict[str, Any]] = []
        self.kdf_computations: List[Dict[str, Any]] = []
        self.total_computations: List[Dict[str, Any]] = []
        self.device_stats: Dict[str, Dict[str, Any]] = {}

    def record_dh_computation(self, operation: str, time_ms: float):
        """记录DH计算性能"""
        self.dh_computations.append({
            "operation": operation,
            "time_ms": time_ms,
            "timestamp": time.time()
        })

    def record_kdf_computation(self, key_len: int, time_ms: float):
        """记录KDF计算性能"""
        self.kdf_computations.append({
            "key_length": key_len,
            "time_ms": time_ms,
            "timestamp": time.time()
        })

    def record_computation(self, device_type: str, device_id: str, time_ms: float, success: bool):
        """记录完整计算性能"""
        self.total_computations.append({
            "device_type": device_type,
            "device_id": device_id,
            "time_ms": time_ms,
            "success": success,
            "timestamp": time.time()
        })

        # 更新设备统计
        if device_id not in self.device_stats:
            self.device_stats[device_id] = {
                "device_type": device_type,
                "total_computations": 0,
                "successful_computations": 0,
                "total_time_ms": 0,
                "times": []
            }

        stats = self.device_stats[device_id]
        stats["total_computations"] += 1
        stats["total_time_ms"] += time_ms
        stats["times"].append(time_ms)

        if success:
            stats["successful_computations"] += 1

    def get_stats(self) -> Dict[str, Any]:
        """获取统计信息"""
        if not self.dh_computations:
            return {}

        # DH计算统计
        dh_times = [c["time_ms"] for c in self.dh_computations]
        avg_dh_time = statistics.mean(dh_times) if dh_times else 0

        # KDF计算统计
        kdf_times = [c["time_ms"] for c in self.kdf_computations]
        avg_kdf_time = statistics.mean(kdf_times) if kdf_times else 0

        # 总体统计
        total_times = [c["time_ms"] for c in self.total_computations if c.get("success", False)]
        success_computations = [c for c in self.total_computations if c.get("success", False)]
        success_rate = len(success_computations) / len(self.total_computations) * 100 if self.total_computations else 0

        # 按设备统计
        device_details = {}
        for device_id, stats in self.device_stats.items():
            if stats["times"]:
                device_details[device_id] = {
                    "device_type": stats["device_type"],
                    "total_computations": stats["total_computations"],
                    "successful_computations": stats["successful_computations"],
                    "success_rate": stats["successful_computations"] / stats["total_computations"] * 100,
                    "avg_time_ms": statistics.mean(stats["times"]),
                    "min_time_ms": min(stats["times"]),
                    "max_time_ms": max(stats["times"]),
                    "total_time_ms": stats["total_time_ms"]
                }

        return {
            "dh_computations": {
                "count": len(self.dh_computations),
                "avg_time_ms": avg_dh_time,
                "min_time_ms": min(dh_times) if dh_times else 0,
                "max_time_ms": max(dh_times) if dh_times else 0,
                "total_time_ms": sum(dh_times)
            },
            "kdf_computations": {
                "count": len(self.kdf_computations),
                "avg_time_ms": avg_kdf_time,
                "min_time_ms": min(kdf_times) if kdf_times else 0,
                "max_time_ms": max(kdf_times) if kdf_times else 0,
                "total_time_ms": sum(kdf_times)
            },
            "overall": {
                "total_computations": len(self.total_computations),
                "successful_computations": len(success_computations),
                "success_rate": success_rate,
                "avg_total_time_ms": statistics.mean(total_times) if total_times else 0,
                "min_total_time_ms": min(total_times) if total_times else 0,
                "max_total_time_ms": max(total_times) if total_times else 0,
                "total_time_ms": sum(total_times)
            },
            "device_details": device_details
        }
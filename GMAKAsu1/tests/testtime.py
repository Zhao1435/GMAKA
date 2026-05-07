"""
protocol_timing_complete.py - 完整协议时间测量（按照流程图实现）
优化：细化所有密码学操作计时，输出类似示例的全过程统计
"""
import os
import sys
import time
import statistics
import unittest
import struct
import hashlib
from typing import Tuple, Any, Dict, Optional

# 添加项目根目录到Python路径
current_dir = os.path.dirname(os.path.abspath(__file__))
parent_dir = os.path.dirname(current_dir)
sys.path.insert(0, parent_dir)

try:
    from configs.factory_config_generator import FactoryConfigGenerator
    from devices.ground_station import GroundStation
    from devices.drone import Drone
    from encryption.double_ratchet import DoubleRatchet
    from crypto.sm2 import SM2, ECPoint
    from crypto.sm3 import SM3
    from crypto.sm4 import SM4
    from key_agreement.triple_key_agreement import TripleKeyAgreement, DeviceKeys
    print("✅ 所有模块导入成功")
except ImportError as e:
    print(f"❌ 模块导入失败: {e}")
    sys.exit(1)


class ProtocolTimingComplete:
    """完整协议时间测量（按照流程图实现）"""

    def __init__(self, debug: bool = False):
        self.debug = debug
        self.config_dir = "timing_test_configs"
        self.ground_station = None
        self.drone = None
        self.key_agreement = TripleKeyAgreement(debug=debug)  # 用于密钥协商

        # 详细时间测量结果（动态添加操作名）
        self.timing_details = {}   # key: 操作名, value: 耗时列表（毫秒）

        # 步骤时间汇总
        self.step_times = {
            "双向认证": {},
            "密钥协商": {},
            "双棘轮初始化": {},
            "安全通信": {}
        }

        # 通信开销统计（分阶段）
        self.comm_breakdown = {
            "双向认证": 0,
            "密钥协商": 0,
            "双棘轮初始化": 0,
            "安全通信": 0
        }
        self.total_comm_bytes = 0

        # 确保配置目录存在
        os.makedirs(self.config_dir, exist_ok=True)

    def add_comm_bytes(self, size: int, phase: str):
        """累加通信字节数（分阶段）"""
        self.total_comm_bytes += size
        if phase in self.comm_breakdown:
            self.comm_breakdown[phase] += size
        if self.debug:
            print(f"[通信 {phase}] +{size} bytes (累计: {self.total_comm_bytes})")

    def time_operation(self, operation_name: str, func, *args, iterations: int = 1, **kwargs) -> Tuple[float, float, Any]:
        """
        计时单个操作（动态记录操作名）
        返回: (平均耗时ms, 标准差ms, 函数结果)
        """
        times = []
        result = None
        for i in range(iterations):
            start = time.perf_counter()
            result = func(*args, **kwargs)
            end = time.perf_counter()
            elapsed = (end - start) * 1000  # 毫秒
            times.append(elapsed)
            # 如果迭代多次，跳过第一次作为预热（目前iterations均为1，无需预热）
        # 动态记录
        self.timing_details.setdefault(operation_name, []).extend(times)
        avg = statistics.mean(times) if times else 0
        std = statistics.stdev(times) if len(times) > 1 else 0
        return avg, std, result

    # ---------- 底层操作包装（便于计时） ----------
    def _random_bytes(self, n: int) -> bytes:
        _, _, result = self.time_operation("random", os.urandom, n, iterations=1)
        return result

    def _hkdf(self, salt: bytes, ikm: bytes, info: bytes, length: int) -> bytes:
        _, _, result = self.time_operation("hkdf", SM3.hkdf, salt, ikm, info, length, iterations=1)
        return result

    def _hmac(self, key: bytes, data: bytes) -> bytes:
        _, _, result = self.time_operation("hmac", SM3.hmac, key, data, iterations=1)
        return result

    def _scalar_mult(self, k: int, point: ECPoint) -> ECPoint:
        _, _, result = self.time_operation("ec_mul", SM2.scalar_mult, k, point, iterations=1)
        return result

    # ---------- 环境设置 ----------
    def setup_environment(self) -> bool:
        """设置测试环境（加载设备）"""
        print("="*80)
        print("设置测试环境")
        print("="*80)

        try:
            generator = FactoryConfigGenerator(output_dir=self.config_dir)
            ground_station_config, drone_configs = generator.generate_all_configs()

            if "侦察无人机-001" not in drone_configs:
                print("❌ 无人机配置文件缺失")
                return False

            print("✅ 配置文件生成完成")
            gs_config = os.path.join(self.config_dir, "地面站-001_config.json")
            self.ground_station = GroundStation(gs_config, debug=self.debug)
            drone_config = os.path.join(self.config_dir, "侦察无人机-001_config.json")
            self.drone = Drone(drone_config, debug=self.debug)
            print("✅ 设备加载完成")
            return True
        except Exception as e:
            print(f"❌ 环境设置失败: {e}")
            return False

    # ---------- 核心测量：按照流程图实现第一次握手 ----------
    def measure_full_handshake(self) -> bool:
        """
        按照流程图执行完整握手，仅实现第一次加密通信
        步骤：
        1. 地面站生成 Msg1 并发送
        2. 无人机验证 Msg1，生成 Msg2 并发送
        3. 双方计算共享密钥 sk（使用 TripleKeyAgreement）
        4. 地面站生成 Msg3 和 MAC1，发送
        5. 无人机验证 MAC1，生成一次性密钥对，计算 DHout，派生 RK, CKus, CKur，
           派生消息密钥 mk1，加密数据得到 Msg4 和 MAC2，发送
        6. 地面站验证 MAC2，解密得到数据，第一次通信完成
        """
        print("\n" + "="*80)
        print("执行完整握手协议（按照流程图）")
        print("="*80)

        try:
            # ---------- 第1步：地面站生成 Msg1 ----------
            print("\n1. 地面站生成 Msg1...")

            # 生成临时 DH 密钥对 (tds, TPs) —— 作为 periodic 密钥
            tds_time, _, (tds, TPs) = self.time_operation(
                "keygen", SM2.generate_keypair, iterations=1
            )
            # 生成一次性 DH 密钥对 (eds, Eps) —— 作为 ephemeral 密钥
            eds_time, _, (eds, Eps) = self.time_operation(
                "keygen", SM2.generate_keypair, iterations=1
            )

            Ts1 = int(time.time()).to_bytes(8, 'big')
            nonces1 = self._random_bytes(16)
            gs_id = self.ground_station.device_id.encode()
            
            # 计算 Hk 密钥派生
            d = self.ground_station.key_pairs.identity_private
            eds_bytes = eds.to_bytes(32, 'big')
            tds_bytes = tds.to_bytes(32, 'big')
            d_bytes = d.to_bytes(32, 'big')
            
            edg = int.from_bytes(self._hkdf(b"", eds_bytes + d_bytes, b"Hk", 32), 'big')
            tdg = int.from_bytes(self._hkdf(b"", tds_bytes + d_bytes, b"Hk", 32), 'big')
            
            # 计算 TPg = tdg * G, EPg = edg * G
            G = ECPoint(SM2.Gx, SM2.Gy)
            TPg = self._scalar_mult(tdg, G)
            EPg = self._scalar_mult(edg, G)
            
            # 构造待签名消息 M1: Sid || Tg1 || TPgr || EPgr || Ng1 || IDg
            TPg_bytes = TPg.to_bytes(compressed=False)
            EPg_bytes = EPg.to_bytes(compressed=False)
            data_to_sign = gs_id + Ts1 + TPg_bytes + EPg_bytes + nonces1 + gs_id
            
            # 签名
            sign_time, _, signature = self.time_operation(
                "sign",
                SM2.sign,
                d,
                data_to_sign,
                user_id=gs_id
            )

            # 构造 Msg1: Sid || Tg1 || TSg' || ESg' || N1 || Signm
            TPg_bytes = TPg.to_bytes(compressed=False)  # 未压缩格式 65字节
            EPg_bytes = EPg.to_bytes(compressed=False)
            Msg1 = gs_id + Ts1 + TPg_bytes + EPg_bytes + nonces1 + signature
            self.add_comm_bytes(len(Msg1), "双向认证")

            print(f"   Msg1 大小: {len(Msg1)} bytes")
            print(f"   签名时间: {sign_time:.4f} ms")
            print(f"   DH密钥生成时间: {tds_time:.4f} ms, {eds_time:.4f} ms")

            # 保存 Msg1 中的参数供后续使用（地面站本地保存）
            gs_tds = tds
            gs_TPs = TPs
            gs_eds = eds
            gs_Eps = Eps
            gs_nonces1 = nonces1
            gs_edg = edg
            gs_tdg = tdg
            gs_TPg = TPg
            gs_EPg = EPg

            # ---------- 第2步：无人机接收 Msg1，验证签名，生成 Msg2 ----------
            print("\n2. 无人机处理 Msg1 并生成 Msg2...")

            # 解析 Msg1
            offset = 0
            gs_id_len = len(self.ground_station.device_id.encode())
            gs_id_bytes = Msg1[offset:offset+gs_id_len]; offset += gs_id_len
            Ts1_recv = Msg1[offset:offset+8]; offset += 8
            TPg_bytes_recv = Msg1[offset:offset+65]; offset += 65
            EPg_bytes_recv = Msg1[offset:offset+65]; offset += 65
            nonces1_recv = Msg1[offset:offset+16]; offset += 16
            signature_recv = Msg1[offset:]

            # 还原对端公钥
            TPg_point = ECPoint.from_bytes(TPg_bytes_recv)
            EPg_point = ECPoint.from_bytes(EPg_bytes_recv)

            gs_id_str = gs_id_bytes.decode()
            # 从无人机对端列表中获取地面站身份公钥
            peer_gs_pub = self.drone.peers[gs_id_str].identity_public

            # 生成无人机的临时和一次性密钥对
            tdu_time, _, (tdu, TPu) = self.time_operation(
                "keygen", SM2.generate_keypair, iterations=1
            )
            edu_time, _, (edu, Epu) = self.time_operation(
                "keygen", SM2.generate_keypair, iterations=1
            )
            
            # 计算 Hk 密钥派生
            d_uav = self.drone.key_pairs.identity_private
            edu_bytes = edu.to_bytes(32, 'big')
            tdu_bytes = tdu.to_bytes(32, 'big')
            d_uav_bytes = d_uav.to_bytes(32, 'big')
            
            edu_derived = int.from_bytes(self._hkdf(b"", edu_bytes + d_uav_bytes, b"Hk", 32), 'big')
            tdu_derived = int.from_bytes(self._hkdf(b"", tdu_bytes + d_uav_bytes, b"Hk", 32), 'big')
            
            # 计算 Tpu = tdu_derived * G, Epu = edu_derived * G
            G = ECPoint(SM2.Gx, SM2.Gy)
            Tpu = self._scalar_mult(tdu_derived, G)
            Epu = self._scalar_mult(edu_derived, G)
            
            # 计算 H(IDs) - 使用 SM3 哈希设备ID
            # 构造待验证消息 M1: Sid || Tg1 || TPgr || EPgr || Ng1 || IDg
            TPg_bytes_recv = TPg_point.to_bytes(compressed=False)
            EPg_bytes_recv = EPg_point.to_bytes(compressed=False)
            data_to_verify = gs_id_bytes + Ts1_recv + TPg_bytes_recv + EPg_bytes_recv + nonces1_recv + gs_id_bytes
            
            # 验签
            verify_time, _, is_valid = self.time_operation(
                "verify",
                SM2.verify,
                peer_gs_pub,
                data_to_verify,
                signature_recv,
                user_id=gs_id_bytes
            )
            if not is_valid:
                print("❌ 签名验证失败")
                return False
            print(f"   验签时间: {verify_time:.4f} ms")

            # 保存接收到的对端公钥
            drone_TPg = TPg_point
            drone_EPg = EPg_point
            drone_nonces1 = nonces1_recv
            
            # 计算 DH 值
            DH1 = self._scalar_mult(tdu_derived, TPg_point).x.to_bytes(32, 'big')
            DH2 = self._scalar_mult(edu_derived, EPg_point).x.to_bytes(32, 'big')
            DH3 = self._scalar_mult(edu_derived, EPg_point).x.to_bytes(32, 'big')
            
            # 计算共享密钥 SKinit
            SKinit = self._hkdf(b"", DH1 + DH2 + DH3 + nonces1_recv, b"SKinit", 32)
            
            # 生成Msg2
            Tu1 = int(time.time()).to_bytes(8, 'big')
            nonceu1 = self._random_bytes(16)
            drone_id = self.drone.device_id.encode()
            
            # 构造待签名消息 M2: Sid || Tu1 || TPur || EPur || Nu1 || Tu1 || IDu
            Tpu_bytes = Tpu.to_bytes(compressed=False)
            Epu_bytes = Epu.to_bytes(compressed=False)
            data_to_sign_u = gs_id_bytes + Tu1 + Tpu_bytes + Epu_bytes + nonceu1 + Tu1 + drone_id
            
            sign_u_time, _, signature_u = self.time_operation(
                "sign",
                SM2.sign,
                d_uav,
                data_to_sign_u,
                user_id=drone_id
            )

            # 构造 Msg2: Sid || Tu1 || Tpu || Epu || Nu1 || Tu1 || Signu
            Msg2 = gs_id_bytes + Tu1 + Tpu_bytes + Epu_bytes + nonceu1 + Tu1 + signature_u
            self.add_comm_bytes(len(Msg2), "双向认证")

            print(f"   Msg2 大小: {len(Msg2)} bytes")
            print(f"   签名时间: {sign_u_time:.4f} ms")

            # 保存无人机生成的密钥
            drone_tdu = tdu
            drone_TPu = TPu
            drone_edu = edu
            drone_Epu = Epu
            drone_nonceu1 = nonceu1
            drone_edu_derived = edu_derived
            drone_tdu_derived = tdu_derived
            drone_Tpu = Tpu
            drone_Epu = Epu
            drone_SKinit = SKinit

            # ---------- 第3步：双方计算共享密钥 SKinit ----------
            print("\n3. 地面站验证 Msg2 并计算共享密钥 SKinit...")

            # 解析 Msg2 获取无人机公钥
            offset2 = 0
            gs_id_len = len(self.ground_station.device_id.encode())
            gs_id_bytes2 = Msg2[offset2:offset2+gs_id_len]; offset2 += gs_id_len
            Tu1_recv = Msg2[offset2:offset2+8]; offset2 += 8
            Tpu_bytes_recv = Msg2[offset2:offset2+65]; offset2 += 65
            Epu_bytes_recv = Msg2[offset2:offset2+65]; offset2 += 65
            nonceu1_recv = Msg2[offset2:offset2+16]; offset2 += 16
            Tu1_recv2 = Msg2[offset2:offset2+8]; offset2 += 8  # 第二个 Tu1
            signature_u_recv = Msg2[offset2:]

            # 还原无人机公钥
            Tpu_point = ECPoint.from_bytes(Tpu_bytes_recv)
            Epu_point = ECPoint.from_bytes(Epu_bytes_recv)

            # 验证无人机签名
            drone_pub_key = self.drone.key_pairs.identity_public
            data_to_verify_u = gs_id_bytes2 + Tu1_recv + Tpu_bytes_recv + Epu_bytes_recv + nonceu1_recv + Tu1_recv2 + self.drone.device_id.encode()
            verify_u_time, _, is_valid_u = self.time_operation(
                "verify",
                SM2.verify,
                drone_pub_key,
                data_to_verify_u,
                signature_u_recv,
                user_id=self.drone.device_id.encode()
            )
            if not is_valid_u:
                print("❌ 无人机签名验证失败")
                return False
            print(f"   无人机签名验证时间: {verify_u_time:.4f} ms")

            # 地面站计算 DH 值
            DH1_gs = self._scalar_mult(gs_tdg, Tpu_point).x.to_bytes(32, 'big')
            DH2_gs = self._scalar_mult(gs_edg, Epu_point).x.to_bytes(32, 'big')
            DH3_gs = self._scalar_mult(gs_edg, Epu_point).x.to_bytes(32, 'big')
            
            # 计算共享密钥 SKinit
            SKinit_gs = self._hkdf(b"", DH1_gs + DH2_gs + DH3_gs + gs_nonces1, b"SKinit", 32)
            
            # 无人机已经在步骤2中计算了 SKinit
            SKinit_u = drone_SKinit
            
            if SKinit_gs != SKinit_u:
                print("❌ 共享密钥不一致")
                return False

            print(f"   共享密钥: {SKinit_gs.hex()[:16]}...")

            # 记录密钥协商时间
            self.step_times["密钥协商"]["总计"] = {
                "avg": 0,  # 时间已在各个DH操作中记录
                "description": "三对DH + KDF (按照流程图实现)"
            }

            # ---------- 第4步：地面站生成 Msg3 和 MAC1 ----------
            print("\n4. 地面站生成 Msg3 和 MAC1...")

            # 生成一次性 DH 密钥对 (ods, OPg)
            ods_time, _, (ods, OPg) = self.time_operation(
                "keygen", SM2.generate_keypair, iterations=1
            )
            
            # 计算 Hk 密钥派生：odg = Hk(ods, d)
            d = self.ground_station.key_pairs.identity_private
            ods_bytes = ods.to_bytes(32, 'big')
            d_bytes = d.to_bytes(32, 'big')
            odg = int.from_bytes(self._hkdf(b"", ods_bytes + d_bytes, b"Hk", 32), 'big')
            
            # 计算 OPg = odg * G
            G = ECPoint(SM2.Gx, SM2.Gy)
            OPg = self._scalar_mult(odg, G)
            
            Ts2 = int(time.time()).to_bytes(8, 'big')
            nonces2 = self._random_bytes(16)
            OPg_bytes = OPg.to_bytes(compressed=False)

            # 构造 Msg3: Sid || Tg2 || OPg || Ng2
            Msg3 = gs_id + Ts2 + OPg_bytes + nonces2
            # 计算 MAC1 = HMAC(SKinit, Msg3)
            mac1 = self._hmac(SKinit_gs, Msg3)
            self.add_comm_bytes(len(Msg3) + len(mac1), "双棘轮初始化")

            print(f"   Msg3 大小: {len(Msg3)} bytes")
            print(f"   MAC1 大小: {len(mac1)} bytes")

            # 地面站保存 ods 和 nonces2 供后续使用
            gs_ods = ods
            gs_OPg = OPg
            gs_nonces2 = nonces2
            gs_odg = odg
            gs_SKinit = SKinit_gs

            # ---------- 第5步：无人机接收 Msg3，验证 MAC，生成 Msg4 ----------
            print("\n5. 无人机接收 Msg3 并生成 Msg4...")

            # 解析 Msg3
            offset3 = 0
            gs_id_bytes3 = Msg3[offset3:offset3+gs_id_len]; offset3 += gs_id_len
            Ts2_recv = Msg3[offset3:offset3+8]; offset3 += 8
            OPg_bytes_recv = Msg3[offset3:offset3+65]; offset3 += 65
            nonces2_recv = Msg3[offset3:offset3+16]; offset3 += 16

            # 验证 MAC1
            mac1_calc = self._hmac(drone_SKinit, Msg3)
            # 比较操作本身不计时，但比较结果通过函数包装计时
            mac_time, _, is_mac_valid = self.time_operation(
                "mac_verify", lambda: mac1_calc == mac1, iterations=1
            )
            if not is_mac_valid:
                print("❌ MAC1 验证失败")
                return False
            print(f"   MAC验证时间: {mac_time:.4f} ms")

            # 还原对端 OPg
            OPg_point = ECPoint.from_bytes(OPg_bytes_recv)

            # 无人机生成一次性 DH 密钥对 (odu, OPu)
            odu_time, _, (odu, OPu) = self.time_operation(
                "keygen", SM2.generate_keypair, iterations=1
            )
            
            # 计算 Hk 密钥派生：odu = Hk(odu, d)
            d_uav = self.drone.key_pairs.identity_private
            odu_bytes = odu.to_bytes(32, 'big')
            d_uav_bytes = d_uav.to_bytes(32, 'big')
            odu_derived = int.from_bytes(self._hkdf(b"", odu_bytes + d_uav_bytes, b"Hk", 32), 'big')
            
            # 计算 OPu = odu_derived * G
            G = ECPoint(SM2.Gx, SM2.Gy)
            OPu = self._scalar_mult(odu_derived, G)
            
            Tu2 = int(time.time()).to_bytes(8, 'big')
            nonceu2 = self._random_bytes(16)

            # 计算 DHout = odu_derived * OPg
            DHout = self._scalar_mult(odu_derived, OPg_point).x.to_bytes(32, 'big')

            # 派生根密钥和链密钥：HKDF(DHout, length=96)
            derived = self._hkdf(b"", DHout, b"DoubleRatchetInit", 96)
            RK = derived[0:32]
            CKus = derived[32:64]   # 无人机发送链密钥
            CKur = derived[64:96]    # 无人机接收链密钥

            # 派生会话密钥 SKess1
            SKess1 = self._hkdf(b"", CKus, b"SKess", 32)

            # 构造 Msg4: Sid || EKsess1(Nu1, Ng2) || OPu || Nu2 || Tu2
            plaintext = nonceu1 + nonces2_recv
            nonce_enc = self._random_bytes(16)
            encrypt_time, _, ciphertext = self.time_operation(
                "encrypt",
                SM4.encrypt_ctr,
                plaintext,
                SKess1[:16],
                nonce_enc,
                iterations=1
            )
            # SM4.encrypt_ctr 返回的是密文，将 nonce 和密文一起发送
            encrypted_data = nonce_enc + ciphertext

            # 构造 Msg4: Sid || EKsess1(Nu1, Ng2) || OPu || Nu2 || Tu2
            OPu_bytes = OPu.to_bytes(compressed=False)
            Msg4 = gs_id + encrypted_data + OPu_bytes + nonceu2 + Tu2
            # MAC2 使用 SKinit 计算
            mac2 = self._hmac(drone_SKinit, Msg4)
            self.add_comm_bytes(len(Msg4) + len(mac2), "安全通信")

            print(f"   Msg4 大小: {len(Msg4)} bytes")
            print(f"   MAC2 大小: {len(mac2)} bytes")
            print(f"   加密时间: {encrypt_time:.4f} ms")

            # 保存无人机生成的参数供地面站使用
            drone_odu = odu
            drone_OPu = OPu
            drone_nonceu2 = nonceu2
            drone_RK = RK
            drone_CKus = CKus
            drone_CKur = CKur
            drone_SKess1 = SKess1
            drone_odu_derived = odu_derived

            # ---------- 第6步：地面站接收 Msg4，验证 MAC，解密 ----------
            print("\n6. 地面站接收 Msg4 并解密...")

            # 解析 Msg4
            offset4 = 0
            gs_id_bytes4 = Msg4[offset4:offset4+gs_id_len]; offset4 += gs_id_len
            encrypted_data_recv = Msg4[offset4:offset4+len(encrypted_data)]; offset4 += len(encrypted_data)
            OPu_bytes_recv = Msg4[offset4:offset4+65]; offset4 += 65
            nonceu2_recv = Msg4[offset4:offset4+16]; offset4 += 16
            Tu2_recv = Msg4[offset4:offset4+8]; offset4 += 8

            # 还原 OPu
            OPu_point = ECPoint.from_bytes(OPu_bytes_recv)

            # 计算 DHout = odg * OPu
            DHout_gs = self._scalar_mult(gs_odg, OPu_point).x.to_bytes(32, 'big')

            # 派生根密钥和链密钥
            derived_gs = self._hkdf(b"", DHout_gs, b"DoubleRatchetInit", 96)
            RK_gs = derived_gs[0:32]
            CKss = derived_gs[64:96]   # 地面站发送链密钥
            CKsr = derived_gs[32:64]   # 地面站接收链密钥

            # 派生会话密钥 SKess1
            SKess1_gs = self._hkdf(b"", CKsr, b"SKess", 32)

            # 验证 MAC2（使用 SKinit）
            mac2_calc = self._hmac(gs_SKinit, Msg4)
            mac2_time, _, is_mac2_valid = self.time_operation(
                "mac_verify", lambda: mac2_calc == mac2, iterations=1
            )
            if not is_mac2_valid:
                print("❌ MAC2 验证失败")
                return False
            print(f"   MAC2验证时间: {mac2_time:.4f} ms")

            # 解密
            nonce_enc_recv = encrypted_data_recv[:16]  # 取前16字节作为nonce
            ciphertext_recv = encrypted_data_recv[16:]
            decrypt_time, _, decrypted = self.time_operation(
                "decrypt",
                SM4.decrypt_ctr,
                ciphertext_recv,
                SKess1_gs[:16],
                nonce_enc_recv,
                iterations=1
            )

            # 验证解密结果：应该是 Nu1 + Ng2
            expected_plaintext = nonceu1 + nonces2
            if decrypted != expected_plaintext:
                print("❌ 解密数据不匹配")
                return False

            print(f"   解密时间: {decrypt_time:.4f} ms")
            print(f"   解密结果: 验证通过")

            # 记录安全通信时间
            self.step_times["安全通信"]["第一次加密"] = {"avg": encrypt_time}
            self.step_times["安全通信"]["第一次解密"] = {"avg": decrypt_time}
            self.step_times["安全通信"]["往返"] = {"avg": encrypt_time + decrypt_time}

            print("\n✅ 第一次加密通信成功完成！")
            return True

        except Exception as e:
            print(f"❌ 握手测量失败: {e}")
            import traceback
            traceback.print_exc()
            return False

    def print_global_timers(self):
        """输出类似示例的全过程计时统计"""
        print("\n=== 全过程 计时统计 ===")
        total_time = 0.0
        # 按操作名排序输出
        for op_name in sorted(self.timing_details.keys()):
            times = self.timing_details[op_name]
            if times:
                count = len(times)
                total = sum(times)
                avg = total / count
                total_time += total
                print(f"  {op_name:12} : 次数 {count:3}, 总时间 {total:8.3f} ms, 平均 {avg:8.3f} ms")
            else:
                print(f"  {op_name:12} : 未执行")
        print(f"  总计操作时间: {total_time:.3f} ms")

    def print_detailed_report(self):
        """打印详细报告（包含分阶段通信开销）"""
        print("\n" + "="*100)
        print("协议时间开销详细分析报告")
        print("="*100)

        # 1. 详细操作时间
        print("\n1. 基本密码学操作时间:")
        for op_name, times in self.timing_details.items():
            if times:
                avg_time = statistics.mean(times) if times else 0
                std_time = statistics.stdev(times) if len(times) > 1 else 0
                count = len(times)
                print(f"   {op_name:10} : {avg_time:6.4f} ± {std_time:5.4f} ms (n={count})")

        # 2. 步骤时间汇总
        print("\n2. 协议步骤时间汇总:")

        # 双向认证（Msg1 和 Msg2 的签名验签）
        if "sign" in self.timing_details and len(self.timing_details["sign"]) >= 2:
            sign_avg = statistics.mean(self.timing_details["sign"][-2:])  # 两次签名
            print(f"\n   双向认证签名平均时间: {sign_avg:.4f} ms")
        if "verify" in self.timing_details and len(self.timing_details["verify"]) >= 1:
            verify_avg = statistics.mean(self.timing_details["verify"][-1:])
            print(f"   双向认证验签平均时间: {verify_avg:.4f} ms")

        # 密钥协商
        if "密钥协商" in self.step_times and "总计" in self.step_times["密钥协商"]:
            ka_avg = self.step_times["密钥协商"]["总计"]["avg"]
            print(f"\n   三对密钥协商平均时间: {ka_avg:.4f} ms")

        # 双棘轮初始化（Msg3 MAC 和 DH 密钥生成）
        if "mac_verify" in self.timing_details and len(self.timing_details["mac_verify"]) >= 1:
            mac_avg = statistics.mean(self.timing_details["mac_verify"][-1:])
            print(f"\n   MAC计算/验证平均时间: {mac_avg:.4f} ms")
        if "keygen" in self.timing_details:
            dh_gen_avg = statistics.mean(self.timing_details["keygen"])
            print(f"   DH密钥生成平均时间: {dh_gen_avg:.4f} ms")

        # 安全通信
        if "encrypt" in self.timing_details:
            enc_avg = statistics.mean(self.timing_details["encrypt"])
            dec_avg = statistics.mean(self.timing_details["decrypt"])
            print(f"\n   加密平均时间: {enc_avg:.4f} ms")
            print(f"   解密平均时间: {dec_avg:.4f} ms")
            print(f"   往返平均时间: {enc_avg + dec_avg:.4f} ms")

        # 3. 通信开销统计
        print("\n5. 通信开销统计:")
        print(f"   双向认证      : {self.comm_breakdown['双向认证']} bytes")
        print(f"   密钥协商      : {self.comm_breakdown['密钥协商']} bytes (本地计算，无通信)")
        print(f"   双棘轮初始化  : {self.comm_breakdown['双棘轮初始化']} bytes")
        print(f"   安全通信      : {self.comm_breakdown['安全通信']} bytes")
        print(f"   ----------------------------------------")
        print(f"   总通信字节数  : {self.total_comm_bytes} bytes")
        print(f"   总通信比特数  : {self.total_comm_bytes * 8} bits")

        # 输出全局计时统计
        self.print_global_timers()

        print("\n" + "="*100)

    def run_complete_measurement(self) -> bool:
        """运行完整测量（只执行一次握手）"""
        print("="*100)
        print("完整协议时间开销测量（按照流程图）")
        print("="*100)

        try:
            if not self.setup_environment():
                return False
            if not self.measure_full_handshake():
                return False
            self.print_detailed_report()
            return True
        except Exception as e:
            print(f"\n❌ 测量失败: {e}")
            import traceback
            traceback.print_exc()
            return False


# ====================== 单元测试 ======================
class TestProtocolTimingComplete(unittest.TestCase):
    def test_handshake(self):
        timing_test = ProtocolTimingComplete(debug=False)
        self.assertTrue(timing_test.run_complete_measurement())


# ====================== 主函数 ======================
def main():
    timing_test = ProtocolTimingComplete(debug=False)
    return 0 if timing_test.run_complete_measurement() else 1


if __name__ == "__main__":
    import sys
    try:
        if "pytest" in sys.modules:
            sys.exit(0)
        sys.exit(main())
    except KeyboardInterrupt:
        print("\n\n测试被用户中断")
        sys.exit(130)
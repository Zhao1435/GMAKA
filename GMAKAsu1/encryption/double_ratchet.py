import os
import time
import statistics
from typing import Optional, Dict, Any, Tuple
from dataclasses import dataclass, field

from crypto.sm2 import SM2, ECPoint
from crypto.sm3 import SM3
from crypto.sm4 import SM4


@dataclass
class DoubleRatchetState:
    """双棘轮状态"""
    RK: bytes = None  # 根密钥（32字节）
    CKs: bytes = None  # 发送链密钥（32字节）
    CKr: bytes = None  # 接收链密钥（32字节）
    Ns: int = 0  # 发送消息编号
    Nr: int = 0  # 接收消息编号
    PNr: int = 0  # 上一个接收链长度

    # DH密钥
    DHs_private: int = None  # 当前DH私钥
    DHs_public: ECPoint = None  # 当前DH公钥
    DHr: ECPoint = None  # 对方DH公钥

    # 关键修复：保存旧的状态
    prev_DHs_private: int = None  # 旧的本地DH私钥（用于接收方计算）
    prev_DHr: ECPoint = None  # 旧的对端DH公钥（用于发送方计算）

    # 跳过的消息密钥
    skipped_keys: Dict[Tuple[bytes, int], bytes] = field(default_factory=dict)


class DoubleRatchet:
    """修复DH交换的双棘轮协议"""

    def __init__(
            self,
            root_key: bytes,
            identity_private: int,
            identity_public: ECPoint,
            is_initiator: bool = True,
            debug: bool = False
    ):
        """初始化双棘轮"""
        # 验证根密钥长度
        if len(root_key) != 32:
            raise ValueError(f"根密钥必须是32字节，实际为{len(root_key)}字节")

        self.state = DoubleRatchetState()
        self.state.RK = root_key
        self.identity_private = identity_private
        self.identity_public = identity_public
        self.is_initiator = is_initiator
        self.debug = debug

        # 性能统计
        self.dh_generation_times = []
        self.encryption_times = []
        self.decryption_times = []

        # 关键修复：生成初始DH密钥对
        self._generate_dh_keypair()

        if self.debug:
            print(f"[双棘轮初始化] 完成 - {'发起方' if is_initiator else '响应方'}")
            print(f"  根密钥: {self.state.RK.hex()[:16]}...")
            print(f"  初始DH公钥: {self.state.DHs_public.to_bytes(compressed=True).hex()[:16]}...")

    def _generate_dh_keypair(self):
        """生成DH密钥对"""
        start_time = time.perf_counter()
        self.state.DHs_private, self.state.DHs_public = SM2.generate_keypair()
        end_time = time.perf_counter()

        self.dh_generation_times.append((end_time - start_time) * 1000)

        if self.debug and self.dh_generation_times[-1] > 0:
            print(f"[DH密钥生成] {self.dh_generation_times[-1]:.2f}ms")

    def _compute_dh_shared_secret(self, private_key: int, public_key: ECPoint) -> bytes:
        """计算DH共享秘密"""
        if private_key is None or public_key is None:
            raise ValueError("DH私钥或公钥不存在")

        shared_point = SM2.scalar_mult(private_key, public_key)

        if shared_point is None or shared_point.is_infinity:
            raise ValueError("DH计算失败：无效的共享点")

        # 关键修复：返回共享点的x坐标作为共享秘密
        # 使用SM3对x坐标进行哈希，确保得到32字节
        x_bytes = shared_point.x.to_bytes(32, 'big')
        return x_bytes

    def _hkdf_extract(self, ikm: bytes, info: bytes) -> bytes:
        """HKDF提取函数 - 用于从DH共享秘密和旧RK派生新RK"""
        return SM3.hkdf(
            salt=self.state.RK,
            ikm=ikm,
            info=info,
            length=32
        )

    def _hkdf_expand(self, input_key_material: bytes, info: bytes, output_len: int) -> bytes:
        """HKDF扩展函数"""
        return SM3.hkdf(
            salt=self.state.RK,
            ikm=input_key_material,
            info=info,
            length=output_len
        )

    def set_peer_dh_public(self, peer_dh_public: ECPoint):
        """设置对端DH公钥 - 核心修复点"""
        if self.state.DHr is not None:
            raise RuntimeError("对端DH公钥已设置，不能重复设置")

        self.state.DHr = peer_dh_public

        # 关键修复：使用自己的私钥和对端的公钥计算DH共享秘密
        dh_secret = self._compute_dh_shared_secret(self.state.DHs_private, peer_dh_public)

        if self.debug:
            print(f"[设置对端DH公钥]")
            print(f"  本地私钥: {self.state.DHs_private.to_bytes(32, 'big').hex()[:16]}...")
            print(f"  对端公钥: {peer_dh_public.to_bytes(compressed=True).hex()[:16]}...")
            print(f"  DH共享秘密: {dh_secret.hex()[:16]}...")

        # 关键修复：派生初始链密钥
        # 输出格式：[发送链密钥 (32)] [接收链密钥 (32)]
        output = self._hkdf_expand(
            dh_secret,
            b"DoubleRatchet-Chain-Init",
            64
        )

        # 根据角色分配链密钥
        if self.is_initiator:
            # 发起方：第一个消息由发起方发送
            self.state.CKs = output[:32]  # 发送链
            self.state.CKr = output[32:]  # 接收链
        else:
            # 响应方：第一个消息由发起方发送，所以响应方先接收
            self.state.CKs = output[32:]  # 发送链（稍后使用）
            self.state.CKr = output[:32]  # 接收链（立即使用）

        if self.debug:
            print(f"[链密钥初始化] 完成")
            print(f"  发送链密钥: {self.state.CKs.hex()[:16]}...")
            print(f"  接收链密钥: {self.state.CKr.hex()[:16]}...")

    def _perform_dh_ratchet_send(self, received_dh_public: ECPoint) -> Tuple[bytes, bytes]:
        """执行发送方向的DH棘轮"""
        if self.debug:
            print(f"[执行DH棘轮-发送]")
            print(f"  旧本地私钥: {self.state.DHs_private.to_bytes(32, 'big').hex()[:16]}...")
            print(f"  收到的对端公钥: {received_dh_public.to_bytes(compressed=True).hex()[:16]}...")

        # 关键修复：使用旧的本地私钥和收到的对端公钥计算DH共享秘密
        if self.state.prev_DHs_private is None:
            # 第一次DH棘轮，使用当前私钥
            dh_secret = self._compute_dh_shared_secret(self.state.DHs_private, received_dh_public)
        else:
            # 后续DH棘轮，使用旧的私钥
            dh_secret = self._compute_dh_shared_secret(self.state.prev_DHs_private, received_dh_public)

        if self.debug:
            print(f"  DH共享秘密: {dh_secret.hex()[:16]}...")

        # 保存旧的私钥
        self.state.prev_DHs_private = self.state.DHs_private

        # 保存旧的对端公钥（用于下次发送计算）
        if self.state.DHr:
            self.state.prev_DHr = self.state.DHr

        # 更新对端公钥
        self.state.DHr = received_dh_public

        # 生成新的DH密钥对
        self._generate_dh_keypair()

        # 关键修复：先更新RK
        # RK_new = HKDF-Extract(RK_old, dh_secret)
        new_rk = self._hkdf_extract(
            dh_secret,
            b"DoubleRatchet-Ratchet"
        )

        # 更新RK
        old_rk = self.state.RK
        self.state.RK = new_rk

        # 使用新RK派生链密钥
        # (CKs_new, CKr_new) = HKDF-Expand(RK_new, dh_secret || "DoubleRatchet-DH-Ratchet")
        output = self._hkdf_expand(
            dh_secret,
            b"DoubleRatchet-DH-Ratchet",
            64
        )

        # 分配新链密钥
        new_cks = output[:32]  # 新发送链
        new_ckr = output[32:]  # 新接收链

        if self.debug:
            print(f"  RK已更新: {old_rk.hex()[:16]}... -> {new_rk.hex()[:16]}...")

        # 重置消息计数
        self.state.Ns = 0
        self.state.Nr = 0

        # 清空跳过的密钥
        self.state.skipped_keys.clear()

        if self.debug:
            print(f"  新发送链: {new_cks.hex()[:16]}...")
            print(f"  新接收链: {new_ckr.hex()[:16]}...")

        return new_cks, new_ckr

    def _perform_dh_ratchet_receive(self, received_dh_public: ECPoint) -> Tuple[bytes, bytes]:
        """执行接收方向的DH棘轮"""
        if self.debug:
            print(f"[执行DH棘轮-接收]")
            print(f"  当前本地私钥: {self.state.DHs_private.to_bytes(32, 'big').hex()[:16]}...")
            print(f"  收到的对端公钥: {received_dh_public.to_bytes(compressed=True).hex()[:16]}...")

        # 关键修复：使用当前本地私钥和收到的对端公钥计算DH共享秘密
        dh_secret = self._compute_dh_shared_secret(self.state.DHs_private, received_dh_public)

        if self.debug:
            print(f"  DH共享秘密: {dh_secret.hex()[:16]}...")

        # 保存旧的私钥
        self.state.prev_DHs_private = self.state.DHs_private

        # 保存旧的对端公钥（用于下次发送计算）
        if self.state.DHr:
            self.state.prev_DHr = self.state.DHr

        # 更新对端公钥
        self.state.DHr = received_dh_public

        # 生成新的DH密钥对
        self._generate_dh_keypair()

        # 关键修复：先更新RK
        # RK_new = HKDF-Extract(RK_old, dh_secret)
        new_rk = self._hkdf_extract(
            dh_secret,
            b"DoubleRatchet-Ratchet"
        )

        # 更新RK
        old_rk = self.state.RK
        self.state.RK = new_rk

        # 使用新RK派生链密钥
        # (CKs_new, CKr_new) = HKDF-Expand(RK_new, dh_secret || "DoubleRatchet-DH-Ratchet")
        output = self._hkdf_expand(
            dh_secret,
            b"DoubleRatchet-DH-Ratchet",
            64
        )

        # 分配新链密钥
        # 接收方：发送链和接收链需要交换
        new_ckr = output[:32]  # 新接收链（对应对端的发送链）
        new_cks = output[32:]  # 新发送链（对应对端的接收链）

        if self.debug:
            print(f"  RK已更新: {old_rk.hex()[:16]}... -> {new_rk.hex()[:16]}...")

        # 重置消息计数
        self.state.Ns = 0
        self.state.Nr = 0

        # 清空跳过的密钥
        self.state.skipped_keys.clear()

        if self.debug:
            print(f"  新发送链: {new_cks.hex()[:16]}...")
            print(f"  新接收链: {new_ckr.hex()[:16]}...")

        return new_cks, new_ckr

    def _symmetric_ratchet_send(self) -> Tuple[bytes, int]:
        """对称棘轮 - 发送方向"""
        if self.state.CKs is None:
            raise RuntimeError("发送链密钥未初始化")

        current_msg_num = self.state.Ns

        if self.debug:
            print(f"[对称棘轮-发送] 序号: {current_msg_num}")
            print(f"  输入链密钥: {self.state.CKs.hex()[:16]}...")
            print(f"  根密钥: {self.state.RK.hex()[:16]}...")

        # 派生消息密钥和新链密钥
        output = self._hkdf_expand(
            self.state.CKs,
            b"DoubleRatchet-Symmetric-Ratchet",
            64
        )

        # 消息密钥在前，新链密钥在后
        mk = output[:32]
        new_cks = output[32:]

        # 更新状态
        self.state.CKs = new_cks
        self.state.Ns += 1

        if self.debug:
            print(f"  消息密钥: {mk.hex()[:16]}...")
            print(f"  新链密钥: {new_cks.hex()[:16]}...")

        return mk, current_msg_num

    def _symmetric_ratchet_receive(self, message_number: int) -> bytes:
        """对称棘轮 - 接收方向"""
        if self.state.CKr is None:
            raise RuntimeError("接收链密钥未初始化")

        if self.debug:
            print(f"[对称棘轮-接收] 消息序号: {message_number}")
            print(f"  当前接收序号: {self.state.Nr}")
            print(f"  输入链密钥: {self.state.CKr.hex()[:16]}...")
            print(f"  根密钥: {self.state.RK.hex()[:16]}...")

        # 检查跳过的密钥
        dh_key_bytes = self.state.DHr.to_bytes(compressed=True) if self.state.DHr else b""
        key = (dh_key_bytes, message_number)

        if key in self.state.skipped_keys:
            mk = self.state.skipped_keys[key]
            del self.state.skipped_keys[key]
            if self.debug:
                print(f"  使用跳过的密钥: {mk.hex()[:16]}...")
            return mk

        # 处理消息间隙
        while self.state.Nr < message_number:
            if self.debug:
                print(f"  处理间隙消息序号: {self.state.Nr}")

            output = self._hkdf_expand(
                self.state.CKr,
                b"DoubleRatchet-Symmetric-Ratchet",
                64
            )

            mk = output[:32]
            new_ckr = output[32:]

            # 存储跳过的密钥
            if dh_key_bytes:
                self.state.skipped_keys[(dh_key_bytes, self.state.Nr)] = mk
            self.state.CKr = new_ckr
            self.state.Nr += 1

        # 派生当前消息密钥
        output = self._hkdf_expand(
            self.state.CKr,
            b"DoubleRatchet-Symmetric-Ratchet",
            64
        )

        mk = output[:32]
        new_ckr = output[32:]

        # 更新状态
        self.state.CKr = new_ckr
        self.state.Nr = message_number + 1

        if self.debug:
            print(f"  消息密钥: {mk.hex()[:16]}...")
            print(f"  新链密钥: {new_ckr.hex()[:16]}...")

        return mk

    def encrypt_message(self, plaintext: bytes) -> Dict[str, Any]:
        """加密消息"""
        start_time = time.perf_counter()

        try:
            if self.debug:
                print(f"\n[加密消息] 开始")
                print(f"  当前发送序号: {self.state.Ns}")
                print(f"  当前DH公钥: {self.state.DHs_public.to_bytes(compressed=True).hex()[:16]}...")
                if self.state.DHr:
                    print(f"  对端DH公钥: {self.state.DHr.to_bytes(compressed=True).hex()[:16]}...")

            # 1. 关键修复：使用对称棘轮派生消息密钥
            message_key, message_number = self._symmetric_ratchet_send()

            # 2. 加密消息
            nonce = os.urandom(16)
            ciphertext = SM4.encrypt_ctr(plaintext, message_key[:16], nonce)

            # 3. 构建消息
            message = {
                "dh_public": self.state.DHs_public.to_bytes(compressed=False).hex(),
                "message_number": message_number,
                "ciphertext": ciphertext.hex(),
                "nonce": nonce.hex()
            }

            # 根据双棘轮协议，发送方只在收到对方新DH公钥后才生成新密钥对
            # 这里不生成新DH密钥对，而是保持当前密钥对

            end_time = time.perf_counter()
            self.encryption_times.append((end_time - start_time) * 1000)

            if self.debug:
                print(f"  加密完成")
                print(f"  发送的DH公钥: {self.state.DHs_public.to_bytes(compressed=False).hex()[:16]}...")
                print(f"  消息编号: {message_number}")
                print(f"  耗时: {self.encryption_times[-1]:.2f}ms")

            return message

        except Exception as e:
            end_time = time.perf_counter()
            self.encryption_times.append((end_time - start_time) * 1000)

            if self.debug:
                print(f"  加密失败: {e}")
            raise

    def decrypt_message(self, message_data: Dict[str, Any]) -> Optional[bytes]:
        """解密消息"""
        start_time = time.perf_counter()

        try:
            dh_public_hex = message_data["dh_public"]
            message_number = message_data["message_number"]
            ciphertext = bytes.fromhex(message_data["ciphertext"])
            nonce = bytes.fromhex(message_data["nonce"])

            if self.debug:
                print(f"\n[解密消息] 开始")
                print(f"  消息编号: {message_number}")
                print(f"  收到的DH公钥: {dh_public_hex[:32]}...")

            received_dh_public = ECPoint.from_bytes(bytes.fromhex(dh_public_hex))

            need_dh_ratchet = False
            if self.state.DHr is None:
                need_dh_ratchet = True
                if self.debug:
                    print(f"  首次收到对端DH公钥，执行DH棘轮")
            else:
                current_public_bytes = self.state.DHr.to_bytes(compressed=True)
                received_public_bytes = received_dh_public.to_bytes(compressed=True)
                need_dh_ratchet = (current_public_bytes != received_public_bytes)

                if need_dh_ratchet and self.debug:
                    print(f"  收到新对端DH公钥，执行DH棘轮")
                elif self.debug:
                    print(f"  使用现有对端DH公钥")

            if need_dh_ratchet:
                old_CKr = self.state.CKr
                old_Nr = self.state.Nr
                
                if old_CKr is not None:
                    if self.debug:
                        print(f"  先用旧链密钥处理消息")
                    
                    while old_Nr < message_number:
                        if self.debug:
                            print(f"    跳过消息序号: {old_Nr}")
                        output = self._hkdf_expand(
                            old_CKr,
                            b"DoubleRatchet-Symmetric-Ratchet",
                            64
                        )
                        old_CKr = output[32:]
                        old_Nr += 1
                    
                    output = self._hkdf_expand(
                        old_CKr,
                        b"DoubleRatchet-Symmetric-Ratchet",
                        64
                    )
                    message_key = output[:32]
                else:
                    message_key = None
                
                new_cks, new_ckr = self._perform_dh_ratchet_receive(received_dh_public)
                self.state.CKs = new_cks
                self.state.CKr = new_ckr
                
                if message_key is None:
                    message_key = self._symmetric_ratchet_receive(message_number)
            else:
                message_key = self._symmetric_ratchet_receive(message_number)
            plaintext = SM4.decrypt_ctr(ciphertext, message_key[:16], nonce)

            end_time = time.perf_counter()
            self.decryption_times.append((end_time - start_time) * 1000)

            if self.debug:
                print(f"  解密成功")
                print(f"  消息密钥: {message_key.hex()[:16]}...")
                print(f"  耗时: {self.decryption_times[-1]:.2f}ms")

            return plaintext

        except Exception as e:
            end_time = time.perf_counter()
            self.decryption_times.append((end_time - start_time) * 1000)

            if self.debug:
                print(f"  解密失败: {e}")
            return None

    def get_status(self) -> Dict[str, Any]:
        """获取状态信息"""
        return {
            "sending_message_number": self.state.Ns,
            "receiving_message_number": self.state.Nr,
            "previous_receiving_number": self.state.PNr,
            "sending_chain_initialized": self.state.CKs is not None,
            "receiving_chain_initialized": self.state.CKr is not None,
            "has_dh_keypair": self.state.DHs_private is not None,
            "has_peer_dh_public": self.state.DHr is not None,
            "skipped_keys_count": len(self.state.skipped_keys),
            "is_initiator": self.is_initiator,
            "root_key_preview": self.state.RK.hex()[:16] + "..." if self.state.RK else None,
            "sending_chain_preview": self.state.CKs.hex()[:16] + "..." if self.state.CKs else None,
            "receiving_chain_preview": self.state.CKr.hex()[:16] + "..." if self.state.CKr else None,
        }

    def get_performance_stats(self) -> Dict[str, Any]:
        """获取性能统计"""

        def safe_stats(times):
            if not times:
                return {"count": 0, "avg_ms": 0, "min_ms": 0, "max_ms": 0, "total_ms": 0}
            return {
                "count": len(times),
                "avg_ms": statistics.mean(times) if times else 0,
                "min_ms": min(times) if times else 0,
                "max_ms": max(times) if times else 0,
                "total_ms": sum(times) if times else 0
            }

        return {
            "dh_generation": safe_stats(self.dh_generation_times),
            "encryption": safe_stats(self.encryption_times),
            "decryption": safe_stats(self.decryption_times)
        }

    def get_current_dh_public_key(self) -> ECPoint:
        """获取当前DH公钥"""
        return self.state.DHs_public
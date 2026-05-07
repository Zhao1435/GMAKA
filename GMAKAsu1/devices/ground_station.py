"""
ground_station.py - 地面站设备类
"""
import json
import time
import os
import sys
from typing import Optional, Dict, Any, List
from dataclasses import dataclass, field

sys.path.append(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from crypto.sm2 import SM2, ECPoint
from crypto.sm4 import SM4
from auth.bidirectional_authenticator import BidirectionalAuthenticator, AuthMessage
from key_agreement.triple_key_agreement import TripleKeyAgreement, DeviceKeys as TKA_DeviceKeys, KeyAgreementResult
from encryption.double_ratchet import DoubleRatchet


@dataclass
class PeerInfo:
    """对端设备信息"""
    device_id: str
    device_type: str
    identity_public: ECPoint
    periodic_public: Optional[ECPoint] = None
    ephemeral_public: Optional[ECPoint] = None
    is_authenticated: bool = False
    last_auth_time: Optional[float] = None
    shared_key: Optional[bytes] = None
    double_ratchet: Optional[DoubleRatchet] = None


@dataclass
class KeyPairs:
    """设备密钥对"""
    identity_private: int  # 整数形式的私钥
    identity_public: ECPoint
    periodic_private: Optional[int] = None
    periodic_public: Optional[ECPoint] = None
    ephemeral_private: Optional[int] = None
    ephemeral_public: Optional[ECPoint] = None

    def generate_periodic_keys(self):
        """生成定期密钥对"""
        self.periodic_private, self.periodic_public = SM2.generate_keypair()

    def generate_ephemeral_keys(self):
        """生成临时密钥对"""
        self.ephemeral_private, self.ephemeral_public = SM2.generate_keypair()


class GroundStation:
    """地面站设备"""

    def __init__(self, config_file: str, debug: bool = False):
        """从配置文件加载地面站身份"""
        self.config_file = config_file
        self.config = self._load_config(config_file)
        self.debug = debug

        # 设备基本信息
        self.device_id = self.config["device_id"]
        self.device_type = self.config["device_type"]
        self.manufacturer = self.config["manufacturer"]
        self.model = self.config["model"]
        self.firmware_version = self.config["firmware_version"]
        self.created_at = self.config["created_at"]

        # 密钥对
        self.key_pairs = KeyPairs(
            identity_private=int(self.config["identity_private_key"], 16),
            identity_public=ECPoint(
                int(self.config["identity_public_key_x"], 16),
                int(self.config["identity_public_key_y"], 16)
            )
        )

        # 生成定期和临时密钥
        self.key_pairs.generate_periodic_keys()
        self.key_pairs.generate_ephemeral_keys()

        # 对端设备管理
        self.peers: Dict[str, PeerInfo] = {}

        # 从配置中加载对端设备信息
        self._load_peers_from_config()

        # 认证器
        self.authenticator = BidirectionalAuthenticator(debug=debug)

        # 密钥协商器
        self.key_agreement = TripleKeyAgreement(debug=debug)

        # 时间统计
        self.time_statistics: Dict[str, Any] = {
            "sign_operations": [],
            "verify_operations": [],
            "total_sign_time_ms": 0,
            "total_verify_time_ms": 0,
            "operations_count": 0
        }

        if self.debug:
            print(f"[地面站] 加载完成: {self.device_id}")
            print(f"  制造商: {self.manufacturer}")
            print(f"  型号: {self.model}")
            print(f"  身份公钥: {hex(self.key_pairs.identity_public.x)[2:][:16]}...")
            print(f"  对端设备数量: {len(self.peers)}")

    def _load_config(self, config_file: str) -> Dict:
        """加载配置文件"""
        with open(config_file, 'r', encoding='utf-8') as f:
            return json.load(f)

    def _load_peers_from_config(self):
        """从配置中加载对端设备信息"""
        for peer_config in self.config.get("peers", []):
            peer_id = peer_config["device_id"]

            # 创建对端设备信息
            peer_info = PeerInfo(
                device_id=peer_id,
                device_type=peer_config["device_type"],
                identity_public=ECPoint(
                    int(peer_config["identity_public_key_x"], 16),
                    int(peer_config["identity_public_key_y"], 16)
                ),
                is_authenticated=peer_config.get("is_authenticated", False),
                last_auth_time=peer_config.get("last_auth_time")
            )

            self.peers[peer_id] = peer_info
            if self.debug:
                print(f"  加载对端: {peer_id} ({peer_config['device_type']})")

    def get_peer(self, peer_id: str) -> Optional[PeerInfo]:
        """获取对端设备信息"""
        return self.peers.get(peer_id)

    def update_peer_keys(self, peer_id: str, periodic_pub: ECPoint, ephemeral_pub: ECPoint) -> bool:
        """更新对端设备的定期和临时公钥"""
        if peer_id not in self.peers:
            print(f"[地面站] 错误: 对端设备 {peer_id} 不存在")
            return False

        peer = self.peers[peer_id]
        peer.periodic_public = periodic_pub
        peer.ephemeral_public = ephemeral_pub
        peer.is_authenticated = True
        peer.last_auth_time = time.time()

        if self.debug:
            print(f"[地面站] 更新对端设备密钥: {peer_id}")

        return True

    def create_auth_request(self, peer_id: str) -> Optional[AuthMessage]:
        """创建认证请求"""
        peer = self.get_peer(peer_id)
        if not peer:
            print(f"[地面站] 错误: 对端设备 {peer_id} 不存在")
            return None

        # 创建DeviceKeys对象用于认证
        device_keys = TKA_DeviceKeys(
            device_id=self.device_id,
            device_type=self.device_type,
            identity_private=self.key_pairs.identity_private,
            identity_public=self.key_pairs.identity_public,
            periodic_private=self.key_pairs.periodic_private,
            periodic_public=self.key_pairs.periodic_public,
            ephemeral_private=self.key_pairs.ephemeral_private,
            ephemeral_public=self.key_pairs.ephemeral_public
        )

        # 创建认证请求
        auth_request = self.authenticator.create_auth_request(device_keys, peer_id)
        return auth_request

    def process_auth_response(self, auth_response: AuthMessage) -> bool:
        """处理认证响应"""
        # 创建DeviceKeys对象用于认证
        device_keys = TKA_DeviceKeys(
            device_id=self.device_id,
            device_type=self.device_type,
            identity_private=self.key_pairs.identity_private,
            identity_public=self.key_pairs.identity_public,
            periodic_private=self.key_pairs.periodic_private,
            periodic_public=self.key_pairs.periodic_public,
            ephemeral_private=self.key_pairs.ephemeral_private,
            ephemeral_public=self.key_pairs.ephemeral_public
        )

        # 处理认证响应
        success = self.authenticator.process_auth_response(device_keys, auth_response)
        if success:
            # 从响应中提取对端公钥并保存
            peer_id = auth_response.sender_id
            if peer_id in self.peers:
                peer = self.peers[peer_id]
                peer.periodic_public = ECPoint.from_bytes(auth_response.periodic_pub_key)
                peer.ephemeral_public = ECPoint.from_bytes(auth_response.ephemeral_pub_key)
                peer.is_authenticated = True
                peer.last_auth_time = time.time()

                if self.debug:
                    print(f"[地面站] ✅ 认证成功: {self.device_id} ↔ {peer_id}")
            else:
                print(f"[地面站] 警告: 对端设备 {peer_id} 不在配置中")

        return success

    def perform_key_agreement(self, peer_id: str) -> Optional[KeyAgreementResult]:
        """执行密钥协商"""
        peer = self.get_peer(peer_id)
        if not peer:
            print(f"[地面站] 错误: 对端设备 {peer_id} 不存在")
            return None

        if not peer.is_authenticated:
            print(f"[地面站] 错误: 对端设备 {peer_id} 未认证")
            return None

        # 创建本地设备密钥
        local_keys = TKA_DeviceKeys(
            device_id=self.device_id,
            device_type=self.device_type,
            identity_private=self.key_pairs.identity_private,
            identity_public=self.key_pairs.identity_public,
            periodic_private=self.key_pairs.periodic_private,
            periodic_public=self.key_pairs.periodic_public,
            ephemeral_private=self.key_pairs.ephemeral_private,
            ephemeral_public=self.key_pairs.ephemeral_public
        )

        # 创建对端设备密钥
        peer_keys = TKA_DeviceKeys(
            device_id=peer_id,
            device_type=peer.device_type,
            identity_private=None,  # 不知道对端私钥
            identity_public=peer.identity_public,
            periodic_private=None,  # 不知道对端私钥
            periodic_public=peer.periodic_public,
            ephemeral_private=None,  # 不知道对端私钥
            ephemeral_public=peer.ephemeral_public
        )

        # 执行密钥协商
        result = self.key_agreement.compute_shared_key(local_keys, peer_keys)
        if result:
            peer.shared_key = result.shared_key
            if self.debug:
                print(f"[地面站] ✅ 密钥协商成功: 共享密钥 {result.shared_key.hex()[:16]}...")

        return result

    def initialize_double_ratchet(self, peer_id: str) -> bool:
        """初始化双棘轮协议"""
        peer = self.get_peer(peer_id)
        if not peer:
            print(f"[地面站] 错误: 对端设备 {peer_id} 不存在")
            return False

        if not peer.shared_key:
            print(f"[地面站] 错误: 对端设备 {peer_id} 没有共享密钥")
            return False

        try:
            # 初始化双棘轮（地面站作为发起方）
            peer.double_ratchet = DoubleRatchet(
                root_key=peer.shared_key,
                identity_private=self.key_pairs.identity_private,
                identity_public=self.key_pairs.identity_public,
                is_initiator=True,
                debug=self.debug
            )

            if self.debug:
                print(f"[地面站] ✅ 双棘轮初始化成功")

            return True
        except Exception as e:
            print(f"[地面站] ❌ 双棘轮初始化失败: {e}")
            return False

    def setup_double_ratchet_with_peer(self, peer_id: str) -> bool:
        """与对端设备建立双棘轮通信"""
        peer = self.get_peer(peer_id)
        if not peer or not peer.double_ratchet:
            print(f"[地面站] 错误: 对端设备 {peer_id} 没有双棘轮实例")
            return False

        # 这里需要与对端交换DH公钥
        # 在实际系统中，这应该通过网络进行交换
        # 这里我们模拟交换过程
        return True

    def encrypt_message(self, peer_id: str, plaintext: bytes) -> Optional[Dict[str, Any]]:
        """加密消息"""
        peer = self.get_peer(peer_id)
        if not peer or not peer.double_ratchet:
            print(f"[地面站] 错误: 对端设备 {peer_id} 没有双棘轮实例")
            return None

        try:
            encrypted = peer.double_ratchet.encrypt_message(plaintext)
            if self.debug:
                print(f"[地面站] ✅ 消息加密成功: {len(plaintext)} 字节")
            return encrypted
        except Exception as e:
            print(f"[地面站] ❌ 消息加密失败: {e}")
            return None

    def decrypt_message(self, peer_id: str, encrypted_msg: Dict[str, Any]) -> Optional[bytes]:
        """解密消息"""
        peer = self.get_peer(peer_id)
        if not peer or not peer.double_ratchet:
            print(f"[地面站] 错误: 对端设备 {peer_id} 没有双棘轮实例")
            return None

        try:
            decrypted = peer.double_ratchet.decrypt_message(encrypted_msg)
            if self.debug:
                print(f"[地面站] ✅ 消息解密成功: {len(decrypted) if decrypted else 0} 字节")
            return decrypted
        except Exception as e:
            print(f"[地面站] ❌ 消息解密失败: {e}")
            return None

    def get_status(self) -> Dict[str, Any]:
        """获取设备状态"""
        authenticated_peers = [p for p in self.peers.values() if p.is_authenticated]
        ratchet_peers = [p for p in self.peers.values() if p.double_ratchet]

        return {
            "device_id": self.device_id,
            "device_type": self.device_type,
            "total_peers": len(self.peers),
            "authenticated_peers": len(authenticated_peers),
            "ratchet_peers": len(ratchet_peers),
            "has_periodic_keys": self.key_pairs.periodic_public is not None,
            "has_ephemeral_keys": self.key_pairs.ephemeral_public is not None
        }

    def save_config(self):
        """保存当前配置到文件（更新认证状态）"""
        # 更新对端设备的认证状态
        for peer_config in self.config.get("peers", []):
            peer_id = peer_config["device_id"]
            if peer_id in self.peers:
                peer = self.peers[peer_id]
                peer_config["is_authenticated"] = peer.is_authenticated
                if peer.last_auth_time:
                    peer_config["last_auth_time"] = peer.last_auth_time

        # 保存到文件
        with open(self.config_file, 'w', encoding='utf-8') as f:
            json.dump(self.config, f, indent=2, ensure_ascii=False)

        if self.debug:
            print(f"[地面站] 配置已保存到: {self.config_file}")

    def get_performance_stats(self) -> Dict[str, Any]:
        """获取性能统计"""
        return {
            "sign_operations": len(self.time_statistics["sign_operations"]),
            "verify_operations": len(self.time_statistics["verify_operations"]),
            "total_sign_time_ms": self.time_statistics["total_sign_time_ms"],
            "total_verify_time_ms": self.time_statistics["total_verify_time_ms"],
            "avg_sign_time_ms": self.time_statistics["total_sign_time_ms"] / max(1, len(self.time_statistics["sign_operations"])),
            "avg_verify_time_ms": self.time_statistics["total_verify_time_ms"] / max(1, len(self.time_statistics["verify_operations"]))
        }
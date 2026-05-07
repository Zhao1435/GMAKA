"""
双向认证器 - 实现NAXOS技巧
"""
import time
import json
import uuid
from typing import Optional, Dict,  Any
from dataclasses import dataclass, field
from enum import Enum

from crypto.sm2 import SM2, ECPoint
from crypto.sm3 import SM3
from key_agreement.triple_key_agreement import DeviceKeys


class AuthType(Enum):
    """认证类型"""
    REQUEST = "request"
    RESPONSE = "response"


def _hkdf_derive(salt: bytes, ikm: bytes, info: bytes, length: int) -> bytes:
    """HKDF密钥派生函数 - 用于NAXOS技巧"""
    return SM3.hkdf(
        salt=salt,
        ikm=ikm,
        info=info,
        length=length
    )


def _derive_effective_key(identity_private: int, temporary_private: int, info: bytes) -> int:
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
    derived_bytes = _hkdf_derive(
        salt=b"",
        ikm=temp_priv_bytes + id_priv_bytes,
        info=info,
        length=32
    )
    
    return int.from_bytes(derived_bytes, 'big')


class AuthMessage:
    """认证消息"""
    message_id: str
    message_type: str  # "request" 或 "response"
    timestamp: int
    sender_id: str
    receiver_id: str

    # 公钥信息（使用NAXOS派生后的公钥）
    identity_pub_key: bytes
    periodic_pub_key: bytes  # 派生后的定期公钥 TPg/TPu
    ephemeral_pub_key: bytes  # 派生后的临时公钥 EPg/Epu

    # 签名信息
    signature: bytes  # 对接收方身份标识的签名

    # 扩展信息
    extensions: Dict[str, str] = field(default_factory=dict)

    def __init__(self, message_id: str, message_type: str, timestamp: int, sender_id: str, receiver_id: str,
                 identity_pub_key: bytes, periodic_pub_key: bytes, ephemeral_pub_key: bytes, signature: bytes,
                 extensions: Dict[str, str] = None):
        self.message_id = message_id
        self.message_type = message_type
        self.timestamp = timestamp
        self.sender_id = sender_id
        self.receiver_id = receiver_id
        self.identity_pub_key = identity_pub_key
        self.periodic_pub_key = periodic_pub_key
        self.ephemeral_pub_key = ephemeral_pub_key
        self.signature = signature
        self.extensions = extensions if extensions else {}

    def to_bytes(self) -> bytes:
        """序列化为字节"""
        data = {
            "message_id": self.message_id,
            "message_type": self.message_type,
            "timestamp": self.timestamp,
            "sender_id": self.sender_id,
            "receiver_id": self.receiver_id,
            "identity_pub_key": self.identity_pub_key.hex(),
            "periodic_pub_key": self.periodic_pub_key.hex(),
            "ephemeral_pub_key": self.ephemeral_pub_key.hex(),
            "signature": self.signature.hex(),
            "extensions": self.extensions
        }
        return json.dumps(data, separators=(',', ':')).encode()

    @classmethod
    def from_bytes(cls, data: bytes) -> 'AuthMessage':
        """从字节反序列化"""
        obj = json.loads(data.decode())
        return cls(
            message_id=obj["message_id"],
            message_type=obj["message_type"],
            timestamp=obj["timestamp"],
            sender_id=obj["sender_id"],
            receiver_id=obj["receiver_id"],
            identity_pub_key=bytes.fromhex(obj["identity_pub_key"]),
            periodic_pub_key=bytes.fromhex(obj["periodic_pub_key"]),
            ephemeral_pub_key=bytes.fromhex(obj["ephemeral_pub_key"]),
            signature=bytes.fromhex(obj["signature"]),
            extensions=obj.get("extensions", {})
        )


class BidirectionalAuthenticator:
    """双向认证器"""

    def __init__(self, debug: bool = True):
        self.debug = debug
        self.auth_sessions: Dict[str, Dict[str, Any]] = {}

    def create_auth_request(self, sender_keys: DeviceKeys, receiver_id: str) -> AuthMessage:
        """创建认证请求 - 使用NAXOS技巧"""
        if self.debug:
            print(f"\n[双向认证] 创建认证请求: {sender_keys.device_id} → {receiver_id}")

        # 确保有必要的密钥
        if sender_keys.periodic_private is None:
            sender_keys.generate_periodic_keys()
        if sender_keys.ephemeral_private is None:
            sender_keys.generate_ephemeral_keys()

        # NAXOS技巧：派生有效私钥并计算派生公钥
        # 有效定期私钥 = Hk(periodic_private, identity_private)
        effective_td = _derive_effective_key(
            sender_keys.identity_private,
            sender_keys.periodic_private,
            b"Hk"
        )
        # 有效临时私钥 = Hk(ephemeral_private, identity_private)
        effective_ed = _derive_effective_key(
            sender_keys.identity_private,
            sender_keys.ephemeral_private,
            b"Hk"
        )

        # 计算派生公钥
        G = ECPoint(SM2.Gx, SM2.Gy)
        derived_periodic_pub = SM2.scalar_mult(effective_td, G)
        derived_ephemeral_pub = SM2.scalar_mult(effective_ed, G)

        if self.debug:
            print(f"  NAXOS派生完成: 有效定期私钥、有效临时私钥")

        # 对接收方身份标识进行签名
        data_to_sign = receiver_id.encode('utf-8')
        signature = SM2.sign(
            sender_keys.identity_private,
            data_to_sign,
            user_id=sender_keys.device_id.encode('utf-8')
        )

        # 创建认证消息（发送派生后的公钥）
        auth_request = AuthMessage(
            message_id=str(uuid.uuid4()),
            message_type="request",
            timestamp=int(time.time()),
            sender_id=sender_keys.device_id,
            receiver_id=receiver_id,
            identity_pub_key=sender_keys.identity_public.to_bytes(compressed=False),
            periodic_pub_key=derived_periodic_pub.to_bytes(compressed=False),  # 发送派生公钥
            ephemeral_pub_key=derived_ephemeral_pub.to_bytes(compressed=False),  # 发送派生公钥
            signature=signature,
            extensions={
                "protocol_version": "1.0",
                "device_type": sender_keys.device_type,
                "timestamp": str(int(time.time())),
                "naxos_enabled": "true"  # 标识使用NAXOS技巧
            }
        )

        # 保存会话
        session_id = auth_request.message_id
        self.auth_sessions[session_id] = {
            "session_id": session_id,
            "initiator": sender_keys.device_id,
            "responder": receiver_id,
            "request_message": auth_request,
            "status": "request_sent",
            "start_time": time.time()
        }

        if self.debug:
            print(f"  认证请求创建成功")
            print(f"  会话ID: {session_id}")
            print(f"  发送方: {sender_keys.device_id}")
            print(f"  接收方: {receiver_id}")
            print(f"  签名长度: {len(signature)} 字节")

        return auth_request

    def process_auth_request(self, receiver_keys: DeviceKeys, auth_request: AuthMessage) -> Optional[AuthMessage]:
        """处理认证请求并创建响应 - 使用NAXOS技巧"""
        try:
            if self.debug:
                print(f"\n[双向认证] 处理认证请求: {auth_request.sender_id} → {receiver_keys.device_id}")

            # 1. 验证接收方ID
            if auth_request.receiver_id != receiver_keys.device_id:
                raise ValueError(f"接收方ID不匹配: 期望={receiver_keys.device_id}, 实际={auth_request.receiver_id}")

            # 2. 验证时间戳（允许5分钟误差）
            current_time = time.time()
            if abs(current_time - auth_request.timestamp) > 300:
                raise ValueError("时间戳超出允许范围")

            # 3. 验证签名
            sender_identity_pub = ECPoint.from_bytes(auth_request.identity_pub_key)
            data_to_verify = receiver_keys.device_id.encode('utf-8')

            is_signature_valid = SM2.verify(
                sender_identity_pub,
                data_to_verify,
                auth_request.signature,
                user_id=auth_request.sender_id.encode('utf-8')
            )

            if not is_signature_valid:
                raise ValueError("身份签名验证失败")

            # 4. 保存发送方的公钥（注意：这些是派生后的公钥）
            sender_periodic_pub = ECPoint.from_bytes(auth_request.periodic_pub_key)
            sender_ephemeral_pub = ECPoint.from_bytes(auth_request.ephemeral_pub_key)

            receiver_keys.set_peer_keys(
                sender_identity_pub,
                sender_periodic_pub,
                sender_ephemeral_pub
            )

            # 5. 确保接收方有必要的密钥
            if receiver_keys.periodic_private is None:
                receiver_keys.generate_periodic_keys()
            if receiver_keys.ephemeral_private is None:
                receiver_keys.generate_ephemeral_keys()

            # 6. NAXOS技巧：派生有效私钥并计算派生公钥
            effective_tdu = _derive_effective_key(
                receiver_keys.identity_private,
                receiver_keys.periodic_private,
                b"Hk"
            )
            effective_edu = _derive_effective_key(
                receiver_keys.identity_private,
                receiver_keys.ephemeral_private,
                b"Hk"
            )

            # 计算派生公钥
            G = ECPoint(SM2.Gx, SM2.Gy)
            derived_periodic_pub = SM2.scalar_mult(effective_tdu, G)
            derived_ephemeral_pub = SM2.scalar_mult(effective_edu, G)

            if self.debug:
                print(f"  NAXOS派生完成: 有效定期私钥、有效临时私钥")

            # 7. 创建响应签名
            data_to_sign = auth_request.sender_id.encode('utf-8')
            response_signature = SM2.sign(
                receiver_keys.identity_private,
                data_to_sign,
                user_id=receiver_keys.device_id.encode('utf-8')
            )

            # 8. 创建认证响应（发送派生后的公钥）
            auth_response = AuthMessage(
                message_id=str(uuid.uuid4()),
                message_type="response",
                timestamp=int(time.time()),
                sender_id=receiver_keys.device_id,
                receiver_id=auth_request.sender_id,
                identity_pub_key=receiver_keys.identity_public.to_bytes(compressed=False),
                periodic_pub_key=derived_periodic_pub.to_bytes(compressed=False),  # 发送派生公钥
                ephemeral_pub_key=derived_ephemeral_pub.to_bytes(compressed=False),  # 发送派生公钥
                signature=response_signature,
                extensions={
                    "protocol_version": "1.0",
                    "device_type": receiver_keys.device_type,
                    "timestamp": str(int(time.time())),
                    "request_id": auth_request.message_id,
                    "naxos_enabled": "true"  # 标识使用NAXOS技巧
                }
            )

            # 8. 更新会话状态
            session_id = auth_request.message_id
            if session_id in self.auth_sessions:
                self.auth_sessions[session_id].update({
                    "response_message": auth_response,
                    "status": "response_sent",
                    "response_time": time.time()
                })
            else:
                self.auth_sessions[session_id] = {
                    "session_id": session_id,
                    "initiator": auth_request.sender_id,
                    "responder": receiver_keys.device_id,
                    "request_message": auth_request,
                    "response_message": auth_response,
                    "status": "response_sent",
                    "start_time": time.time(),
                    "response_time": time.time()
                }

            if self.debug:
                print(f"  认证请求处理成功")
                print(f"  响应消息ID: {auth_response.message_id}")
                print(f"  发送方身份已验证")
                print(f"  公钥已交换")

            return auth_response

        except Exception as e:
            if self.debug:
                print(f"  处理认证请求失败: {e}")
            return None

    def process_auth_response(self, initiator_keys: DeviceKeys, auth_response: AuthMessage) -> bool:
        """处理认证响应"""
        try:
            if self.debug:
                print(f"\n[双向认证] 处理认证响应: {auth_response.sender_id} → {initiator_keys.device_id}")

            # 1. 验证接收方ID
            if auth_response.receiver_id != initiator_keys.device_id:
                raise ValueError(f"接收方ID不匹配: 期望={initiator_keys.device_id}, 实际={auth_response.receiver_id}")

            # 2. 验证时间戳
            current_time = time.time()
            if abs(current_time - auth_response.timestamp) > 300:
                raise ValueError("时间戳超出允许范围")

            # 3. 验证响应中的request_id
            request_id = auth_response.extensions.get("request_id")
            if not request_id or request_id not in self.auth_sessions:
                raise ValueError("无效的请求ID")

            # 4. 验证签名
            responder_identity_pub = ECPoint.from_bytes(auth_response.identity_pub_key)
            data_to_verify = initiator_keys.device_id.encode('utf-8')

            is_signature_valid = SM2.verify(
                responder_identity_pub,
                data_to_verify,
                auth_response.signature,
                user_id=auth_response.sender_id.encode('utf-8')
            )

            if not is_signature_valid:
                raise ValueError("响应签名验证失败")

            # 5. 保存响应方的公钥
            responder_periodic_pub = ECPoint.from_bytes(auth_response.periodic_pub_key)
            responder_ephemeral_pub = ECPoint.from_bytes(auth_response.ephemeral_pub_key)

            initiator_keys.set_peer_keys(
                responder_identity_pub,
                responder_periodic_pub,
                responder_ephemeral_pub
            )

            # 6. 更新会话状态
            session = self.auth_sessions[request_id]
            session.update({
                "status": "completed",
                "complete_time": time.time(),
                "success": True
            })

            # 计算认证总时间
            auth_time = session["complete_time"] - session["start_time"]
            session["total_auth_time"] = auth_time

            if self.debug:
                print(f"  认证响应处理成功")
                print(f"  响应方身份已验证")
                print(f"  公钥已交换")
                print(f"  认证总耗时: {auth_time:.2f} 秒")
                print(f"  认证完成: {initiator_keys.device_id} ↔ {auth_response.sender_id}")

            return True

        except Exception as e:
            if self.debug:
                print(f"  处理认证响应失败: {e}")

            # 更新会话状态为失败
            if "request_id" in locals() and request_id in self.auth_sessions:
                self.auth_sessions[request_id]["status"] = "failed"
                self.auth_sessions[request_id]["error"] = str(e)

            return False

    def get_session_info(self, session_id: str) -> Optional[Dict[str, Any]]:
        """获取会话信息"""
        return self.auth_sessions.get(session_id)

    def get_all_sessions(self) -> Dict[str, Dict[str, Any]]:
        """获取所有会话"""
        return self.auth_sessions
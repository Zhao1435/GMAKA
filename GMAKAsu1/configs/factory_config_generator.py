"""
factory_config_generator.py - 修复后的出厂配置生成模块
确保每个设备保存的对端公钥是对端实际使用的公钥
"""
import json
import os
import sys
from typing import Dict, List, Any, Tuple
from dataclasses import dataclass, asdict
from datetime import datetime

sys.path.append(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from crypto.sm2 import SM2, ECPoint


@dataclass
class DeviceKeyPair:
    """设备密钥对"""
    device_id: str
    device_type: str
    identity_private: int  # 私钥（整数）
    identity_public: ECPoint  # 公钥
    manufacturer: str = "国防科技大学"
    model: str = "GMAKA-SU"
    firmware_version: str = "1.0.0"

    def to_config_dict(self) -> Dict[str, Any]:
        """转换为配置字典"""
        return {
            "device_id": self.device_id,
            "device_type": self.device_type,
            "identity_private_key": hex(self.identity_private)[2:].zfill(64),
            "identity_public_key_x": hex(self.identity_public.x)[2:].zfill(64),
            "identity_public_key_y": hex(self.identity_public.y)[2:].zfill(64),
            "manufacturer": self.manufacturer,
            "model": self.model,
            "firmware_version": self.firmware_version
        }


class FactoryConfigGenerator:
    """修复后的出厂配置生成器"""

    def __init__(self, output_dir: str = "configs"):
        self.output_dir = output_dir
        os.makedirs(output_dir, exist_ok=True)
        self.device_keypairs: Dict[str, DeviceKeyPair] = {}

    def generate_all_devices(self) -> Tuple[DeviceKeyPair, Dict[str, DeviceKeyPair]]:
        """生成所有设备的密钥对"""
        print("=" * 60)
        print("生成所有设备的密钥对")
        print("=" * 60)

        # 生成地面站密钥对
        print("\n1. 生成地面站密钥对...")
        ground_station_private, ground_station_public = SM2.generate_keypair()
        ground_station = DeviceKeyPair(
            device_id="地面站-001",
            device_type="ground_station",
            identity_private=ground_station_private,
            identity_public=ground_station_public,
            manufacturer="中国航天科技集团",
            model="GCS-5000",
            firmware_version="2.1.0"
        )
        self.device_keypairs["地面站-001"] = ground_station
        print(f"   地面站公钥: {hex(ground_station_public.x)[2:][:16]}...")

        # 生成无人机密钥对
        drone_ids = ["侦察无人机-001", "侦察无人机-002", "侦察无人机-003"]
        print(f"\n2. 生成{len(drone_ids)}架无人机的密钥对...")

        for drone_id in drone_ids:
            drone_private, drone_public = SM2.generate_keypair()
            drone = DeviceKeyPair(
                device_id=drone_id,
                device_type="drone",
                identity_private=drone_private,
                identity_public=drone_public,
                manufacturer="大疆创新",
                model="Matrice 350 RTK",
                firmware_version="1.3.0"
            )
            self.device_keypairs[drone_id] = drone
            print(f"   {drone_id}公钥: {hex(drone_public.x)[2:][:16]}...")

        return ground_station, {drone_id: self.device_keypairs[drone_id] for drone_id in drone_ids}

    def generate_ground_station_config(self, ground_station: DeviceKeyPair, drone_keypairs: Dict[str, DeviceKeyPair]) -> Dict[str, Any]:
        """生成地面站配置文件"""
        print(f"\n生成地面站配置文件: {ground_station.device_id}")

        # 创建设备配置
        config = {
            "device_id": ground_station.device_id,
            "device_type": ground_station.device_type,
            "identity_private_key": hex(ground_station.identity_private)[2:].zfill(64),
            "identity_public_key_x": hex(ground_station.identity_public.x)[2:].zfill(64),
            "identity_public_key_y": hex(ground_station.identity_public.y)[2:].zfill(64),
            "manufacturer": ground_station.manufacturer,
            "model": ground_station.model,
            "firmware_version": ground_station.firmware_version,
            "created_at": datetime.now().isoformat(),
            "peers": []
        }

        # 为每个无人机添加对端信息（使用无人机实际使用的公钥）
        for drone_id, drone_keypair in drone_keypairs.items():
            config["peers"].append({
                "device_id": drone_id,
                "device_type": drone_keypair.device_type,
                "identity_public_key_x": hex(drone_keypair.identity_public.x)[2:].zfill(64),
                "identity_public_key_y": hex(drone_keypair.identity_public.y)[2:].zfill(64),
                "is_authenticated": False,
                "last_auth_time": None
            })

        # 保存到文件
        filename = os.path.join(self.output_dir, f"{ground_station.device_id}_config.json")
        with open(filename, 'w', encoding='utf-8') as f:
            json.dump(config, f, indent=2, ensure_ascii=False)

        print(f"✅ 地面站配置已保存到: {filename}")
        print(f"   身份公钥: {hex(ground_station.identity_public.x)[2:][:16]}...")
        print(f"   管理无人机数量: {len(drone_keypairs)}")

        return config

    def generate_drone_config(self, drone_keypair: DeviceKeyPair, ground_station_keypair: DeviceKeyPair) -> Dict[str, Any]:
        """生成无人机配置文件"""
        print(f"\n生成无人机配置文件: {drone_keypair.device_id}")

        # 创建设备配置
        config = {
            "device_id": drone_keypair.device_id,
            "device_type": drone_keypair.device_type,
            "identity_private_key": hex(drone_keypair.identity_private)[2:].zfill(64),
            "identity_public_key_x": hex(drone_keypair.identity_public.x)[2:].zfill(64),
            "identity_public_key_y": hex(drone_keypair.identity_public.y)[2:].zfill(64),
            "manufacturer": drone_keypair.manufacturer,
            "model": drone_keypair.model,
            "firmware_version": drone_keypair.firmware_version,
            "created_at": datetime.now().isoformat(),
            "peers": [{
                "device_id": ground_station_keypair.device_id,
                "device_type": ground_station_keypair.device_type,
                "identity_public_key_x": hex(ground_station_keypair.identity_public.x)[2:].zfill(64),
                "identity_public_key_y": hex(ground_station_keypair.identity_public.y)[2:].zfill(64),
                "is_authenticated": False,
                "last_auth_time": None
            }]
        }

        # 保存到文件
        filename = os.path.join(self.output_dir, f"{drone_keypair.device_id}_config.json")
        with open(filename, 'w', encoding='utf-8') as f:
            json.dump(config, f, indent=2, ensure_ascii=False)

        print(f"✅ 无人机配置已保存到: {filename}")
        print(f"   身份公钥: {hex(drone_keypair.identity_public.x)[2:][:16]}...")
        print(f"   地面站ID: {ground_station_keypair.device_id}")

        return config

    def generate_all_configs(self):
        """生成所有设备的出厂配置文件"""
        print("=" * 60)
        print("生成出厂配置文件")
        print("=" * 60)

        # 首先生成所有设备的密钥对
        ground_station_keypair, drone_keypairs = self.generate_all_devices()

        # 生成地面站配置文件
        ground_station_config = self.generate_ground_station_config(ground_station_keypair, drone_keypairs)

        # 生成每个无人机的配置文件
        drone_configs = {}
        for drone_id, drone_keypair in drone_keypairs.items():
            drone_config = self.generate_drone_config(drone_keypair, ground_station_keypair)
            drone_configs[drone_id] = drone_config

        print(f"\n✅ 所有配置文件已生成在目录: {self.output_dir}/")
        print(f"   地面站: 1个")
        print(f"   无人机: {len(drone_configs)}个")

        return ground_station_config, drone_configs


def test_keypair_consistency():
    """测试密钥对一致性"""
    print("\n" + "=" * 60)
    print("测试密钥对一致性")
    print("=" * 60)

    # 生成一个密钥对
    private_key, public_key = SM2.generate_keypair()

    # 测试数据
    test_data = b"Test message for signature"

    # 使用私钥签名
    signature = SM2.sign(private_key, test_data, user_id=b"test_user")

    # 使用对应的公钥验证
    is_valid = SM2.verify(public_key, test_data, signature, user_id=b"test_user")

    print(f"私钥类型: {type(private_key)}")
    print(f"私钥: {private_key}")
    print(f"公钥: {public_key}")
    print(f"签名长度: {len(signature)} 字节")
    print(f"验证结果: {is_valid}")

    if not is_valid:
        print("❌ 密钥对一致性测试失败")
        return False

    # 测试错误公钥
    print(f"\n测试错误公钥...")
    _, wrong_public_key = SM2.generate_keypair()
    is_valid_wrong = SM2.verify(wrong_public_key, test_data, signature, user_id=b"test_user")
    print(f"错误公钥验证结果: {is_valid_wrong} (应为False)")

    if is_valid_wrong:
        print("❌ 错误公钥验证应该失败")
        return False

    print(f"\n✅ 密钥对一致性测试通过！")
    return True


if __name__ == "__main__":
    # 先测试密钥对一致性
    if not test_keypair_consistency():
        print("❌ 密钥对一致性测试失败，无法生成配置文件")
        sys.exit(1)

    # 生成出厂配置文件
    generator = FactoryConfigGenerator()
    ground_station_config, drone_configs = generator.generate_all_configs()

    # 验证配置文件中的公钥一致性
    print("\n" + "=" * 60)
    print("验证配置文件公钥一致性")
    print("=" * 60)

    # 检查地面站配置
    ground_station_id = ground_station_config["device_id"]
    ground_station_public_x = ground_station_config["identity_public_key_x"]

    print(f"\n地面站 {ground_station_id}:")
    print(f"  自身公钥X: {ground_station_public_x[:16]}...")

    # 检查地面站中保存的无人机公钥是否与无人机自身公钥一致
    for peer in ground_station_config["peers"]:
        drone_id = peer["device_id"]
        drone_public_x = peer["identity_public_key_x"]

        # 获取无人机配置中的公钥
        if drone_id in drone_configs:
            drone_self_public_x = drone_configs[drone_id]["identity_public_key_x"]

            if drone_public_x == drone_self_public_x:
                print(f"  对端 {drone_id}: ✅ 公钥一致")
            else:
                print(f"  对端 {drone_id}: ❌ 公钥不一致！")
                print(f"    存储的公钥: {drone_public_x[:16]}...")
                print(f"    实际的公钥: {drone_self_public_x[:16]}...")
        else:
            print(f"  对端 {drone_id}: ❌ 配置不存在")

    # 检查无人机配置
    for drone_id, drone_config in drone_configs.items():
        print(f"\n无人机 {drone_id}:")
        print(f"  自身公钥X: {drone_config['identity_public_key_x'][:16]}...")

        # 检查无人机中保存的地面站公钥是否与地面站自身公钥一致
        for peer in drone_config["peers"]:
            if peer["device_id"] == ground_station_id:
                peer_public_x = peer["identity_public_key_x"]

                if peer_public_x == ground_station_public_x:
                    print(f"  对端 {ground_station_id}: ✅ 公钥一致")
                else:
                    print(f"  对端 {ground_station_id}: ❌ 公钥不一致！")
                    print(f"    存储的公钥: {peer_public_x[:16]}...")
                    print(f"    实际的公钥: {ground_station_public_x[:16]}...")

    print(f"\n✅ 出厂配置文件生成完成！")
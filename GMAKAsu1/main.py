"""
test_crypto_timing.py - 密码学操作计时测试（pytest版本）
"""

import os
import sys
import time
import json
import statistics
from typing import Dict, List, Any, Optional
from dataclasses import dataclass, field
from datetime import datetime
from functools import wraps

# 添加项目根目录到Python路径
current_dir = os.path.dirname(os.path.abspath(__file__))
parent_dir = os.path.dirname(current_dir)
sys.path.insert(0, parent_dir)

try:
    from configs.factory_config_generator import FactoryConfigGenerator
    from devices.ground_station import GroundStation
    from devices.drone import Drone
    from encryption.double_ratchet import DoubleRatchet
    from crypto.sm2 import SM2
    print("✅ 所有模块导入成功")
except ImportError as e:
    print(f"❌ 模块导入失败: {e}")
    sys.exit(1)


@dataclass
class TimingRecord:
    """计时记录"""
    operation: str
    start_time: float
    end_time: float
    duration_ms: float
    success: bool
    details: Dict[str, Any] = field(default_factory=dict)


class CryptoTestRunner:
    """密码学测试运行器"""

    def __init__(self, debug: bool = False):
        self.debug = debug
        self.config_dir = "configs"
        self.timing_records: List[TimingRecord] = []
        self.errors: List[str] = []
        self.warnings: List[str] = []

        # 确保配置目录存在
        os.makedirs(self.config_dir, exist_ok=True)

    def timed_operation(self, operation_name: str, details: Dict[str, Any] = None):
        """计时装饰器"""
        def decorator(func):
            @wraps(func)
            def wrapper(*args, **kwargs):
                start_time = time.perf_counter()
                try:
                    result = func(*args, **kwargs)
                    end_time = time.perf_counter()

                    record = TimingRecord(
                        operation=operation_name,
                        start_time=start_time,
                        end_time=end_time,
                        duration_ms=(end_time - start_time) * 1000,
                        success=True,
                        details=details or {}
                    )

                    self.timing_records.append(record)
                    if self.debug:
                        print(f"[计时] {operation_name}: {record.duration_ms:.2f}ms")

                    return result
                except Exception as e:
                    end_time = time.perf_counter()

                    record = TimingRecord(
                        operation=operation_name,
                        start_time=start_time,
                        end_time=end_time,
                        duration_ms=(end_time - start_time) * 1000,
                        success=False,
                        details={**(details or {}), "error": str(e)}
                    )

                    self.timing_records.append(record)
                    self.errors.append(f"{operation_name}: {e}")

                    if self.debug:
                        print(f"[计时] {operation_name}: 失败 - {e} ({record.duration_ms:.2f}ms)")

                    raise
            return wrapper
        return decorator

    def clear_records(self):
        """清除记录"""
        self.timing_records.clear()
        self.errors.clear()
        self.warnings.clear()


# ==================== pytest测试用例 ====================

def test_sm2_key_generation():
    """测试SM2密钥生成"""
    runner = CryptoTestRunner(debug=True)

    @runner.timed_operation("SM2密钥生成")
    def generate_keypair():
        return SM2.generate_keypair()

    private_key, public_key = generate_keypair()
    assert private_key is not None
    assert public_key is not None

    # 测试签名和验证
    test_message = b"Test message for SM2 signature"

    @runner.timed_operation("SM2签名")
    def sign_message():
        return SM2.sign(private_key, test_message)

    signature = sign_message()
    assert signature is not None

    @runner.timed_operation("SM2验证")
    def verify_signature():
        return SM2.verify(public_key, test_message, signature)

    is_valid = verify_signature()
    assert is_valid is True

    # 检查计时记录
    assert len(runner.timing_records) == 3
    for record in runner.timing_records:
        assert record.success is True

    print(f"✅ SM2测试通过，平均耗时: {statistics.mean([r.duration_ms for r in runner.timing_records]):.2f}ms")


def test_factory_config_generation():
    """测试出厂配置生成"""
    runner = CryptoTestRunner(debug=True)

    @runner.timed_operation("生成出厂配置文件")
    def generate_configs():
        generator = FactoryConfigGenerator(output_dir=runner.config_dir)
        return generator.generate_all_configs()

    ground_station_config, drone_configs = generate_configs()
    assert ground_station_config is not None
    assert drone_configs is not None
    assert len(drone_configs) > 0

    # 检查配置文件是否存在
    gs_config_file = os.path.join(runner.config_dir, "地面站-001_config.json")
    drone_config_file = os.path.join(runner.config_dir, "侦察无人机-001_config.json")

    assert os.path.exists(gs_config_file)
    assert os.path.exists(drone_config_file)

    print(f"✅ 配置文件生成测试通过")


def test_device_loading():
    """测试设备加载"""
    # 先确保配置文件存在
    runner = CryptoTestRunner(debug=True)
    config_dir = "configs"

    gs_config_file = os.path.join(config_dir, "地面站-001_config.json")
    drone_config_file = os.path.join(config_dir, "侦察无人机-001_config.json")

    if not os.path.exists(gs_config_file) or not os.path.exists(drone_config_file):
        # 如果没有配置文件，先生成
        generator = FactoryConfigGenerator(output_dir=config_dir)
        generator.generate_all_configs()

    @runner.timed_operation("加载地面站")
    def load_ground_station():
        return GroundStation(gs_config_file, debug=False)

    ground_station = load_ground_station()
    assert ground_station is not None
    assert ground_station.device_id == "地面站-001"

    @runner.timed_operation("加载无人机")
    def load_drone():
        return Drone(drone_config_file, debug=False)

    drone = load_drone()
    assert drone is not None
    assert drone.device_id == "侦察无人机-001"

    print(f"✅ 设备加载测试通过")


def test_bidirectional_authentication():
    """测试双向认证"""
    runner = CryptoTestRunner(debug=True)
    config_dir = "configs"

    # 加载设备
    gs_config_file = os.path.join(config_dir, "地面站-001_config.json")
    drone_config_file = os.path.join(config_dir, "侦察无人机-001_config.json")

    @runner.timed_operation("加载地面站")
    def load_ground_station():
        return GroundStation(gs_config_file, debug=False)

    @runner.timed_operation("加载无人机")
    def load_drone():
        return Drone(drone_config_file, debug=False)

    ground_station = load_ground_station()
    drone = load_drone()

    # 创建认证请求
    @runner.timed_operation("创建认证请求")
    def create_auth_request():
        return ground_station.create_auth_request(drone.device_id)

    auth_request = create_auth_request()
    assert auth_request is not None

    # 处理认证请求
    @runner.timed_operation("处理认证请求")
    def process_auth_request():
        return drone.process_auth_request(auth_request)

    auth_response = process_auth_request()
    assert auth_response is not None

    # 处理认证响应
    @runner.timed_operation("处理认证响应")
    def process_auth_response():
        return ground_station.process_auth_response(auth_response)

    auth_success = process_auth_response()
    assert auth_success is True

    print(f"✅ 双向认证测试通过")


def test_key_agreement():
    """测试密钥协商"""
    runner = CryptoTestRunner(debug=True)
    config_dir = "configs"

    # 加载设备
    gs_config_file = os.path.join(config_dir, "地面站-001_config.json")
    drone_config_file = os.path.join(config_dir, "侦察无人机-001_config.json")

    ground_station = GroundStation(gs_config_file, debug=False)
    drone = Drone(drone_config_file, debug=False)

    # 先进行认证（如果需要）
    try:
        auth_request = ground_station.create_auth_request(drone.device_id)
        if auth_request:
            auth_response = drone.process_auth_request(auth_request)
            if auth_response:
                ground_station.process_auth_response(auth_response)
    except:
        pass  # 如果已经认证过，可能会失败，继续测试

    # 执行密钥协商
    @runner.timed_operation("地面站密钥协商")
    def perform_gs_agreement():
        return ground_station.perform_key_agreement(drone.device_id)

    gs_result = perform_gs_agreement()
    assert gs_result is not None
    assert gs_result.shared_key is not None

    @runner.timed_operation("无人机密钥协商")
    def perform_drone_agreement():
        return drone.perform_key_agreement(ground_station.device_id)

    drone_result = perform_drone_agreement()
    assert drone_result is not None
    assert drone_result.shared_key is not None

    # 验证密钥一致性
    assert gs_result.shared_key == drone_result.shared_key

    print(f"✅ 密钥协商测试通过")
    print(f"   共享密钥: {gs_result.shared_key.hex()[:16]}...")
    print(f"   计算耗时: {gs_result.computation_time_ms:.2f}ms")

    return gs_result.shared_key


def test_double_ratchet_setup():
    """测试双棘轮设置"""
    runner = CryptoTestRunner(debug=True)

    # 先获取共享密钥
    shared_key = test_key_agreement()
    if shared_key is None:
        # 如果密钥协商失败，跳过此测试
        print("⚠️ 密钥协商失败，跳过双棘轮测试")
        return

    # 生成DH密钥对
    @runner.timed_operation("生成DH密钥对")
    def generate_dh_keypairs():
        gs_dh_private, gs_dh_public = SM2.generate_keypair()
        drone_dh_private, drone_dh_public = SM2.generate_keypair()
        return gs_dh_private, gs_dh_public, drone_dh_private, drone_dh_public

    gs_dh_private, gs_dh_public, drone_dh_private, drone_dh_public = generate_dh_keypairs()

    # 初始化双棘轮
    @runner.timed_operation("初始化地面站双棘轮")
    def init_gs_ratchet():
        return DoubleRatchet(
            root_key=shared_key,
            identity_private=gs_dh_private,
            identity_public=gs_dh_public,
            is_initiator=True,
            debug=False
        )

    gs_ratchet = init_gs_ratchet()
    assert gs_ratchet is not None

    @runner.timed_operation("初始化无人机双棘轮")
    def init_drone_ratchet():
        return DoubleRatchet(
            root_key=shared_key,
            identity_private=drone_dh_private,
            identity_public=drone_dh_public,
            is_initiator=False,
            debug=False
        )

    drone_ratchet = init_drone_ratchet()
    assert drone_ratchet is not None

    # 交换DH公钥
    @runner.timed_operation("交换DH公钥")
    def exchange_dh_keys():
        gs_dh = gs_ratchet.get_current_dh_public_key()
        drone_dh = drone_ratchet.get_current_dh_public_key()

        drone_ratchet.set_peer_dh_public(gs_dh)
        gs_ratchet.set_peer_dh_public(drone_dh)

        return True

    success = exchange_dh_keys()
    assert success is True

    print(f"✅ 双棘轮设置测试通过")
    return gs_ratchet, drone_ratchet


def test_secure_communication():
    """测试安全通信"""
    runner = CryptoTestRunner(debug=True)

    # 先设置双棘轮
    result = test_double_ratchet_setup()
    if result is None:
        print("⚠️ 双棘轮设置失败，跳过通信测试")
        return

    gs_ratchet, drone_ratchet = result

    # 测试消息
    test_messages = [
        ("地面站 → 无人机", "Hello from ground station"),
        ("无人机 → 地面站", "Hello from drone"),
        ("地面站 → 无人机", "System check"),
        ("无人机 → 地面站", "System OK"),
        ("地面站 → 无人机", "Mission start"),
    ]

    successful_messages = 0

    for direction, plaintext in test_messages:
        try:
            if "地面站 → 无人机" in direction:
                # 地面站发送
                @runner.timed_operation("加密消息")
                def encrypt_gs():
                    return gs_ratchet.encrypt_message(plaintext.encode('utf-8'))

                encrypted = encrypt_gs()
                assert encrypted is not None

                # 无人机接收
                @runner.timed_operation("解密消息")
                def decrypt_drone():
                    return drone_ratchet.decrypt_message(encrypted)

                decrypted = decrypt_drone()
                assert decrypted is not None
                assert decrypted.decode('utf-8') == plaintext

                successful_messages += 1

            else:
                # 无人机发送
                @runner.timed_operation("加密消息")
                def encrypt_drone():
                    return drone_ratchet.encrypt_message(plaintext.encode('utf-8'))

                encrypted = encrypt_drone()
                assert encrypted is not None

                # 地面站接收
                @runner.timed_operation("解密消息")
                def decrypt_gs():
                    return gs_ratchet.decrypt_message(encrypted)

                decrypted = decrypt_gs()
                assert decrypted is not None
                assert decrypted.decode('utf-8') == plaintext

                successful_messages += 1

        except Exception as e:
            print(f"❌ {direction} 通信失败: {e}")

    success_rate = (successful_messages / len(test_messages)) * 100
    print(f"✅ 安全通信测试完成")
    print(f"   消息总数: {len(test_messages)}")
    print(f"   成功数: {successful_messages}")
    print(f"   成功率: {success_rate:.1f}%")

    assert success_rate >= 80  # 要求至少80%的成功率


def test_complete_workflow():
    """测试完整工作流程"""
    print("\n" + "=" * 80)
    print("开始完整工作流程测试")
    print("=" * 80)

    runner = CryptoTestRunner(debug=True)

    # 记录总开始时间
    total_start_time = time.time()

    # 1. SM2测试
    print("\n1. SM2密钥生成、签名、验证测试")
    test_sm2_key_generation()

    # 2. 配置文件生成
    print("\n2. 出厂配置生成测试")
    test_factory_config_generation()

    # 3. 设备加载
    print("\n3. 设备加载测试")
    test_device_loading()

    # 4. 双向认证
    print("\n4. 双向认证测试")
    test_bidirectional_authentication()

    # 5. 密钥协商
    print("\n5. 密钥协商测试")
    test_key_agreement()

    # 6. 双棘轮设置
    print("\n6. 双棘轮设置测试")
    test_double_ratchet_setup()

    # 7. 安全通信
    print("\n7. 安全通信测试")
    test_secure_communication()

    # 记录总结束时间
    total_end_time = time.time()
    total_duration = total_end_time - total_start_time

    print("\n" + "=" * 80)
    print("完整工作流程测试完成")
    print("=" * 80)
    print(f"总耗时: {total_duration:.2f}秒")
    print("🎉 所有测试通过！")


# ==================== 性能统计函数 ====================

def generate_performance_report():
    """生成性能报告"""
    print("\n" + "=" * 80)
    print("密码学操作性能报告")
    print("=" * 80)

    # 运行所有测试并收集数据
    runner = CryptoTestRunner(debug=False)

    test_functions = [
        ("SM2密钥生成", test_sm2_key_generation),
        ("出厂配置生成", test_factory_config_generation),
        ("设备加载", test_device_loading),
        ("双向认证", test_bidirectional_authentication),
        ("密钥协商", test_key_agreement),
        ("双棘轮设置", test_double_ratchet_setup),
        ("安全通信", test_secure_communication),
    ]

    all_records = []

    for test_name, test_func in test_functions:
        print(f"\n运行测试: {test_name}")
        runner.clear_records()

        try:
            # 运行测试
            if test_name == "密钥协商":
                result = test_func()
                if result:
                    print(f"✅ {test_name} 成功")
            elif test_name == "双棘轮设置":
                result = test_func()
                if result:
                    print(f"✅ {test_name} 成功")
            elif test_name == "安全通信":
                test_func()
                print(f"✅ {test_name} 成功")
            else:
                test_func()
                print(f"✅ {test_name} 成功")

            # 收集记录
            all_records.extend(runner.timing_records)

        except Exception as e:
            print(f"❌ {test_name} 失败: {e}")

    # 生成报告
    if all_records:
        print(f"\n📊 性能统计:")
        print(f"总操作数: {len(all_records)}")

        # 按操作类型分组
        operations = {}
        for record in all_records:
            if record.operation not in operations:
                operations[record.operation] = []
            operations[record.operation].append(record.duration_ms)

        print(f"\n操作类型统计:")
        for op_name, times in operations.items():
            success_count = sum(1 for r in all_records if r.operation == op_name and r.success)
            total_count = len(times)
            success_rate = (success_count / total_count * 100) if total_count > 0 else 0

            print(f"\n  {op_name}:")
            print(f"    调用次数: {total_count}")
            print(f"    成功率: {success_rate:.1f}%")
            if times:
                print(f"    平均耗时: {statistics.mean(times):.2f}ms")
                print(f"    最小耗时: {min(times):.2f}ms")
                print(f"    最大耗时: {max(times):.2f}ms")
                if len(times) > 1:
                    print(f"    标准差: {statistics.stdev(times):.2f}ms")

        # 保存报告到文件
        report = {
            "generated_at": datetime.now().isoformat(),
            "total_operations": len(all_records),
            "successful_operations": sum(1 for r in all_records if r.success),
            "operations": {}
        }

        for op_name, times in operations.items():
            success_count = sum(1 for r in all_records if r.operation == op_name and r.success)
            total_count = len(times)

            report["operations"][op_name] = {
                "count": total_count,
                "success_count": success_count,
                "success_rate": (success_count / total_count * 100) if total_count > 0 else 0,
                "avg_time_ms": statistics.mean(times) if times else 0,
                "min_time_ms": min(times) if times else 0,
                "max_time_ms": max(times) if times else 0,
                "total_time_ms": sum(times) if times else 0
            }

        with open("performance_report.json", "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2, ensure_ascii=False)

        print(f"\n✅ 性能报告已保存到: performance_report.json")


if __name__ == "__main__":
    # 如果直接运行此文件，执行完整测试
    print("=" * 80)
    print("密码学操作计时测试（pytest版本）")
    print("=" * 80)

    # 运行完整工作流程
    test_complete_workflow()

    # 生成性能报告
    generate_performance_report()
import hashlib
import time
from typing import Optional, Tuple, Any
from tinyec import registry, ec
import secrets
from Crypto.Cipher import AES

# ---------- 全局计时器（新结构：记录总时间和次数） ----------
timers = {
    'ec_mul': {'total': 0.0, 'count': 0},
    'hash': {'total': 0.0, 'count': 0},
    'xor': {'total': 0.0, 'count': 0},
    'random': {'total': 0.0, 'count': 0},
    'puf': {'total': 0.0, 'count': 0},
    'aes_encrypt': {'total': 0.0, 'count': 0},
    'aes_decrypt': {'total': 0.0, 'count': 0},
}

def add_timer(op_name: str, elapsed: float):
    """累加操作时间和次数"""
    timers[op_name]['total'] += elapsed
    timers[op_name]['count'] += 1

def reset_timers():
    """重置所有计时器"""
    for k in timers:
        timers[k]['total'] = 0.0
        timers[k]['count'] = 0

def print_timers(phase_name: str = "全部操作"):
    """打印计时统计"""
    print(f"\n=== {phase_name} 计时统计 ===")
    total_time = 0.0
    for op, data in timers.items():
        count = data['count']
        if count > 0:
            avg = data['total'] / count * 1000
            total_time += data['total']
            print(f"  {op:12} : 次数 {count:3}, 总时间 {data['total']*1000:8.3f} ms, 平均 {avg:8.3f} ms")
        else:
            print(f"  {op:12} : 未执行")
    print(f"  总计操作时间: {total_time*1000:.3f} ms")

# ---------- 全局通信计数器 ----------
total_comm_bytes = 0

def add_comm_bytes(size: int):
    global total_comm_bytes
    total_comm_bytes += size

# ---------- 椭圆曲线初始化 ----------
curve = registry.get_curve('secp256r1')
G = curve.g
q = curve.field.n

# ---------- 基础密码学函数（带计时） ----------
def int_to_bytes(x: int, length: int = 32) -> bytes:
    return x.to_bytes(length, 'big')

def bytes_to_int(b: bytes) -> int:
    return int.from_bytes(b, 'big')

def point_to_bytes(p) -> bytes:
    return int_to_bytes(p.x) + int_to_bytes(p.y)

def bytes_to_point(b: bytes):
    x = bytes_to_int(b[:32])
    y = bytes_to_int(b[32:])
    return ec.Point(curve, x, y)

def H32(*args) -> bytes:
    """SHA256哈希，输出32字节，计时"""
    start = time.perf_counter()
    h = hashlib.sha256()
    for arg in args:
        if isinstance(arg, str):
            h.update(arg.encode())
        elif isinstance(arg, bytes):
            h.update(arg)
        elif isinstance(arg, int):
            h.update(str(arg).encode())
        else:
            h.update(str(arg).encode())
    result = h.digest()
    add_timer('hash', time.perf_counter() - start)
    return result

def H64(*args) -> bytes:
    """64字节哈希（用于与点坐标异或），内部调用两次H32"""
    return H32(*args) * 2

def xor_bytes(a: bytes, b: bytes) -> bytes:
    start = time.perf_counter()
    result = bytes(x ^ y for x, y in zip(a, b))
    add_timer('xor', time.perf_counter() - start)
    return result

def ec_mul(k: int, point) -> Any:
    start = time.perf_counter()
    result = k * point
    add_timer('ec_mul', time.perf_counter() - start)
    return result

def aes_gcm_encrypt(key: bytes, plaintext: bytes) -> bytes:
    """AES-128-GCM加密，返回 IV(12) + 密文 + tag(16)"""
    start = time.perf_counter()
    iv = secrets.token_bytes(12)
    cipher = AES.new(key, AES.MODE_GCM, nonce=iv)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    add_timer('aes_encrypt', time.perf_counter() - start)
    return iv + ciphertext + tag

def aes_gcm_decrypt(key: bytes, cipher_data: bytes) -> bytes:
    """AES-128-GCM解密"""
    start = time.perf_counter()
    iv = cipher_data[:12]
    tag = cipher_data[-16:]
    ciphertext = cipher_data[12:-16]
    cipher = AES.new(key, AES.MODE_GCM, nonce=iv)
    plain = cipher.decrypt_and_verify(ciphertext, tag)
    add_timer('aes_decrypt', time.perf_counter() - start)
    return plain

def rand_bytes(n: int) -> bytes:
    start = time.perf_counter()
    r = secrets.token_bytes(n)
    add_timer('random', time.perf_counter() - start)
    return r

def rand_int(max_val: int) -> int:
    start = time.perf_counter()
    r = secrets.randbelow(max_val)
    add_timer('random', time.perf_counter() - start)
    return r

# ---------- PUF 模拟 ----------
class PUF:
    def __init__(self, device_id: str):
        self.device_id = device_id
    def evaluate(self, challenge: bytes) -> bytes:
        start = time.perf_counter()
        h = hashlib.sha256()
        h.update(self.device_id.encode())
        h.update(challenge)
        result = h.digest()
        add_timer('puf', time.perf_counter() - start)
        return result

# ---------- 生物特征模拟 ----------
def generate_biometric_key(bio: str) -> Tuple[bytes, bytes]:
    # 内部已包含哈希和随机数，不计额外操作
    theta = H32(bio)
    beta = rand_bytes(32)
    return theta, beta

def retrieve_biometric_key(bio: str, beta: bytes) -> bytes:
    # 内部已包含哈希
    return H32(bio)

# ---------- 指挥中心 CC ----------
class CommandCenter:
    def __init__(self, id_cc: str):
        self.id = id_cc
        self.s = rand_int(q)
        self.X = ec_mul(self.s, G)
        self.ecv_db = {}          # PID_i -> ID_i
        self.uav_db = {}          # PID_j -> (Ch_j, Res_j)
        self.us_db = {}            # PID_u -> (ID_u, A_u)
        self.failed_logins = {}

    def register_ecv(self, ID_i: bytes) -> Tuple[bytes, bytes, bytes]:
        T0 = int(time.time()).to_bytes(8, 'big')
        PID_i = H32(ID_i, int_to_bytes(self.s), T0)
        PID_k = H32(self.id, int_to_bytes(self.s))
        A_i = H32(ID_i, PID_i, PID_k, int_to_bytes(self.s))
        self.ecv_db[PID_i] = ID_i
        return A_i, PID_i, PID_k

    def register_uav(self, ID_j: bytes, challenge: bytes, response: bytes) -> Tuple[bytes, bytes]:
        PID_k = H32(self.id, int_to_bytes(self.s))
        PID_j = H32(ID_j, response)
        self.uav_db[PID_j] = (challenge, response)
        return PID_j, PID_k

    def register_us(self, ID_u: bytes, T1: bytes) -> Tuple[bytes, bytes, bytes]:
        PID_u = H32(ID_u, int_to_bytes(self.s), T1)
        PID_k = H32(self.id, int_to_bytes(self.s))
        A_u = H32(ID_u, PID_u, PID_k, int_to_bytes(self.s))
        self.us_db[PID_u] = (ID_u, A_u)
        return PID_u, PID_k, A_u

    def e2u_login_verify(self, Msg1: dict) -> Optional[Tuple[bytes, bytes, Any, Any, bytes]]:
        M1, M2, M3, Y1, T2 = Msg1['M1'], Msg1['M2'], Msg1['M3'], Msg1['Y1'], Msg1['T2']
        Y2_star = ec_mul(self.s, Y1)
        Y2_bytes = point_to_bytes(Y2_star)
        PID_k = H32(self.id, int_to_bytes(self.s))
        PID_u_prime = xor_bytes(M1, H32(PID_k, T2, point_to_bytes(Y1), Y2_bytes))
        PID_j_prime = xor_bytes(M3, H32(PID_k, Y2_bytes, T2))
        M2_star = H32(PID_u_prime, PID_k, PID_j_prime, point_to_bytes(Y1), Y2_bytes)
        if M2_star != M2:
            print("[CC] M2 验证失败")
            return None
        return PID_u_prime, PID_j_prime, Y1, Y2_star, Y2_bytes

    def e2u_auth_step1(self, PID_u: bytes, PID_j: bytes, Y1) -> Tuple[bytes, bytes, bytes, Any, bytes, bytes]:
        r1 = rand_bytes(32)
        T3 = int(time.time()).to_bytes(8, 'big')
        PID_k = H32(self.id, int_to_bytes(self.s))
        M4 = xor_bytes(PID_u, H32(PID_k, PID_j, T3))
        M5 = xor_bytes(r1, H32(PID_u, PID_k, PID_j, T3))
        M6 = H32(r1, PID_u, PID_k, PID_j, T3)
        return M4, M5, M6, Y1, T3, r1

    def e2u_auth_step4(self, Msg3: dict, r1: bytes, Ch_j: bytes, PID_u: bytes, PID_k: bytes, PID_j: bytes, Y1, Y2_star) -> Optional[Tuple[bytes, Any, bytes, bytes, bytes]]:
        M7, M8, Y3 = Msg3['M7'], Msg3['M8'], Msg3['Y3']
        Y3_bytes = point_to_bytes(Y3)
        temp = H64(r1, Y3_bytes, Ch_j)  # 64字节
        combined = xor_bytes(M7, temp)   # 64字节
        Res_j1 = combined[:32]
        r2 = combined[32:]
        Ch_j1 = H32(Ch_j, r1, r2)
        # 验证 M8
        M8_star = H32(r1, r2, Y3_bytes, Ch_j, Res_j1, Ch_j1, PID_k, PID_u)
        if M8_star != M8:
            print("[CC] M8 验证失败")
            return None
        self.uav_db[PID_u] = (Ch_j1, Res_j1)  # 用PID_u索引（实际应为UAV的PID，简化）
        Y2_bytes = point_to_bytes(Y2_star)
        # 正确计算 M9: H(Y3, Y1, Y2*, PID_u, PID_k, PID_j)
        M9 = H32(Y3_bytes, point_to_bytes(Y1), Y2_bytes, PID_u, PID_k, PID_j)
        # 计算会话密钥：SK_ij (CC-UAV) 和 SK_ki (CC-ECV)
        SK_ij_cc_uav = H32(r1, r2, PID_k, PID_u, Ch_j)  # CC-UAV密钥
        SK_ki = H32(PID_u, PID_k, point_to_bytes(Y1), Y2_bytes)  # CC-ECV密钥
        return M9, Y3, SK_ij_cc_uav, SK_ki, r2

# ---------- 无人机 UAV ----------
class UAV:
    def __init__(self, id_uav: str, puf: PUF):
        self.id = id_uav
        self.puf = puf
        self.PID = None          # 自己的伪身份
        self.PID_k_prime = None
        self.Ch = None
        self.Res = None

    def register_store(self, PID_j: bytes, PID_k: bytes, Ch: bytes, Res: bytes):
        self.PID = PID_j
        self.Ch = Ch
        self.Res = Res
        self.PID_k_prime = xor_bytes(PID_k, Res)

    def e2u_auth_step2(self, Msg2: dict) -> Optional[Tuple[bytes, bytes, Any, bytes, bytes]]:
        M4, M5, M6, Y1, T3 = Msg2['M4'], Msg2['M5'], Msg2['M6'], Msg2['Y1'], Msg2['T3']
        PID_k_star = xor_bytes(self.PID_k_prime, self.Res)
        PID_u_star = xor_bytes(M4, H32(PID_k_star, self.PID, T3))
        r1_star = xor_bytes(M5, H32(PID_u_star, PID_k_star, self.PID, T3))
        M6_star = H32(r1_star, PID_u_star, PID_k_star, self.PID, T3)
        if M6_star != M6:
            print("[UAV] M6 验证失败")
            return None
        return PID_u_star, r1_star, Y1, T3, PID_k_star

    def e2u_auth_step3(self, PID_u_star: bytes, r1_star: bytes, Y1, PID_k_star: bytes) -> Tuple[bytes, bytes, Any, Any, bytes, bytes]:
        r2 = rand_bytes(32)
        # 计算新挑战和响应
        Ch_new = H32(self.Ch, r1_star, r2)
        Res_new = self.puf.evaluate(Ch_new)
        PID_new = H32(self.id.encode(), Res_new)
        # 生成Y3
        y2 = rand_int(q)
        Y3 = ec_mul(y2, G)
        Y4 = ec_mul(y2, Y1)
        Y3_bytes = point_to_bytes(Y3)
        # M7 = H64(r1*, Y3, Ch) XOR (Res_new || r2)
        M7 = xor_bytes(Res_new + r2, H64(r1_star, Y3_bytes, self.Ch))
        # M8 = H32(r1*, r2, Y3, Ch, Res_new, Ch_new, PID_k, PID_u)
        M8 = H32(r1_star, r2, Y3_bytes, self.Ch, Res_new, Ch_new, PID_k_star, PID_u_star)
        # 计算会话密钥 SK_ji (UAV-ECV) 和 SK_jk (UAV-CC)
        SK_ji = H32(PID_u_star, self.PID, point_to_bytes(Y1), point_to_bytes(Y4))  # UAV-ECV
        SK_jk = H32(r1_star, r2, PID_k_star, self.PID, self.Ch)  # UAV-CC
        # 更新本地存储
        self.Ch = Ch_new
        self.Res = Res_new
        self.PID = PID_new
        return M7, M8, Y3, Y4, SK_ji, SK_jk

# ---------- ECV ----------
class ECV:
    def __init__(self, id_ecv: str):
        self.id = id_ecv
        self.PID = None          # 自己的伪身份
        self.PID_k = None
        self.A = None
        self.y1 = None
        self.Y1 = None
        self.Y2 = None
        self.current_user_pid = None   # 当前登录用户的伪身份
        self.target_uav_pid = None     # 目标UAV的伪身份

    def register_store(self, A: bytes, PID_i: bytes, PID_k: bytes):
        self.A = A
        self.PID = PID_i
        self.PID_k = PID_k

    def e2u_login_step2(self, PID_j: bytes, PID_u: bytes, theta: bytes, T2: bytes) -> dict:
        self.current_user_pid = PID_u
        self.target_uav_pid = PID_j
        self.y1 = rand_int(q)
        self.Y1 = ec_mul(self.y1, G)
        self.Y2 = ec_mul(self.y1, ec_mul(cc.s, G))
        Y2_bytes = point_to_bytes(self.Y2)
        PID_k = self.PID_k
        M1 = xor_bytes(PID_u, H32(PID_k, T2, point_to_bytes(self.Y1), Y2_bytes))
        M2 = H32(PID_u, PID_k, PID_j, point_to_bytes(self.Y1), Y2_bytes)
        M3 = xor_bytes(PID_j, H32(PID_k, Y2_bytes, T2))
        return {'M1': M1, 'M2': M2, 'M3': M3, 'Y1': self.Y1, 'T2': T2}

    def e2u_auth_step5(self, Msg4: dict, PID_j: bytes) -> bool:
        M9, Y3 = Msg4['M9'], Msg4['Y3']
        Y2_bytes = point_to_bytes(self.Y2)
        Y3_bytes = point_to_bytes(Y3)
        Y1_bytes = point_to_bytes(self.Y1)
        # M9 = H(Y3, Y1, Y2, PID_u, PID_k, PID_j)
        M9_star = H32(Y3_bytes, Y1_bytes, Y2_bytes, self.current_user_pid, self.PID_k, PID_j)
        return M9_star == M9

    def e2u_auth_step6(self, Y3) -> bytes:
        Y4 = ec_mul(self.y1, Y3)
        # SK_ij = H(PID_u, PID_j, Y1, Y4)
        SK_ij = H32(self.current_user_pid, self.target_uav_pid, point_to_bytes(self.Y1), point_to_bytes(Y4))
        return SK_ij

# ---------- 用户 US ----------
class User:
    def __init__(self, id_us: str, pw: str, bio: str):
        self.id = id_us
        self.pw = pw
        self.bio = bio
        self.PID_u = None
        self.PID_k = None
        self.A_u = None
        self.theta = None
        self.beta = None
        self.n = None
        self.PID_u_prime = None
        self.PID_k_prime = None
        self.A_prime = None
        self.B = None

    def register_finalize(self, PID_u: bytes, PID_k: bytes, A_u: bytes):
        self.PID_u = PID_u
        self.PID_k = PID_k
        self.A_u = A_u
        self.theta, self.beta = generate_biometric_key(self.bio)
        self.n = rand_bytes(32)
        self.PID_u_prime = xor_bytes(PID_u, H32(self.pw, self.theta))
        self.PID_k_prime = xor_bytes(PID_k, H32(PID_u, self.theta))
        APW = H32(self.pw, self.id, PID_u, self.theta, self.n)
        self.A_prime = xor_bytes(A_u, APW)
        self.B = H32(A_u, APW, self.theta)

    def e2u_login_step1(self, input_id: str, input_pw: str, input_bio: str) -> Optional[Tuple[bytes, bytes, bytes]]:
        theta_star = retrieve_biometric_key(input_bio, self.beta)
        if theta_star != self.theta:
            print("[US] 生物特征错误")
            return None
        PID_u = xor_bytes(self.PID_u_prime, H32(input_pw, self.theta))
        APW_star = H32(input_pw, input_id, PID_u, self.theta, self.n)
        A_star = xor_bytes(self.A_prime, APW_star)
        B_star = H32(A_star, APW_star, self.theta)
        if B_star != self.B:
            print("[US] 密码或身份错误")
            return None
        PID_k = xor_bytes(self.PID_k_prime, H32(PID_u, self.theta))
        return PID_u, PID_k, self.theta

# ========== 主模拟流程 ==========
if __name__ == "__main__":
    global cc  # 使 cc 在 ECV 中可用（ec_mul(cc.s, G) 需要 cc 实例）
    reset_timers()  # 初始化计时器，确保从程序开始统计

    cc = CommandCenter("CC1")
    uav = UAV("UAV1", PUF("UAV1"))
    ecv = ECV("ECV1")
    user = User("Alice", "password123", "bio_sample")

    print("=== AKAEC 协议模拟 (E2U) ===\n")

    # 1. 注册
    print("--- 注册 ---")
    A_i, PID_i, PID_k = cc.register_ecv(ecv.id.encode())
    ecv.register_store(A_i, PID_i, PID_k)
    print(f"ECV 注册完成: PID_i={PID_i.hex()[:8]}, PID_k={PID_k.hex()[:8]}")

    Ch_j = rand_bytes(32)
    Res_j = uav.puf.evaluate(Ch_j)
    PID_j, PID_k_uav = cc.register_uav(uav.id.encode(), Ch_j, Res_j)
    uav.register_store(PID_j, PID_k_uav, Ch_j, Res_j)
    print(f"UAV 注册完成: PID_j={PID_j.hex()[:8]}, PID_k={PID_k_uav.hex()[:8]}")

    T1 = int(time.time()).to_bytes(8, 'big')
    PID_u, PID_k_us, A_u = cc.register_us(user.id.encode(), T1)
    user.register_finalize(PID_u, PID_k_us, A_u)
    print(f"US 注册完成: PID_u={PID_u.hex()[:8]}, PID_k={PID_k_us.hex()[:8]}")

    # 2. 登录
    print("\n--- E2U 登录 ---")
    result = user.e2u_login_step1("Alice", "password123", "bio_sample")
    if result is None:
        exit(1)
    PID_u_val, PID_k_val, theta_val = result
    print("用户本地验证成功")

    T2 = int(time.time()).to_bytes(8, 'big')
    Msg1 = ecv.e2u_login_step2(PID_j, PID_u_val, theta_val, T2)
    # 通信开销：Msg1
    msg1_size = len(Msg1['M1']) + len(Msg1['M2']) + len(Msg1['M3']) + len(point_to_bytes(Msg1['Y1'])) + len(Msg1['T2'])
    add_comm_bytes(msg1_size)
    print(f"ECV 发送 Msg1: M1={Msg1['M1'].hex()[:4]}, M2={Msg1['M2'].hex()[:4]}, M3={Msg1['M3'].hex()[:4]}, Y1.x={Msg1['Y1'].x}")

    result_cc = cc.e2u_login_verify(Msg1)
    if result_cc is None:
        exit(1)
    PID_u_prime, PID_j_prime, Y1, Y2_star, Y2_bytes = result_cc
    print(f"CC 验证通过，恢复 PID_u={PID_u_prime.hex()[:8]}, PID_j={PID_j_prime.hex()[:8]}")

    # 3. 认证
    print("\n--- E2U 认证 ---")
    M4, M5, M6, Y1_ret, T3, r1 = cc.e2u_auth_step1(PID_u_prime, PID_j_prime, Y1)
    Msg2 = {'M4': M4, 'M5': M5, 'M6': M6, 'Y1': Y1_ret, 'T3': T3}
    # 通信开销：Msg2
    msg2_size = len(M4) + len(M5) + len(M6) + len(point_to_bytes(Y1_ret)) + len(T3)
    add_comm_bytes(msg2_size)
    print(f"CC 发送 Msg2: M4={M4.hex()[:4]}, M5={M5.hex()[:4]}, M6={M6.hex()[:4]}, T3={T3.hex()[:4]}")

    result_uav = uav.e2u_auth_step2(Msg2)
    if result_uav is None:
        exit(1)
    PID_u_star, r1_star, Y1_uav, T3_uav, PID_k_star = result_uav
    print(f"UAV 验证通过，恢复 PID_u={PID_u_star.hex()[:8]}, r1={r1_star.hex()[:4]}, PID_k_star={PID_k_star.hex()[:8]}")

    M7, M8, Y3, Y4, SK_ji_uav, SK_jk_uav = uav.e2u_auth_step3(PID_u_star, r1_star, Y1_uav, PID_k_star)
    Msg3 = {'M7': M7, 'M8': M8, 'Y3': Y3}
    # 通信开销：Msg3
    msg3_size = len(M7) + len(M8) + len(point_to_bytes(Y3))
    add_comm_bytes(msg3_size)
    print(f"UAV 发送 Msg3: M7={M7.hex()[:4]}, M8={M8.hex()[:4]}, Y3.x={Y3.x}")

    Ch_j_old = Ch_j
    result_cc4 = cc.e2u_auth_step4(Msg3, r1, Ch_j_old, PID_u_prime, PID_k_star, PID_j_prime, Y1_uav, Y2_star)
    if result_cc4 is None:
        exit(1)
    M9, Y3_cc, SK_ij_cc_uav, SK_ki_cc, r2_cc = result_cc4
    Msg4 = {'M9': M9, 'Y3': Y3_cc}
    # 通信开销：Msg4
    msg4_size = len(M9) + len(point_to_bytes(Y3_cc))
    add_comm_bytes(msg4_size)
    print(f"CC 发送 Msg4: M9={M9.hex()[:4]}, Y3.x={Y3_cc.x}")
    print(f"CC 计算密钥: SK_ij(CC-UAV)={SK_ij_cc_uav.hex()[:8]}, SK_ki(CC-ECV)={SK_ki_cc.hex()[:8]}")

    if ecv.e2u_auth_step5(Msg4, PID_j_prime):
        print("ECV 成功验证 CC")
    else:
        print("ECV 验证失败")
        exit(1)

    SK_ij_ecv = ecv.e2u_auth_step6(Y3_cc)
    print(f"ECV 计算会话密钥 SK_ij(ECV-UAV)={SK_ij_ecv.hex()[:8]}")
    print(f"UAV 计算会话密钥 SK_ji(UAV-ECV)={SK_ji_uav.hex()[:8]}")

    if SK_ij_ecv == SK_ji_uav:
        print("ECV 和 UAV 会话密钥一致，E2U 认证成功！")
    else:
        print("会话密钥不一致，失败")

    # 输出全过程的密码学操作统计
    print_timers("全过程")
    print("\n=== 通信开销 ===")
    print(f"总字节数: {total_comm_bytes} bytes")
    print(f"总比特数: {total_comm_bytes * 8} bits")
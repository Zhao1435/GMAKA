import hashlib
import time
import secrets
from typing import Optional, Tuple, Any
from tinyec import registry, ec
from Crypto.Cipher import AES

# ========== 统一密码学工具 ==========
curve = registry.get_curve('secp256r1')
G = curve.g
ORDER = curve.field.n

# 计时器
timers = {
    'ec_mul': {'total': 0.0, 'count': 0},
    'hash': {'total': 0.0, 'count': 0},
    'xor': {'total': 0.0, 'count': 0},
    'random': {'total': 0.0, 'count': 0},
    'aes_encrypt': {'total': 0.0, 'count': 0},
    'aes_decrypt': {'total': 0.0, 'count': 0},
}

def add_timer(op_name: str, elapsed: float):
    timers[op_name]['total'] += elapsed
    timers[op_name]['count'] += 1

def reset_timers():
    for k in timers:
        timers[k]['total'] = 0.0
        timers[k]['count'] = 0

def print_timers(phase_name: str = "全部操作"):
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

def h_hash(*args) -> bytes:
    start = time.perf_counter()
    h = hashlib.sha256()
    for arg in args:
        if isinstance(arg, str):
            h.update(arg.encode())
        elif isinstance(arg, bytes):
            h.update(arg)
        elif isinstance(arg, int):
            h.update(int_to_bytes(arg))
        else:
            h.update(str(arg).encode())
    result = h.digest()
    add_timer('hash', time.perf_counter() - start)
    return result

def xor_bytes(a: bytes, b: bytes) -> bytes:
    start = time.perf_counter()
    res = bytes(x ^ y for x, y in zip(a, b))
    add_timer('xor', time.perf_counter() - start)
    return res

def ec_mul(k: int, point) -> any:
    start = time.perf_counter()
    res = k * point
    add_timer('ec_mul', time.perf_counter() - start)
    return res

def aes_gcm_encrypt(key: bytes, plaintext: bytes) -> bytes:
    start = time.perf_counter()
    iv = secrets.token_bytes(12)
    cipher = AES.new(key, AES.MODE_GCM, nonce=iv)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    add_timer('aes_encrypt', time.perf_counter() - start)
    return iv + ciphertext + tag

def aes_gcm_decrypt(key: bytes, cipher_data: bytes) -> bytes:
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

# ========== 通信计数器 ==========
total_comm_bytes = 0
def add_comm_bytes(size: int):
    global total_comm_bytes
    total_comm_bytes += size

# ========== 网关 GWN ==========
class GWN:
    def __init__(self, id_gwn: str):
        self.id = id_gwn
        self.sk_gwn = rand_int(ORDER)
        self.PK = ec_mul(self.sk_gwn, G)
        self.user_reg = {}
        self.device_reg = {}

    def user_register(self, ID_i: bytes, RID_i_prime: bytes) -> Tuple[bytes, bytes]:
        o_k = rand_bytes(32)
        r_k = rand_bytes(32)
        X_i0 = h_hash(ID_i, int_to_bytes(self.sk_gwn), o_k)
        X_i1 = xor_bytes(X_i0, RID_i_prime)
        plain = ID_i + r_k
        DID_i = aes_gcm_encrypt(int_to_bytes(self.sk_gwn)[:16], plain)
        self.user_reg[ID_i] = {'o_k': o_k}
        return X_i1, DID_i

    def device_register(self, SID_j: bytes) -> bytes:
        r_j = rand_bytes(32)
        z_j = h_hash(SID_j, int_to_bytes(self.sk_gwn), r_j)
        self.device_reg[SID_j] = {'r_j': r_j, 'z_j': z_j}
        return z_j

    def auth_step1(self, Msg1: dict) -> Optional[Tuple[bytes, Any, Any, bytes, bytes, bytes, bytes]]:
        M1, DID_i, T1 = Msg1['M1'], Msg1['DID_i'], Msg1['T1']
        plain = aes_gcm_decrypt(int_to_bytes(self.sk_gwn)[:16], DID_i)
        ID_i = plain[:32]
        r_k = plain[32:]
        if ID_i not in self.user_reg:
            print("[GWN] 未知用户")
            return None
        o_k = self.user_reg[ID_i]['o_k']
        X_i0 = h_hash(ID_i, int_to_bytes(self.sk_gwn), o_k)
        plain_m1 = aes_gcm_decrypt(X_i0[:16], M1)
        SID_j = plain_m1[:32]
        R_i_bytes = plain_m1[32:96]
        V2 = plain_m1[96:128]
        A_i_bytes = plain_m1[128:192]
        try:
            R_i = bytes_to_point(R_i_bytes)
            A_i = bytes_to_point(A_i_bytes)
        except Exception as e:
            print("[GWN] 点无效:", e)
            return None
        PK_bytes = point_to_bytes(self.PK)
        V2_calc = h_hash(ID_i, X_i0, point_to_bytes(A_i), PK_bytes, point_to_bytes(R_i), T1)
        if V2_calc != V2:
            print("[GWN] V2 验证失败")
            return None
        a_k = rand_bytes(32)
        T2 = int(time.time()).to_bytes(8, 'big')
        return SID_j, A_i, R_i, a_k, V2, T1, T2

    def auth_step1_cont(self, SID_j: bytes, A_i, R_i, a_k: bytes, V2: bytes, T1: bytes, T2: bytes) -> Optional[Tuple[bytes, bytes, bytes]]:
        if SID_j not in self.device_reg:
            print("[GWN] 未知设备")
            return None
        r_j = self.device_reg[SID_j]['r_j']
        z_j = self.device_reg[SID_j]['z_j']
        V3 = h_hash(SID_j, a_k, point_to_bytes(A_i), z_j, T2)
        plain_m2 = point_to_bytes(A_i) + point_to_bytes(R_i) + a_k
        M2 = aes_gcm_encrypt(z_j[:16], plain_m2)
        return M2, V3, T2

    def auth_step3(self, Msg3: dict, z_j: bytes, V2: bytes, R_i, ID_i: bytes, a_k: bytes) -> Optional[Tuple[bytes, bytes, bytes]]:
        M3, V4, T3 = Msg3['M3'], Msg3['V4'], Msg3['T3']
        plain_m3 = aes_gcm_decrypt(z_j[:16], M3)
        h_SK_T3 = plain_m3[:32]
        B_s_bytes = plain_m3[32:96]
        try:
            B_s = bytes_to_point(B_s_bytes)
        except Exception as e:
            print("[GWN] B_s点无效:", e)
            return None
        V4_calc = h_hash(h_SK_T3, z_j, point_to_bytes(B_s), T3)
        if V4_calc != V4:
            print("[GWN] V4 验证失败")
            return None
        r_k_new = rand_bytes(32)
        T4 = int(time.time()).to_bytes(8, 'big')
        plain_did = ID_i + r_k_new
        DID_i_new = aes_gcm_encrypt(int_to_bytes(self.sk_gwn)[:16], plain_did)
        xor_key = h_hash(V2, point_to_bytes(R_i), ID_i)
        plain_m4 = DID_i_new + point_to_bytes(B_s) + T3
        M4 = aes_gcm_encrypt(xor_key[:16], plain_m4)
        V5 = h_hash(h_SK_T3, T4, DID_i_new, V2)
        return M4, V5, T4

    def get_device_zj(self, SID_j: bytes) -> Optional[bytes]:
        if SID_j in self.device_reg:
            return self.device_reg[SID_j]['z_j']
        return None

# ========== 智能设备 ==========
class SmartDevice:
    def __init__(self, sid: str):
        self.SID = h_hash(sid)
        self.z_j = None
        self.b_s = None

    def register_store(self, z_j: bytes):
        self.z_j = z_j

    def auth_step2(self, Msg2: dict) -> Optional[Tuple[Any, Any, bytes, Any, bytes, bytes, bytes, bytes, bytes]]:
        M2, V3, T2 = Msg2['M2'], Msg2['V3'], Msg2['T2']
        plain = aes_gcm_decrypt(self.z_j[:16], M2)
        A_i_bytes = plain[:64]
        R_i_bytes = plain[64:128]
        a_k = plain[128:160]
        try:
            A_i = bytes_to_point(A_i_bytes)
            R_i = bytes_to_point(R_i_bytes)
        except Exception as e:
            print("[SD] 点无效:", e)
            return None
        V3_calc = h_hash(self.SID, a_k, point_to_bytes(A_i), self.z_j, T2)
        if V3_calc != V3:
            print("[SD] V3 验证失败")
            return None
        self.b_s = rand_bytes(32)
        T3 = int(time.time()).to_bytes(8, 'big')
        h_zs = h_hash(self.z_j, self.b_s, self.SID)
        h_zs_int = bytes_to_int(h_zs) % ORDER
        B_s = ec_mul(h_zs_int, G)
        P = A_i + R_i
        Q = ec_mul(h_zs_int, P)
        SK = h_hash(point_to_bytes(Q))
        h_SK_T3 = h_hash(SK, T3)
        plain_m3 = h_SK_T3 + point_to_bytes(B_s)
        M3 = aes_gcm_encrypt(self.z_j[:16], plain_m3)
        V4 = h_hash(h_SK_T3, self.z_j, point_to_bytes(B_s), T3)
        return A_i, R_i, a_k, B_s, SK, T3, h_SK_T3, M3, V4

# ========== 用户 ==========
class User:
    def __init__(self, uid: str, pw: str, bio: str):
        self.ID = h_hash(uid)
        self.PW = pw
        self.Bio = bio
        self.SC = {}
        self.a_i = None
        self.r_i = None
        self.z_i = None
        self.o_i = None
        self.current_R = None
        self.current_a_i = None
        self.current_RID_i = None
        self.current_X_i0 = None
        self.current_V2 = None
        self.current_R_i_point = None
        self.current_A_i_point = None
        self.current_T1 = None
        self.current_target_sid = None

    def register_step1(self, gwn: GWN) -> Tuple[bytes, Any]:
        self.a_i = rand_bytes(32)
        self.r_i = rand_bytes(32)
        self.z_i = rand_bytes(32)
        R = h_hash(self.Bio)  # 简化生物特征
        RID_i_prime = xor_bytes(h_hash(self.a_i, self.PW, R), self.z_i)
        h_idr = h_hash(self.ID, self.r_i)
        h_idr_int = bytes_to_int(h_idr) % ORDER
        R_i = ec_mul(h_idr_int, G)
        X_i1, DID_i = gwn.user_register(self.ID, RID_i_prime)
        self.SC['X_i1'] = X_i1
        self.SC['DID_i'] = DID_i
        RID_i = xor_bytes(RID_i_prime, self.z_i)
        X_i2 = xor_bytes(X_i1, self.z_i)
        B_i = xor_bytes(h_hash(self.ID, R), self.a_i)
        V1 = h_hash(self.ID, R, RID_i)
        UR_i = aes_gcm_encrypt(h_hash(self.PW, R)[:16], self.r_i + point_to_bytes(R_i))
        self.SC['X_i2'] = X_i2
        self.SC['B_i'] = B_i
        self.SC['V1'] = V1
        self.SC['UR_i'] = UR_i
        self.SC['PK'] = gwn.PK
        self.SC['R'] = R
        return RID_i_prime, R_i

    def login_step1(self, input_pw: str, input_bio: str) -> bool:
        R = h_hash(input_bio)
        if R != self.SC['R']:
            print("[User] 生物特征不匹配")
            return False
        a_i = xor_bytes(self.SC['B_i'], h_hash(self.ID, R))
        RID_i = h_hash(a_i, input_pw, R)
        V1_calc = h_hash(self.ID, R, RID_i)
        if V1_calc != self.SC['V1']:
            print("[User] V1 验证失败")
            return False
        self.current_R = R
        self.current_a_i = a_i
        self.current_RID_i = RID_i
        return True

    def login_step2(self, target_sid: bytes) -> dict:
        key = h_hash(self.PW, self.current_R)[:16]
        dec = aes_gcm_decrypt(key, self.SC['UR_i'])
        r_i = dec[:32]
        R_i_bytes = dec[32:96]
        try:
            R_i = bytes_to_point(R_i_bytes)
        except Exception as e:
            print("[User] R_i点无效:", e)
            return {}
        X_i0 = xor_bytes(self.SC['X_i2'], self.current_RID_i)
        self.o_i = rand_bytes(32)
        T1 = int(time.time()).to_bytes(8, 'big')
        h_pwro = h_hash(self.PW, r_i, self.o_i)
        h_pwro_int = bytes_to_int(h_pwro) % ORDER
        A_i = ec_mul(h_pwro_int, G)
        V2 = h_hash(self.ID, X_i0, point_to_bytes(A_i), point_to_bytes(self.SC['PK']), point_to_bytes(R_i), T1)
        plain_m1 = target_sid + point_to_bytes(R_i) + V2 + point_to_bytes(A_i)
        M1 = aes_gcm_encrypt(X_i0[:16], plain_m1)
        self.current_X_i0 = X_i0
        self.current_V2 = V2
        self.current_R_i_point = R_i
        self.current_A_i_point = A_i
        self.current_T1 = T1
        self.current_target_sid = target_sid
        return {'M1': M1, 'DID_i': self.SC['DID_i'], 'T1': T1}

    def auth_step4(self, Msg4: dict) -> Optional[bytes]:
        M4, V5, T4 = Msg4['M4'], Msg4['V5'], Msg4['T4']
        xor_key = h_hash(self.current_V2, point_to_bytes(self.current_R_i_point), self.ID)
        plain_m4 = aes_gcm_decrypt(xor_key[:16], M4)
        # 期望长度: DID_i_new (92) + B_s (64) + T3 (8) = 164
        expected_len = 92 + 64 + 8
        if len(plain_m4) != expected_len:
            print(f"[User] M4 解密长度错误: 期望 {expected_len}, 实际 {len(plain_m4)}")
            return None
        DID_i_new = plain_m4[:92]
        B_s_bytes = plain_m4[92:156]
        T3 = plain_m4[156:164]
        try:
            B_s = bytes_to_point(B_s_bytes)
        except Exception as e:
            print("[User] B_s点无效:", e)
            return None
        key_ur = h_hash(self.PW, self.current_R)[:16]
        dec_ur = aes_gcm_decrypt(key_ur, self.SC['UR_i'])
        r_i = dec_ur[:32]
        h1 = bytes_to_int(h_hash(self.PW, r_i, self.o_i)) % ORDER
        h2 = bytes_to_int(h_hash(self.ID, r_i)) % ORDER
        h_sum = (h1 + h2) % ORDER
        Q = ec_mul(h_sum, B_s)
        SK = h_hash(point_to_bytes(Q))
        h_SK_T3 = h_hash(SK, T3)
        V5_calc = h_hash(h_SK_T3, T4, DID_i_new, self.current_V2)
        if V5_calc != V5:
            print("[User] V5 验证失败")
            return None
        self.SC['DID_i'] = DID_i_new
        return SK

# ========== 主模拟 ==========
if __name__ == "__main__":
    gwn = GWN("GWN1")
    user = User("Alice", "pw123", "bio123")
    device = SmartDevice("Camera1")

    print("=== 注册阶段 ===")
    RID_i_prime, R_i = user.register_step1(gwn)
    print("用户注册完成")
    z_j = gwn.device_register(device.SID)
    device.register_store(z_j)
    print("智能设备注册完成")

    print("\n=== 登录阶段 ===")
    if not user.login_step1("pw123", "bio123"):
        exit(1)
    print("用户本地验证成功")
    Msg1 = user.login_step2(device.SID)
    comm_msg1 = len(Msg1['M1']) + len(Msg1['DID_i']) + len(Msg1['T1'])
    add_comm_bytes(comm_msg1)

    # 移除 reset_timers()，使计时器继续累积

    res = gwn.auth_step1(Msg1)
    if res is None:
        exit(1)
    SID_j, A_i, R_i, a_k, V2, T1, T2 = res
    res2 = gwn.auth_step1_cont(SID_j, A_i, R_i, a_k, V2, T1, T2)
    if res2 is None:
        exit(1)
    M2, V3, T2 = res2
    comm_msg2 = len(M2) + len(V3) + len(T2)
    add_comm_bytes(comm_msg2)

    res3 = device.auth_step2({'M2': M2, 'V3': V3, 'T2': T2})
    if res3 is None:
        exit(1)
    A_i, R_i, a_k, B_s, SK_dev, T3, h_SK_T3, M3, V4 = res3
    comm_msg3 = len(M3) + len(V4) + len(T3)
    add_comm_bytes(comm_msg3)

    z_j = gwn.get_device_zj(SID_j)
    if z_j is None:
        exit(1)
    ID_i = user.ID
    res4 = gwn.auth_step3({'M3': M3, 'V4': V4, 'T3': T3}, z_j, V2, R_i, ID_i, a_k)
    if res4 is None:
        exit(1)
    M4, V5, T4 = res4
    comm_msg4 = len(M4) + len(V5) + len(T4)
    add_comm_bytes(comm_msg4)

    SK_user = user.auth_step4({'M4': M4, 'V5': V5, 'T4': T4})
    if SK_user is None:
        print("用户验证失败")
    else:
        print(f"用户计算会话密钥: {SK_user.hex()[:8]}...")
        if SK_user == SK_dev:
            print("会话密钥一致，认证成功！")
        else:
            print("会话密钥不一致！")

    print("\n=== 通信开销 ===")
    print(f"总字节数: {total_comm_bytes} bytes")
    print(f"总比特数: {total_comm_bytes * 8} bits")
    print_timers("全过程")  # 输出全过程统计
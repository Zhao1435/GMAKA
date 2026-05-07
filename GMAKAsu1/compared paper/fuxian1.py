import hashlib
import sys
import time
import secrets
from typing import Optional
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

# ========== 服务器类 ==========
class Server:
    def __init__(self):
        print("\n--- 服务器初始化 ---")
        start = time.perf_counter()
        self.d = rand_int(ORDER)
        if self.d == 0: self.d = 1
        self.Q = ec_mul(self.d, G)
        self.c = rand_bytes(16)
        self.db = {}
        self.ctr_max = 5
        elapsed = (time.perf_counter() - start) * 1000
        print(f"[计时] 服务器密钥生成: {elapsed:.3f} ms")
        print("服务器初始化完成")

    def register_user(self, encrypted_data: bytes) -> bool:
        print("\n--- 服务器注册处理 ---")
        start_total = time.perf_counter()
        try:
            data = ecies_decrypt(self.d, encrypted_data)
            h = data[:32]
            Z = data[32:]
            if h in self.db:
                print("注册失败: h已存在")
                return False
            B = aes_gcm_encrypt(self.c, Z)
            self.db[h] = (B, 0)
            elapsed_total = (time.perf_counter() - start_total) * 1000
            print(f"[计时] 注册总耗时: {elapsed_total:.3f} ms")
            print("注册成功: 用户h =", h.hex()[:8])
            return True
        except Exception as e:
            print(f"注册异常: {e}")
            return False

    def authenticate_step1(self, pid: bytes, N_point):
        print("  [服务器] 认证步骤1开始")
        start = time.perf_counter()
        m = rand_int(ORDER)
        if m == 0: m = 1
        M_point = ec_mul(m, G)
        V_point = ec_mul(self.d, N_point)
        H_V = h_hash(int_to_bytes(V_point.x))
        h = xor_bytes(pid, H_V)
        record = self.db.get(h)
        if not record:
            print("认证第一步: 未找到用户h")
            return None
        B, ctr = record
        if ctr >= self.ctr_max:
            print("认证第一步: 超过最大尝试次数")
            return None
        A_S = h_hash(h, point_to_bytes(M_point), point_to_bytes(N_point), int_to_bytes(V_point.x))
        elapsed = (time.perf_counter() - start) * 1000
        print(f"  [计时] 服务器步骤1: {elapsed:.3f} ms")
        return M_point, A_S, h

    def authenticate_step3(self, h: bytes, A_MC: bytes, M_point, N_point, V_point) -> bool:
        print("  [服务器] 认证步骤3开始")
        start = time.perf_counter()
        record = self.db.get(h)
        if not record:
            print("认证第三步: 未找到用户h")
            return False
        B, ctr = record
        if ctr >= self.ctr_max:
            print("认证第三步: 超过最大尝试次数")
            return False
        try:
            Z = aes_gcm_decrypt(self.c, B)
        except Exception as e:
            print(f"解密Z失败: {e}")
            return False
        A_MC_star = h_hash(int_to_bytes(self.Q.x), point_to_bytes(M_point),
                           point_to_bytes(N_point), int_to_bytes(V_point.x), Z)
        if A_MC_star == A_MC:
            self.db[h] = (B, 0)
            elapsed = (time.perf_counter() - start) * 1000
            print(f"  [计时] 服务器步骤3: {elapsed:.3f} ms")
            return True
        else:
            self.db[h] = (B, ctr + 1)
            print("认证第三步: A_MC验证失败")
            return False

def ecies_encrypt(recipient_pub_key, plaintext: bytes) -> bytes:
    ephemeral_priv = rand_int(ORDER)
    if ephemeral_priv == 0: ephemeral_priv = 1
    ephemeral_pub = ec_mul(ephemeral_priv, G)
    shared_point = ec_mul(ephemeral_priv, recipient_pub_key)
    shared_secret = int_to_bytes(shared_point.x)
    aes_key = h_hash(shared_secret)[:16]
    encrypted = aes_gcm_encrypt(aes_key, plaintext)
    return point_to_bytes(ephemeral_pub) + encrypted

def ecies_decrypt(recipient_priv_key, cipher_data: bytes) -> bytes:
    pub_bytes = cipher_data[:64]
    ephemeral_pub = bytes_to_point(pub_bytes)
    shared_point = ec_mul(recipient_priv_key, ephemeral_pub)
    shared_secret = int_to_bytes(shared_point.x)
    aes_key = h_hash(shared_secret)[:16]
    cipher_body = cipher_data[64:]
    plaintext = aes_gcm_decrypt(aes_key, cipher_body)
    return plaintext

# ========== 移动客户端 ==========
class MobileClient:
    def __init__(self, server_Q, server_obj=None):
        self.server_Q = server_Q
        self.server = server_obj
        self.ID = None
        self.PW = None
        self.r = None

    def register(self, ID: str, PW: str) -> bytes:
        print("\n--- 客户端注册 ---")
        self.ID = ID
        self.PW = PW
        start = time.perf_counter()
        self.r = rand_bytes(32)
        Z = h_hash(PW.encode(), self.r)
        h = h_hash(ID.encode())
        plain = h + Z
        t1 = (time.perf_counter() - start) * 1000
        print(f"  [计时] 客户端预处理(哈希+随机): {t1:.3f} ms")
        print(f"[客户端] 注册: h = {h.hex()[:8]}, Z = {Z.hex()[:8]}")
        cipher = ecies_encrypt(self.server_Q, plain)
        return cipher

    def authenticate(self, ID: str, PW: str):
        print("\n--- 客户端认证开始 ---")
        total_start = time.perf_counter()
        if self.ID != ID or self.PW != PW:
            print("ID或密码错误")
            return None
        Z = h_hash(PW.encode(), self.r)
        h = h_hash(ID.encode())

        # 步骤1
        step1_start = time.perf_counter()
        nonce = rand_int(ORDER)
        if nonce == 0: nonce = 1
        N_point = ec_mul(nonce, G)
        R_point = ec_mul(nonce, self.server_Q)
        H_R = h_hash(int_to_bytes(R_point.x))
        pid = xor_bytes(h, H_R)
        step1_elapsed = (time.perf_counter() - step1_start) * 1000
        print(f"  [计时] 客户端步骤1(点乘N,R, XOR,哈希): {step1_elapsed:.3f} ms")

        print("[客户端] 发送 M1 = (PID, N)")
        msg1_size = len(pid) + len(point_to_bytes(N_point))
        add_comm_bytes(msg1_size)

        if self.server is None:
            print("错误：未设置服务器模拟对象")
            return None

        result = self.server.authenticate_step1(pid, N_point)
        if result is None:
            print("服务器第一步返回失败")
            return None
        M_point, A_S, h_from_server = result
        msg2_size = len(point_to_bytes(M_point)) + len(A_S)
        add_comm_bytes(msg2_size)

        if h_from_server != h:
            print("服务器返回的h不匹配")
            return None

        # 步骤4: 验证服务器
        step4_start = time.perf_counter()
        A_S_star = h_hash(h, point_to_bytes(M_point), point_to_bytes(N_point), int_to_bytes(R_point.x))
        if A_S_star != A_S:
            print("服务器验证失败")
            return None
        step4_elapsed = (time.perf_counter() - step4_start) * 1000
        print(f"  [计时] 客户端步骤4(验证A_S): {step4_elapsed:.3f} ms")
        print("[客户端] 服务器验证成功")

        # 步骤5: 计算A_MC
        step5_start = time.perf_counter()
        A_MC = h_hash(int_to_bytes(self.server_Q.x), point_to_bytes(M_point),
                      point_to_bytes(N_point), int_to_bytes(R_point.x), Z)
        step5_elapsed = (time.perf_counter() - step5_start) * 1000
        print(f"  [计时] 客户端步骤5(计算A_MC): {step5_elapsed:.3f} ms")
        print("[客户端] 发送 M3 = (A_MC)")
        msg3_size = len(A_MC)
        add_comm_bytes(msg3_size)

        # 步骤6: 服务器验证
        V_point = ec_mul(self.server.d, N_point)
        if not self.server.authenticate_step3(h, A_MC, M_point, N_point, V_point):
            print("客户端验证失败")
            return None
        print("[客户端] 客户端验证成功")

        # 会话密钥
        key_start = time.perf_counter()
        K_point = ec_mul(nonce, M_point)
        session_key = int_to_bytes(K_point.x)
        key_elapsed = (time.perf_counter() - key_start) * 1000
        print(f"  [计时] 客户端会话密钥计算: {key_elapsed:.3f} ms")

        total_elapsed = (time.perf_counter() - total_start) * 1000
        print(f"[计时] 客户端认证总耗时: {total_elapsed:.3f} ms")
        return session_key

# ========== 主测试 ==========
if __name__ == "__main__":
    server = Server()
    print("公钥 Q =", server.Q)

    client = MobileClient(server.Q, server_obj=server)

    ID = "alice"
    PW = "secure123"
    reg_msg = client.register(ID, PW)
    add_comm_bytes(len(reg_msg))
    success = server.register_user(reg_msg)
    if not success:
        print("注册失败，程序终止")
        sys.exit(1)

    # 认证阶段计时开始（重置计时器，仅统计认证阶段）
    session_key = client.authenticate(ID, PW)
    if session_key:
        print("认证成功，会话密钥:", session_key.hex())
    else:
        print("认证失败")

    print("\n=== 通信开销 ===")
    print(f"总字节数: {total_comm_bytes} bytes")
    print(f"总比特数: {total_comm_bytes * 8} bits")

    # 输出认证阶段密码学操作统计
    print_timers("认证阶段")
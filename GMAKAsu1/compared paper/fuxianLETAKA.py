import hashlib
import secrets
import time
from typing import Tuple, Optional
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
# ========== 自定义点类包装（为保持原接口）==========
class Point:
    def __init__(self, x: int, y: int):
        self.x = x
        self.y = y
    def __eq__(self, other):
        if other is None: return False
        return self.x == other.x and self.y == other.y
    def __repr__(self):
        return f"({hex(self.x)[:10]}, {hex(self.y)[:10]})"

def to_point(p):
    if p is None: return None
    return Point(p.x, p.y)

def from_point(p):
    if p is None: return None
    return ec.Point(curve, p.x, p.y)

# ========== 可信中心 TC ==========
class TC:
    def __init__(self):
        self.SK_TC = rand_int(ORDER)
        self.PK_TC = to_point(ec_mul(self.SK_TC, G))
        self.database = {}

    def hss_mme_register(self, encrypted_req: bytes) -> Tuple[bytes, bytes, bytes]:
        plain = decrypt_with_privkey(encrypted_req, self.SK_TC)
        id_bytes = plain[:8]
        id_int = bytes_to_int(id_bytes)
        vx = bytes_to_int(plain[8:40])
        vy = bytes_to_int(plain[40:72])
        V = Point(vx, vy)

        id_mod = id_int % ORDER
        k = rand_int(ORDER)
        PK = to_point(ec_mul(k, G) + from_point(V))  # 点加
        w = (id_mod * k - PK.x * self.SK_TC) % ORDER
        return int_to_bytes(PK.x), int_to_bytes(PK.y), int_to_bytes(w)

# ========== 辅助加解密 ==========
def encrypt_with_pubkey(message: bytes, pub_key: Point) -> bytes:
    ephem_priv = rand_int(ORDER)
    ephem_pub = ec_mul(ephem_priv, G)
    shared = ec_mul(ephem_priv, from_point(pub_key))
    if shared is None:
        raise ValueError("Invalid pub_key")
    key = h_hash(int_to_bytes(shared.x))[:16]
    ciphertext = aes_gcm_encrypt(key, message)
    return int_to_bytes(ephem_pub.x) + int_to_bytes(ephem_pub.y) + ciphertext

def decrypt_with_privkey(ciphertext: bytes, priv_key: int) -> bytes:
    x = bytes_to_int(ciphertext[:32])
    y = bytes_to_int(ciphertext[32:64])
    ephem_pub = Point(x, y)
    shared = ec_mul(priv_key, from_point(ephem_pub))
    key = h_hash(int_to_bytes(shared.x))[:16]
    return aes_gcm_decrypt(key, ciphertext[64:])

# ========== 主模拟 ==========
if __name__ == "__main__":
    # 1. TC初始化
    tc = TC()
    print("[TC] Initialized. PK_TC =", tc.PK_TC)

    # 2. HSS注册
    x_hss = rand_int(ORDER)
    id_hss = 0x1001
    V_hss = to_point(ec_mul(bytes_to_int(h_hash(id_hss, x_hss)) % ORDER, G))
    plain_hss = int_to_bytes(id_hss, 8) + int_to_bytes(V_hss.x) + int_to_bytes(V_hss.y)
    encrypted_hss = encrypt_with_pubkey(plain_hss, tc.PK_TC)
    add_comm_bytes(len(encrypted_hss))
    pk_x, pk_y, w_bytes = tc.hss_mme_register(encrypted_hss)
    add_comm_bytes(len(pk_x) + len(pk_y) + len(w_bytes))
    PK_hss = Point(bytes_to_int(pk_x), bytes_to_int(pk_y))
    w_hss = bytes_to_int(w_bytes)
    SK_hss = (w_hss + bytes_to_int(h_hash(id_hss, x_hss)) * id_hss) % ORDER
    left = ec_mul(SK_hss, G)
    right = ec_mul(id_hss, from_point(PK_hss)) + ec_mul((-PK_hss.x) % ORDER, from_point(tc.PK_TC))
    if left == right:
        print("[HSS] Registration successful. PK_HSS =", PK_hss)
    else:
        print("[HSS] Verification failed")
        exit(1)
    encrypted_confirm = encrypt_with_pubkey(w_bytes, PK_hss)
    add_comm_bytes(len(encrypted_confirm))
    tc.database[id_hss] = PK_hss

    # 3. MME注册
    x_mme = rand_int(ORDER)
    id_mme = 0x2001
    V_mme = to_point(ec_mul(bytes_to_int(h_hash(id_mme, x_mme)) % ORDER, G))
    plain_mme = int_to_bytes(id_mme, 8) + int_to_bytes(V_mme.x) + int_to_bytes(V_mme.y)
    encrypted_mme = encrypt_with_pubkey(plain_mme, tc.PK_TC)
    add_comm_bytes(len(encrypted_mme))
    pk_x, pk_y, w_bytes = tc.hss_mme_register(encrypted_mme)
    add_comm_bytes(len(pk_x) + len(pk_y) + len(w_bytes))
    PK_mme = Point(bytes_to_int(pk_x), bytes_to_int(pk_y))
    w_mme = bytes_to_int(w_bytes)
    SK_mme = (w_mme + bytes_to_int(h_hash(id_mme, x_mme)) * id_mme) % ORDER
    left = ec_mul(SK_mme, G)
    right = ec_mul(id_mme, from_point(PK_mme)) + ec_mul((-PK_mme.x) % ORDER, from_point(tc.PK_TC))
    if left == right:
        print("[MME] Registration successful. PK_MME =", PK_mme)
    else:
        print("[MME] Verification failed")
        exit(1)
    encrypted_confirm = encrypt_with_pubkey(w_bytes, PK_mme)
    add_comm_bytes(len(encrypted_confirm))
    tc.database[id_mme] = PK_mme

    # 4. UE注册
    x_ue = rand_int(ORDER)
    imsi = 0x1234567890
    sh_ue = bytes_to_int(h_hash(imsi, x_ue)) % ORDER
    V_ue = to_point(ec_mul(sh_ue, G))
    print(f"[UE] V_ue = {V_ue}")

    # UE构造M1
    M1_plain = int_to_bytes(imsi, 8) + int_to_bytes(V_ue.x) + int_to_bytes(V_ue.y)
    id_hss_target = id_hss
    id_tc = 0
    M1 = M1_plain + int_to_bytes(id_hss_target, 8) + int_to_bytes(id_tc, 8)
    add_comm_bytes(len(M1))

    # MME构造M2
    snid = 0x3001
    M2 = int_to_bytes(snid, 8) + int_to_bytes(PK_mme.x) + int_to_bytes(PK_mme.y) + M1_plain + int_to_bytes(id_hss_target, 8)
    add_comm_bytes(len(M2))

    # TC处理M2
    offset = 0
    snid_recv = bytes_to_int(M2[offset:offset+8]); offset+=8
    PK_mme_recv_x = bytes_to_int(M2[offset:offset+32]); offset+=32
    PK_mme_recv_y = bytes_to_int(M2[offset:offset+32]); offset+=32
    imsi_bytes = M2[offset:offset+8]; offset+=8
    V_ue_x = bytes_to_int(M2[offset:offset+32]); offset+=32
    V_ue_y = bytes_to_int(M2[offset:offset+32]); offset+=32
    id_hss_recv = bytes_to_int(M2[offset:offset+8])
    imsi_recv = bytes_to_int(imsi_bytes)
    V_ue_recv = Point(V_ue_x, V_ue_y)
    PK_mme_recv = Point(PK_mme_recv_x, PK_mme_recv_y)

    PK_hss_target = tc.database.get(id_hss_recv)
    if not PK_hss_target:
        print("[TC] Unknown HSS")
        exit(1)

    imsi_mod = imsi_recv % ORDER
    k_ue = rand_int(ORDER)
    PK_ue = to_point(ec_mul(k_ue, G) + from_point(V_ue_recv))
    w_ue = (imsi_mod * k_ue - PK_ue.x * tc.SK_TC) % ORDER

    # TC返回M3
    M3 = int_to_bytes(PK_ue.x) + int_to_bytes(PK_ue.y) + int_to_bytes(w_ue) + int_to_bytes(imsi_recv, 8) + int_to_bytes(snid_recv, 8) + int_to_bytes(PK_hss_target.x) + int_to_bytes(PK_hss_target.y)
    add_comm_bytes(len(M3))

    # MME接收M3并转发M4
    offset = 0
    PK_ue_x = bytes_to_int(M3[offset:offset+32]); offset+=32
    PK_ue_y = bytes_to_int(M3[offset:offset+32]); offset+=32
    w_ue = bytes_to_int(M3[offset:offset+32]); offset+=32
    imsi_recv2 = bytes_to_int(M3[offset:offset+8]); offset+=8
    snid_recv2 = bytes_to_int(M3[offset:offset+8]); offset+=8
    PK_hss_target_x = bytes_to_int(M3[offset:offset+32]); offset+=32
    PK_hss_target_y = bytes_to_int(M3[offset:offset+32])
    PK_hss_target = Point(PK_hss_target_x, PK_hss_target_y)

    M4 = int_to_bytes(PK_ue_x) + int_to_bytes(PK_ue_y) + int_to_bytes(w_ue) + int_to_bytes(PK_hss_target_x) + int_to_bytes(PK_hss_target_y)
    add_comm_bytes(len(M4))

    # UE处理M4
    pk_ue_x = bytes_to_int(M4[:32])
    pk_ue_y = bytes_to_int(M4[32:64])
    w_ue = bytes_to_int(M4[64:96])
    pk_hss_x = bytes_to_int(M4[96:128])
    pk_hss_y = bytes_to_int(M4[128:160])
    PK_ue = Point(pk_ue_x, pk_ue_y)
    PK_hss_target = Point(pk_hss_x, pk_hss_y)

    imsi_mod = imsi % ORDER
    SH_val = bytes_to_int(h_hash(imsi, x_ue)) % ORDER
    SK_ue = (w_ue + SH_val * imsi_mod) % ORDER
    left = ec_mul(SK_ue, G)
    term1 = ec_mul(imsi_mod, from_point(PK_ue))
    term2 = ec_mul((-PK_ue.x) % ORDER, from_point(tc.PK_TC))
    right = term1 + term2
    if left == right:
        print("[UE] Registration successful. PK_UE =", PK_ue)
    else:
        print("[UE] Verification failed")
        exit(1)

    auth_comm_bits = 0
    K_shared = 0xdeadbeef

    # Step1: UE发送接入请求
    R_U = rand_int(1 << 128)
    IDC = bytes_to_int(h_hash(K_shared, R_U))
    plain_access = int_to_bytes(imsi, 8) + int_to_bytes(R_U, 16) + int_to_bytes(IDC, 32) + int_to_bytes(PK_ue.x) + int_to_bytes(PK_ue.y)
    M1_access = plain_access + int_to_bytes(id_hss_target, 8) + int_to_bytes(PK_hss_target.x) + int_to_bytes(PK_hss_target.y)
    add_comm_bytes(len(M1_access))

    # Step2: MME构造M2
    RAND_M = rand_int(1 << 128)
    plain_mme2a = int_to_bytes(snid, 8) + int_to_bytes(PK_mme.x) + int_to_bytes(PK_mme.y) + int_to_bytes(RAND_M, 16)
    M2_access = plain_mme2a + plain_access
    add_comm_bytes(len(M2_access))

    # Step3: HSS处理
    offset = 0
    snid_recv = bytes_to_int(M2_access[offset:offset+8]); offset+=8
    PK_mme_recv_x = bytes_to_int(M2_access[offset:offset+32]); offset+=32
    PK_mme_recv_y = bytes_to_int(M2_access[offset:offset+32]); offset+=32
    RAND_M_recv = bytes_to_int(M2_access[offset:offset+16]); offset+=16
    imsi_recv = bytes_to_int(M2_access[offset:offset+8]); offset+=8
    R_U_recv = bytes_to_int(M2_access[offset:offset+16]); offset+=16
    IDC_recv = bytes_to_int(M2_access[offset:offset+32]); offset+=32
    PK_ue_recv_x = bytes_to_int(M2_access[offset:offset+32]); offset+=32
    PK_ue_recv_y = bytes_to_int(M2_access[offset:offset+32])
    PK_ue_recv = Point(PK_ue_recv_x, PK_ue_recv_y)

    if IDC_recv != bytes_to_int(h_hash(K_shared, R_U_recv)):
        print("[HSS] IDC verification failed")
        exit(1)

    RAND = rand_int(1 << 128)
    SQN = 1
    AK = bytes_to_int(h_hash(K_shared, RAND)) & 0xFFFFFFFF
    AMF = 0x8000
    MAC = bytes_to_int(h_hash(K_shared, RAND, SQN, AMF))
    AUTN = int_to_bytes(SQN ^ AK, 8) + int_to_bytes(AMF, 2) + int_to_bytes(MAC, 32)
    XRES = bytes_to_int(h_hash(K_shared, RAND))
    KASME = bytes_to_int(h_hash(K_shared, RAND, "KASME"))
    AV = int_to_bytes(RAND, 16) + AUTN + int_to_bytes(XRES, 32) + int_to_bytes(KASME, 32)
    plain_hss3 = AV + int_to_bytes(imsi_recv, 8) + int_to_bytes(PK_ue_recv.x) + int_to_bytes(PK_ue_recv.y) + int_to_bytes(RAND_M_recv, 16) + int_to_bytes(IDC_recv, 32)
    M3_access = plain_hss3
    add_comm_bytes(len(M3_access))

    # Step4: MME处理
    offset = 0
    RAND_av = bytes_to_int(M3_access[offset:offset+16]); offset+=16
    AUTN_av = M3_access[offset:offset+42]; offset+=42
    XRES_av = bytes_to_int(M3_access[offset:offset+32]); offset+=32
    KASME_av = bytes_to_int(M3_access[offset:offset+32]); offset+=32
    imsi_recv3 = bytes_to_int(M3_access[offset:offset+8]); offset+=8
    PK_ue_recv_x = bytes_to_int(M3_access[offset:offset+32]); offset+=32
    PK_ue_recv_y = bytes_to_int(M3_access[offset:offset+32]); offset+=32
    RAND_M_recv2 = bytes_to_int(M3_access[offset:offset+16]); offset+=16
    IDC_recv2 = bytes_to_int(M3_access[offset:offset+32])

    if RAND_M_recv2 != RAND_M:
        print("[MME] RAND_M mismatch")
        exit(1)

    S_TMSI = bytes_to_int(h_hash(imsi_recv3)) & 0xFFFFFFFFFFFFFFFF
    KSI_ASME = 1
    plain_mme4 = int_to_bytes(RAND_av, 16) + AUTN_av + int_to_bytes(S_TMSI, 8) + int_to_bytes(KSI_ASME, 1) + int_to_bytes(IDC_recv2, 32)
    M4_access = plain_mme4
    add_comm_bytes(len(M4_access))

    # Step5: UE处理
    offset = 0
    RAND_recv = bytes_to_int(M4_access[offset:offset+16]); offset+=16
    AUTN_recv = M4_access[offset:offset+42]; offset+=42
    S_TMSI_recv = bytes_to_int(M4_access[offset:offset+8]); offset+=8
    KSI_recv = M4_access[offset]; offset+=1
    IDC_recv4 = bytes_to_int(M4_access[offset:offset+32])

    if IDC_recv4 != bytes_to_int(h_hash(K_shared, R_U)):
        print("[UE] IDC mismatch")
        exit(1)

    SQN_AK = bytes_to_int(AUTN_recv[:8])
    AMF_recv = bytes_to_int(AUTN_recv[8:10])
    MAC_recv = bytes_to_int(AUTN_recv[10:])
    AK_calc = bytes_to_int(h_hash(K_shared, RAND_recv)) & 0xFFFFFFFF
    SQN_calc = SQN_AK ^ AK_calc
    MAC_calc = bytes_to_int(h_hash(K_shared, RAND_recv, SQN_calc, AMF_recv))
    if MAC_calc != MAC_recv:
        print("[UE] MAC verification failed")
        exit(1)

    RES = bytes_to_int(h_hash(K_shared, RAND_recv))
    M5_access = int_to_bytes(RES, 32)
    add_comm_bytes(len(M5_access))

    # Step6: MME验证RES
    if RES == XRES_av:
        print("[MME] Authentication successful. Session key established.")
    else:
        print("[MME] RES verification failed")
        exit(1)

    print("\n=== 通信开销 ===")
    print(f"总字节数: {total_comm_bytes} bytes")
    print(f"总比特数: {total_comm_bytes * 8} bits")
    print_timers("认证阶段")
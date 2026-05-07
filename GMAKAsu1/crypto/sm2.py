"""
SM2椭圆曲线密码算法 - 极致优化版（直接使用 gmpy2.mpz）
若未安装 gmpy2，自动回退到原生 Python 实现。
"""
import hashlib
import hmac
import secrets
import warnings
from typing import Tuple
from functools import lru_cache
from dataclasses import dataclass

from crypto.sm3 import SM3

# ---------- 尝试导入 gmpy2 ----------
try:
    import gmpy2
    HAS_GMPY2 = True
    # 将曲线参数转换为 gmpy2.mpz 类型（全局常量）
    p = gmpy2.mpz(0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFF)
    a = gmpy2.mpz(0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFC)
    b = gmpy2.mpz(0x28E9FA9E9D9F5E344D5A9E4BCF6509A7F39789F515AB8F92DDBCBD414D940E93)
    n = gmpy2.mpz(0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54123)
    Gx = gmpy2.mpz(0x32C4AE2C1F1981195F9904466A39C9948FE30BBFF2660BE1715A4589334C74C7)
    Gy = gmpy2.mpz(0xBC3736A2F4F6779C59BDCEE36B692153D0A9877CC62A474002DF32E52139F0A0)
except ImportError:
    HAS_GMPY2 = False
    warnings.warn("gmpy2 未安装，使用原生 Python 大整数运算（速度较慢）")
    p = 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFF
    a = 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFC
    b = 0x28E9FA9E9D9F5E344D5A9E4BCF6509A7F39789F515AB8F92DDBCBD414D940E93
    n = 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54123
    Gx = 0x32C4AE2C1F1981195F9904466A39C9948FE30BBFF2660BE1715A4589334C74C7
    Gy = 0xBC3736A2F4F6779C59BDCEE36B692153D0A9877CC62A474002DF32E52139F0A0


@dataclass
class ECPoint:
    """椭圆曲线点（坐标存储为 Python int，便于外部使用）"""
    x: int
    y: int
    is_infinity: bool = False

    def __str__(self):
        if self.is_infinity:
            return "Point(Infinity)"
        return f"Point(x={hex(self.x)[2:10]}..., y={hex(self.y)[2:10]}...)"

    def to_bytes(self, compressed: bool = True) -> bytes:
        if self.is_infinity:
            return b'\x00'
        x_bytes = self.x.to_bytes(32, 'big')
        y_bytes = self.y.to_bytes(32, 'big')
        if compressed:
            prefix = b'\x03' if (self.y & 1) else b'\x02'
            return prefix + x_bytes
        else:
            return b'\x04' + x_bytes + y_bytes

    @classmethod
    def from_bytes(cls, data: bytes) -> 'ECPoint':
        if len(data) == 1 and data[0] == 0x00:
            return cls(0, 0, is_infinity=True)
        if data[0] == 0x04:
            if len(data) != 65:
                raise ValueError("未压缩格式需要65字节")
            x = int.from_bytes(data[1:33], 'big')
            y = int.from_bytes(data[33:], 'big')
            return cls(x, y)
        elif data[0] in (0x02, 0x03):
            if len(data) != 33:
                raise ValueError("压缩格式需要33字节")
            x = int.from_bytes(data[1:], 'big')
            return cls(x, 0)  # 实际使用时需根据曲线方程计算 y，但这里简化
        else:
            raise ValueError("不支持的ECPoint格式")


class SM2:
    """SM2椭圆曲线密码算法 - 极致优化版"""

    # 曲线参数（直接使用 mpz 或 int）
    p = p
    a = a
    b = b
    n = n
    Gx = Gx
    Gy = Gy

    # 预计算表
    _precomputed_g = None
    _pubkey_cache = {}           # 用于窗口法乘法
    _precomputed_inv = {}        # 模逆缓存（仅原生 Python 用）

    # 签名缓存
    _pubkey_cache_by_priv = {}   # 私钥 -> 公钥
    _inv_cache_by_priv = {}      # 私钥 -> (1+d)^-1

    @classmethod
    def _init_precomputed_g(cls):
        if cls._precomputed_g is not None:
            return
        cls._precomputed_g = []
        G = ECPoint(cls.Gx, cls.Gy)
        current = G
        for i in range(256):
            cls._precomputed_g.append(current)
            current = cls._point_double(current)

    # ---------- 核心坐标运算（内联 mpz 操作） ----------
    @staticmethod
    def _jacobian_double(X, Y, Z, p):
        """雅可比坐标点加倍，直接操作 mpz/int，返回 (X3,Y3,Z3)"""
        if Y == 0 or Z == 0:
            return (0, 0, 0) if not HAS_GMPY2 else (gmpy2.mpz(0), gmpy2.mpz(0), gmpy2.mpz(0))
        Y2 = (Y * Y) % p
        X2 = (X * X) % p
        Z2 = (Z * Z) % p
        S = (4 * X * Y2) % p
        M = (3 * X2 + SM2.a * (Z2 * Z2)) % p
        X3 = (M * M - 2 * S) % p
        Y3 = (M * (S - X3) - 8 * (Y2 * Y2)) % p
        Z3 = (2 * Y * Z) % p
        return (X3, Y3, Z3)

    @staticmethod
    def _jacobian_add(X1, Y1, Z1, X2, Y2, Z2, p):
        """雅可比坐标点加法，直接操作 mpz/int"""
        if Z1 == 0:
            return (X2, Y2, Z2)
        if Z2 == 0:
            return (X1, Y1, Z1)

        Z1_2 = (Z1 * Z1) % p
        Z2_2 = (Z2 * Z2) % p
        U1 = (X1 * Z2_2) % p
        U2 = (X2 * Z1_2) % p
        S1 = (Y1 * Z2_2 * Z2) % p
        S2 = (Y2 * Z1_2 * Z1) % p

        if U1 == U2:
            if S1 != S2:
                return (0, 0, 0) if not HAS_GMPY2 else (gmpy2.mpz(0), gmpy2.mpz(0), gmpy2.mpz(0))
            return SM2._jacobian_double(X1, Y1, Z1, p)

        H = (U2 - U1) % p
        R = (S2 - S1) % p
        H2 = (H * H) % p
        H3 = (H2 * H) % p
        X3 = (R * R - H3 - 2 * U1 * H2) % p
        Y3 = (R * (U1 * H2 - X3) - S1 * H3) % p
        Z3 = (H * Z1 * Z2) % p
        return (X3, Y3, Z3)

    @classmethod
    def _affine_to_jacobian(cls, x, y):
        """返回三元组 (X,Y,Z)，均为 mpz 或 int"""
        if HAS_GMPY2:
            return (gmpy2.mpz(x), gmpy2.mpz(y), gmpy2.mpz(1))
        else:
            return (x, y, 1)

    @classmethod
    def _jacobian_to_affine(cls, X, Y, Z):
        """返回 ECPoint"""
        if Z == 0:
            return ECPoint(0, 0, is_infinity=True)
        # 模逆
        if HAS_GMPY2:
            Z_inv = int(gmpy2.invert(Z, cls.p))
        else:
            Z_inv = pow(Z, cls.p - 2, cls.p)
        Z_inv_2 = (Z_inv * Z_inv) % cls.p
        Z_inv_3 = (Z_inv_2 * Z_inv) % cls.p
        x_affine = (X * Z_inv_2) % cls.p
        y_affine = (Y * Z_inv_3) % cls.p
        return ECPoint(int(x_affine), int(y_affine))

    @classmethod
    def _point_double(cls, p: ECPoint) -> ECPoint:
        X, Y, Z = cls._affine_to_jacobian(p.x, p.y)
        X3, Y3, Z3 = cls._jacobian_double(X, Y, Z, cls.p)
        return cls._jacobian_to_affine(X3, Y3, Z3)

    @classmethod
    def _point_add(cls, p1: ECPoint, p2: ECPoint) -> ECPoint:
        X1, Y1, Z1 = cls._affine_to_jacobian(p1.x, p1.y)
        X2, Y2, Z2 = cls._affine_to_jacobian(p2.x, p2.y)
        X3, Y3, Z3 = cls._jacobian_add(X1, Y1, Z1, X2, Y2, Z2, cls.p)
        return cls._jacobian_to_affine(X3, Y3, Z3)

    # ---------- 标量乘法 ----------
    @classmethod
    def _scalar_mult_fixed_base(cls, k: int) -> ECPoint:
        """固定基点 G 的标量乘法（使用预计算表）"""
        cls._init_precomputed_g()
        # 将 k 转为 mpz 以支持快速位运算（但 int 也支持）
        if HAS_GMPY2:
            k_mpz = gmpy2.mpz(k)
        else:
            k_mpz = k
        # 结果雅可比坐标
        Xr = Yr = Zr = 0 if not HAS_GMPY2 else gmpy2.mpz(0)
        bit = 0
        while k_mpz:
            if k_mpz & 1:
                pre = cls._precomputed_g[bit]
                Xp, Yp, Zp = cls._affine_to_jacobian(pre.x, pre.y)
                if Zr == 0:
                    Xr, Yr, Zr = Xp, Yp, Zp
                else:
                    Xr, Yr, Zr = cls._jacobian_add(Xr, Yr, Zr, Xp, Yp, Zp, cls.p)
            k_mpz >>= 1
            bit += 1
        return cls._jacobian_to_affine(Xr, Yr, Zr)

    @classmethod
    def _scalar_mult_window(cls, k: int, p: ECPoint, window_size: int = 4) -> ECPoint:
        """窗口法标量乘法（窗口大小4，适合变基点）"""
        # 预计算表
        key = (p.x, p.y)
        if key not in cls._pubkey_cache:
            pre = [(0, 0, 0) for _ in range(1 << window_size)]
            # 0点
            pre[0] = (0, 0, 0) if not HAS_GMPY2 else (gmpy2.mpz(0), gmpy2.mpz(0), gmpy2.mpz(0))
            # 1P
            pre[1] = cls._affine_to_jacobian(p.x, p.y)
            # 2P,3P,...,15P
            for i in range(2, 1 << window_size):
                pre[i] = cls._jacobian_add(pre[i-1][0], pre[i-1][1], pre[i-1][2],
                                           pre[1][0], pre[1][1], pre[1][2], cls.p)
            cls._pubkey_cache[key] = pre
        pre = cls._pubkey_cache[key]

        if HAS_GMPY2:
            k_mpz = gmpy2.mpz(k)
        else:
            k_mpz = k

        Xr = Yr = Zr = 0 if not HAS_GMPY2 else gmpy2.mpz(0)
        mask = (1 << window_size) - 1
        num_bits = k_mpz.bit_length()
        num_windows = (num_bits + window_size - 1) // window_size

        for i in range(num_windows - 1, -1, -1):
            # 加倍 window_size 次
            for _ in range(window_size):
                if Zr != 0:
                    Xr, Yr, Zr = cls._jacobian_double(Xr, Yr, Zr, cls.p)
            window = (k_mpz >> (i * window_size)) & mask
            if window != 0:
                Xp, Yp, Zp = pre[window]
                if Zr == 0:
                    Xr, Yr, Zr = Xp, Yp, Zp
                else:
                    Xr, Yr, Zr = cls._jacobian_add(Xr, Yr, Zr, Xp, Yp, Zp, cls.p)
        return cls._jacobian_to_affine(Xr, Yr, Zr)

    # ---------- 模逆（使用 gmpy2 加速） ----------
    @classmethod
    def _mod_inv(cls, x: int, m: int) -> int:
        if HAS_GMPY2:
            # 直接返回 int
            return int(gmpy2.invert(x, m))
        else:
            # 缓存
            key = (x, m)
            if key not in cls._precomputed_inv:
                cls._precomputed_inv[key] = pow(x, m - 2, m)
            return cls._precomputed_inv[key]

    # ---------- 其他辅助 ----------
    @classmethod
    @lru_cache(maxsize=128)
    def _compute_z_cached(cls, user_id: bytes, pub_x: int, pub_y: int) -> bytes:
        entl = len(user_id) * 8
        entl_bytes = entl.to_bytes(2, 'big')
        return SM3.hash(
            entl_bytes + user_id +
            cls.a.to_bytes(32, 'big') +
            cls.b.to_bytes(32, 'big') +
            cls.Gx.to_bytes(32, 'big') +
            cls.Gy.to_bytes(32, 'big') +
            pub_x.to_bytes(32, 'big') +
            pub_y.to_bytes(32, 'big')
        )

    @classmethod
    def generate_keypair(cls) -> Tuple[int, ECPoint]:
        while True:
            private_key = secrets.randbelow(cls.n - 1) + 1
            if 1 <= private_key < cls.n:
                break
        public_key = cls._scalar_mult_fixed_base(private_key)
        return private_key, public_key

    @classmethod
    def _generate_deterministic_k(cls, private_key: int, e: int) -> int:
        key = private_key.to_bytes(32, 'big')
        msg = e.to_bytes(32, 'big') + b'deterministic_k'
        h = hmac.new(key, msg, hashlib.sha256)
        k = int.from_bytes(h.digest(), 'big') % (cls.n - 1)
        if k == 0:
            k = 1
        return k

    @classmethod
    def sign(cls, private_key: int, message: bytes,
             user_id: bytes = b'1234567812345678') -> bytes:
        # 缓存公钥
        if private_key in cls._pubkey_cache_by_priv:
            public_key = cls._pubkey_cache_by_priv[private_key]
        else:
            public_key = cls._scalar_mult_fixed_base(private_key)
            cls._pubkey_cache_by_priv[private_key] = public_key

        Z = cls._compute_z_cached(user_id, public_key.x, public_key.y)
        e_bytes = SM3.hash(Z + message)
        e = int.from_bytes(e_bytes, 'big')

        k = cls._generate_deterministic_k(private_key, e)
        R = cls._scalar_mult_fixed_base(k)
        r = (e + R.x) % cls.n
        if r == 0 or r + k == cls.n:
            return cls.sign(private_key, message, user_id)

        # 缓存 (1+d)^-1
        if private_key in cls._inv_cache_by_priv:
            d_plus_1_inv = cls._inv_cache_by_priv[private_key]
        else:
            d_plus_1 = (1 + private_key) % cls.n
            d_plus_1_inv = cls._mod_inv(d_plus_1, cls.n)
            cls._inv_cache_by_priv[private_key] = d_plus_1_inv

        s = (d_plus_1_inv * (k - r * private_key)) % cls.n
        if s == 0:
            return cls.sign(private_key, message, user_id)

        return r.to_bytes(32, 'big') + s.to_bytes(32, 'big')

    @classmethod
    def verify(cls, public_key: ECPoint, message: bytes, signature: bytes,
               user_id: bytes = b'1234567812345678') -> bool:
        if len(signature) != 64:
            return False
        r = int.from_bytes(signature[:32], 'big')
        s = int.from_bytes(signature[32:], 'big')
        if not (1 <= r < cls.n and 1 <= s < cls.n):
            return False

        Z = cls._compute_z_cached(user_id, public_key.x, public_key.y)
        e_bytes = SM3.hash(Z + message)
        e = int.from_bytes(e_bytes, 'big')

        t = (r + s) % cls.n
        if t == 0:
            return False

        sG = cls._scalar_mult_fixed_base(s)
        tP = cls._scalar_mult_window(t, public_key, window_size=4)

        # 点加法 sG + tP
        X1, Y1, Z1 = cls._affine_to_jacobian(sG.x, sG.y)
        X2, Y2, Z2 = cls._affine_to_jacobian(tP.x, tP.y)
        X3, Y3, Z3 = cls._jacobian_add(X1, Y1, Z1, X2, Y2, Z2, cls.p)
        point = cls._jacobian_to_affine(X3, Y3, Z3)

        R = (e + point.x) % cls.n
        return R == r

    @classmethod
    def scalar_mult(cls, k: int, p: ECPoint) -> ECPoint:
        if k == 0:
            return ECPoint(0, 0, is_infinity=True)
        return cls._scalar_mult_window(k, p)
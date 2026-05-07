"""
SM4分组密码算法 - 纯Python实现
参考标准：GB/T 32907-2016
"""
import struct
from typing import List


class SM4:
    """SM4分组密码算法 - 修正版本"""

    # S盒（保持不变）
    SBOX = [
        0xD6, 0x90, 0xE9, 0xFE, 0xCC, 0xE1, 0x3D, 0xB7, 0x16, 0xB6, 0x14, 0xC2, 0x28, 0xFB, 0x2C, 0x05,
        0x2B, 0x67, 0x9A, 0x76, 0x2A, 0xBE, 0x04, 0xC3, 0xAA, 0x44, 0x13, 0x26, 0x49, 0x86, 0x06, 0x99,
        0x9C, 0x42, 0x50, 0xF4, 0x91, 0xEF, 0x98, 0x7A, 0x33, 0x54, 0x0B, 0x43, 0xED, 0xCF, 0xAC, 0x62,
        0xE4, 0xB3, 0x1C, 0xA9, 0xC9, 0x08, 0xE8, 0x95, 0x80, 0xDF, 0x94, 0xFA, 0x75, 0x8F, 0x3F, 0xA6,
        0x47, 0x07, 0xA7, 0xFC, 0xF3, 0x73, 0x17, 0xBA, 0x83, 0x59, 0x3C, 0x19, 0xE6, 0x85, 0x4F, 0xA8,
        0x68, 0x6B, 0x81, 0xB2, 0x71, 0x64, 0xDA, 0x8B, 0xF8, 0xEB, 0x0F, 0x4B, 0x70, 0x56, 0x9D, 0x35,
        0x1E, 0x24, 0x0E, 0x5E, 0x63, 0x58, 0xD1, 0xA2, 0x25, 0x22, 0x7C, 0x3B, 0x01, 0x21, 0x78, 0x87,
        0xD4, 0x00, 0x46, 0x57, 0x9F, 0xD3, 0x27, 0x52, 0x4C, 0x36, 0x02, 0xE7, 0xA0, 0xC4, 0xC8, 0x9E,
        0xEA, 0xBF, 0x8A, 0xD2, 0x40, 0xC7, 0x38, 0xB5, 0xA3, 0xF7, 0xF2, 0xCE, 0xF9, 0x61, 0x15, 0xA1,
        0xE0, 0xAE, 0x5D, 0xA4, 0x9B, 0x34, 0x1A, 0x55, 0xAD, 0x93, 0x32, 0x30, 0xF5, 0x8C, 0xB1, 0xE3,
        0x1D, 0xF6, 0xE2, 0x2E, 0x82, 0x66, 0xCA, 0x60, 0xC0, 0x29, 0x23, 0xAB, 0x0D, 0x53, 0x4E, 0x6F,
        0xD5, 0xDB, 0x37, 0x45, 0xDE, 0xFD, 0x8E, 0x2F, 0x03, 0xFF, 0x6A, 0x72, 0x6D, 0x6C, 0x5B, 0x51,
        0x8D, 0x1B, 0xAF, 0x92, 0xBB, 0xDD, 0xBC, 0x7F, 0x11, 0xD9, 0x5C, 0x41, 0x1F, 0x10, 0x5A, 0xD8,
        0x0A, 0xC1, 0x31, 0x88, 0xA5, 0xCD, 0x7B, 0xBD, 0x2D, 0x74, 0xD0, 0x12, 0xB8, 0xE5, 0xB4, 0xB0,
        0x89, 0x69, 0x97, 0x4A, 0x0C, 0x96, 0x77, 0x7E, 0x65, 0xB9, 0xF1, 0x09, 0xC5, 0x6E, 0xC6, 0x84,
        0x18, 0xF0, 0x7D, 0xEC, 0x3A, 0xDC, 0x4D, 0x20, 0x79, 0xEE, 0x5F, 0x3E, 0xD7, 0xCB, 0x39, 0x48
    ]

    # 固定参数FK
    FK = [0xA3B1BAC6, 0x56AA3350, 0x677D9197, 0xB27022DC]

    # 固定参数CK
    CK = [
        0x00070E15, 0x1C232A31, 0x383F464D, 0x545B6269,
        0x70777E85, 0x8C939AA1, 0xA8AFB6BD, 0xC4CBD2D9,
        0xE0E7EEF5, 0xFC030A11, 0x181F262D, 0x343B4249,
        0x50575E65, 0x6C737A81, 0x888F969D, 0xA4ABB2B9,
        0xC0C7CED5, 0xDCE3EAF1, 0xF8FF060D, 0x141B2229,
        0x30373E45, 0x4C535A61, 0x686F767D, 0x848B9299,
        0xA0A7AEB5, 0xBCC3CAD1, 0xD8DFE6ED, 0xF4FB0209,
        0x10171E25, 0x2C333A41, 0x484F565D, 0x646B7279
    ]

    @staticmethod
    def left_rotate(x: int, n: int) -> int:
        """循环左移"""
        n = n % 32
        return ((x << n) & 0xFFFFFFFF) | (x >> (32 - n))

    @staticmethod
    def tau(a: int) -> int:
        """非线性变换tau"""
        # 确保a是32位整数
        a = a & 0xFFFFFFFF
        b0 = SM4.SBOX[(a >> 24) & 0xFF]
        b1 = SM4.SBOX[(a >> 16) & 0xFF]
        b2 = SM4.SBOX[(a >> 8) & 0xFF]
        b3 = SM4.SBOX[a & 0xFF]
        return (b0 << 24) | (b1 << 16) | (b2 << 8) | b3

    @staticmethod
    def l_apostrophe(b: int) -> int:
        """线性变换L'"""
        b = b & 0xFFFFFFFF
        return b ^ SM4.left_rotate(b, 13) ^ SM4.left_rotate(b, 23)

    @staticmethod
    def l(b: int) -> int:
        """线性变换L"""
        b = b & 0xFFFFFFFF
        return b ^ SM4.left_rotate(b, 2) ^ SM4.left_rotate(b, 10) ^ \
            SM4.left_rotate(b, 18) ^ SM4.left_rotate(b, 24)

    @staticmethod
    def t_apostrophe(z: int) -> int:
        """合成变换T'"""
        z = z & 0xFFFFFFFF
        return SM4.l_apostrophe(SM4.tau(z)) & 0xFFFFFFFF

    @staticmethod
    def t(z: int) -> int:
        """合成变换T"""
        z = z & 0xFFFFFFFF
        return SM4.l(SM4.tau(z)) & 0xFFFFFFFF

    @staticmethod
    def key_expansion(key: bytes) -> List[int]:
        """密钥扩展"""
        if len(key) != 16:
            raise ValueError("SM4 key must be 16 bytes")

        # 将密钥分成4个字
        mk = [struct.unpack('>I', key[i * 4:i * 4 + 4])[0] for i in range(4)]

        # 初始与FK异或
        k = [mk[i] ^ SM4.FK[i] for i in range(4)]

        # 生成轮密钥
        rk = []
        for i in range(32):
            # rk[i] = k[i+4] = k[i] ^ T'(k[i+1] ^ k[i+2] ^ k[i+3] ^ CK[i])
            tmp = (k[i + 1] ^ k[i + 2] ^ k[i + 3] ^ SM4.CK[i]) & 0xFFFFFFFF
            rk_val = (k[i] ^ SM4.t_apostrophe(tmp)) & 0xFFFFFFFF
            k.append(rk_val)
            rk.append(rk_val)

        return rk

    @staticmethod
    def encrypt_block(plaintext: bytes, rk: List[int]) -> bytes:
        """加密一个16字节分组"""
        if len(plaintext) != 16:
            raise ValueError("SM4 block size must be 16 bytes")

        # 将明文分成4个字
        x = [struct.unpack('>I', plaintext[i * 4:i * 4 + 4])[0] for i in range(4)]

        # 32轮加密
        for i in range(32):
            # x[i+4] = F(x[i], x[i+1], x[i+2], x[i+3], rk[i])
            tmp = (x[i + 1] ^ x[i + 2] ^ x[i + 3] ^ rk[i]) & 0xFFFFFFFF
            x_val = (x[i] ^ SM4.t(tmp)) & 0xFFFFFFFF
            x.append(x_val)

        # 反序变换
        ciphertext = b''
        for i in range(35, 31, -1):
            # 确保值在32位范围内
            val = x[i] & 0xFFFFFFFF
            ciphertext += struct.pack('>I', val)

        return ciphertext

    @staticmethod
    def decrypt_block(ciphertext: bytes, rk: List[int]) -> bytes:
        """解密一个16字节分组"""
        # 解密与加密相同，只是轮密钥逆序使用
        return SM4.encrypt_block(ciphertext, rk[::-1])

    @staticmethod
    def encrypt_ctr(plaintext: bytes, key: bytes, nonce: bytes) -> bytes:
        """CTR模式加密"""
        if len(nonce) != 16:
            raise ValueError("Nonce must be 16 bytes for SM4-CTR")

        rk = SM4.key_expansion(key)

        # CTR模式不需要填充
        ciphertext = b''
        counter = 0

        for i in range(0, len(plaintext), 16):
            # 生成计数器块
            counter_block = struct.pack('>Q', counter) + struct.pack('>Q', 0)
            # 确保计数器块是16字节
            if len(counter_block) < 16:
                counter_block = counter_block.ljust(16, b'\x00')
            counter_block = bytes(a ^ b for a, b in zip(counter_block[:16], nonce[:16]))

            # 加密计数器块
            keystream = SM4.encrypt_block(counter_block, rk)

            # 与明文异或
            block = plaintext[i:i + 16]
            # 确保keystream长度足够
            keystream = keystream[:len(block)]
            xor_block = bytes(a ^ b for a, b in zip(block, keystream))
            ciphertext += xor_block

            counter += 1

        return ciphertext

    @staticmethod
    def decrypt_ctr(ciphertext: bytes, key: bytes, nonce: bytes) -> bytes:
        """CTR模式解密（与加密相同）"""
        return SM4.encrypt_ctr(ciphertext, key, nonce)

    @staticmethod
    def _pad(data: bytes) -> bytes:
        """PKCS#7填充"""
        pad_len = 16 - (len(data) % 16)
        return data + bytes([pad_len] * pad_len)

    @staticmethod
    def _unpad(data: bytes) -> bytes:
        """PKCS#7去填充"""
        if len(data) == 0:
            return data

        pad_len = data[-1]
        if pad_len > 16 or pad_len < 1:
            raise ValueError("Invalid padding")

        # 验证填充字节
        for i in range(1, pad_len + 1):
            if data[-i] != pad_len:
                raise ValueError("Invalid padding")

        return data[:-pad_len]
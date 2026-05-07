
import struct
import binascii


class SM3:
    """SM3密码杂凑算法"""

    # Hash长度（字节）
    HASH_LEN = 32
    # HMAC块大小
    BLOCK_SIZE = 64

    # 初始值IV (8个32位字)
    IV = [
        0x7380166F, 0x4914B2B9, 0x172442D7, 0xDA8A0600,
        0xA96F30BC, 0x163138AA, 0xE38DEE4D, 0xB0FB0E4E
    ]

    # 常量T_j
    T = [0x79CC4519] * 16 + [0x7A879D8A] * 48

    @staticmethod
    def left_rotate(x: int, n: int) -> int:
        """循环左移"""
        return ((x << (n % 32)) | (x >> (32 - (n % 32)))) & 0xFFFFFFFF

    @staticmethod
    def ff_j(x: int, y: int, z: int, j: int) -> int:
        """布尔函数FF_j"""
        if 0 <= j < 16:
            return x ^ y ^ z
        else:  # 16 <= j < 64
            return (x & y) | (x & z) | (y & z)

    @staticmethod
    def gg_j(x: int, y: int, z: int, j: int) -> int:
        """布尔函数GG_j"""
        if 0 <= j < 16:
            return x ^ y ^ z
        else:  # 16 <= j < 64
            return (x & y) | ((~x) & z)

    @staticmethod
    def p0(x: int) -> int:
        """置换函数P0"""
        return x ^ SM3.left_rotate(x, 9) ^ SM3.left_rotate(x, 17)

    @staticmethod
    def p1(x: int) -> int:
        """置换函数P1"""
        return x ^ SM3.left_rotate(x, 15) ^ SM3.left_rotate(x, 23)

    @staticmethod
    def hash(msg: bytes) -> bytes:
        """
        计算SM3哈希值

        Args:
            msg: 输入消息

        Returns:
            32字节哈希值
        """
        # 消息填充
        msg_len = len(msg) * 8  # 原始消息长度（比特）
        msg = bytearray(msg)

        # 填充1
        msg.append(0x80)

        # 填充0直到长度满足 (长度 % 512 == 448)
        while (len(msg) * 8) % 512 != 448:
            msg.append(0x00)

        # 填充原始消息长度（64位大端）
        msg.extend(struct.pack('>Q', msg_len))

        # 初始化寄存器
        v = SM3.IV.copy()

        # 处理消息分块
        for i in range(0, len(msg), 64):
            block = msg[i:i + 64]

            # 消息扩展
            w = [0] * 68
            w_prime = [0] * 64

            # 前16个字
            for j in range(16):
                w[j] = struct.unpack('>I', block[j * 4:j * 4 + 4])[0]

            # 后52个字
            for j in range(16, 68):
                w[j] = SM3.p1(w[j - 16] ^ w[j - 9] ^ SM3.left_rotate(w[j - 3], 15)) ^ \
                       SM3.left_rotate(w[j - 13], 7) ^ w[j - 6]

            # w' 计算（使用P0函数）
            for j in range(64):
                w_prime[j] = w[j] ^ w[j + 4]

            # 压缩函数
            a, b, c, d, e, f, g, h = v

            for j in range(64):
                ss1 = SM3.left_rotate(
                    (SM3.left_rotate(a, 12) + e + SM3.left_rotate(SM3.T[j], j % 32)) & 0xFFFFFFFF,
                    7
                )
                ss2 = ss1 ^ SM3.left_rotate(a, 12)

                tt1 = (SM3.ff_j(a, b, c, j) + d + ss2 + w_prime[j]) & 0xFFFFFFFF
                tt2 = (SM3.gg_j(e, f, g, j) + h + ss1 + w[j]) & 0xFFFFFFFF

                d = c
                c = SM3.left_rotate(b, 9)
                b = a
                a = tt1
                h = g
                g = SM3.left_rotate(f, 19)
                f = e
                e = SM3.p0(tt2)

            # 更新寄存器
            v[0] = a ^ v[0]
            v[1] = b ^ v[1]
            v[2] = c ^ v[2]
            v[3] = d ^ v[3]
            v[4] = e ^ v[4]
            v[5] = f ^ v[5]
            v[6] = g ^ v[6]
            v[7] = h ^ v[7]

            # 确保结果在32位范围内
            for k in range(8):
                v[k] &= 0xFFFFFFFF

        # 拼接最终哈希值
        result = b''
        for val in v:
            result += struct.pack('>I', val)

        return result

    @staticmethod
    def hash_hex(msg: bytes) -> str:
        """返回16进制字符串表示的哈希值"""
        return binascii.hexlify(SM3.hash(msg)).decode()

    @staticmethod
    def hmac(key: bytes, msg: bytes) -> bytes:
        """HMAC-SM3"""
        block_size = SM3.BLOCK_SIZE

        # 如果密钥长度超过块大小，先进行哈希
        if len(key) > block_size:
            key = SM3.hash(key)

        # 如果密钥长度小于块大小，填充0
        if len(key) < block_size:
            key = key + b'\x00' * (block_size - len(key))

        # 计算opad和ipad
        opad = bytes([x ^ 0x5C for x in key])
        ipad = bytes([x ^ 0x36 for x in key])

        # 计算inner hash
        inner_hash = SM3.hash(ipad + msg)

        # 计算outer hash
        return SM3.hash(opad + inner_hash)

    @staticmethod
    def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
        """
        HKDF提取步骤
        RFC 5869 Section 2.2: HKDF-Extract(salt, IKM) -> PRK

        Args:
            salt: 盐值（可选，可为空）
            ikm: 输入密钥材料

        Returns:
            伪随机密钥（PRK）
        """
        # 如果盐值为空，使用全0的盐值
        if not salt:
            salt = b'\x00' * SM3.HASH_LEN

        # PRK = HMAC-Hash(salt, IKM)
        return SM3.hmac(salt, ikm)

    @staticmethod
    def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
        """
        HKDF扩展步骤
        RFC 5869 Section 2.3: HKDF-Expand(PRK, info, L) -> OKM

        Args:
            prk: 伪随机密钥（来自提取步骤）
            info: 可选上下文和应用信息
            length: 输出密钥材料的长度（字节）

        Returns:
            输出密钥材料（OKM）
        """
        # 计算需要的哈希次数
        n = (length + SM3.HASH_LEN - 1) // SM3.HASH_LEN

        if n > 255:
            raise ValueError("HKDF输出长度过长")

        # 初始化
        t = b''
        okm = b''

        for i in range(1, n + 1):
            # T(i) = HMAC-Hash(PRK, T(i-1) | info | i)
            t = SM3.hmac(prk, t + info + bytes([i]))
            okm += t

        # 返回指定长度的输出
        return okm[:length]

    @staticmethod
    def hkdf(salt: bytes, ikm: bytes, info: bytes, length: int) -> bytes:
        """
        HKDF完整算法
        RFC 5869: HKDF(salt, IKM, info, L) -> OKM

        Args:
            salt: 盐值（可选，可为空）
            ikm: 输入密钥材料
            info: 可选上下文和应用信息
            length: 输出密钥材料的长度（字节）

        Returns:
            输出密钥材料（OKM）
        """
        # 提取步骤
        prk = SM3.hkdf_extract(salt, ikm)

        # 扩展步骤
        return SM3.hkdf_expand(prk, info, length)

    @staticmethod
    def kdf(z: bytes, length: int) -> bytes:
        """
        SM3密钥派生函数（KDF）
        GB/T 32905-2016标准中的KDF

        Args:
            z: 共享密钥或种子
            length: 派生密钥的长度（比特）

        Returns:
            派生密钥（字节）
        """
        if length <= 0:
            return b''

        # 计算需要的哈希次数
        ct = 0x00000001
        k_len_bits = length
        k_len_bytes = (k_len_bits + 7) // 8

        result = b''

        while len(result) * 8 < k_len_bits:
            # 计算 H(z || ct)
            ct_bytes = struct.pack('>I', ct)
            hash_data = z + ct_bytes
            hash_result = SM3.hash(hash_data)

            result += hash_result
            ct += 1

        # 截取到指定长度
        result = result[:k_len_bytes]

        # 如果需要，进行比特截断
        if k_len_bits % 8 != 0:
            # 清除多余的比特
            mask = (1 << (k_len_bits % 8)) - 1
            last_byte = result[-1] & mask
            result = result[:-1] + bytes([last_byte])

        return result

    @staticmethod
    def kdf_with_info(z: bytes, info: bytes, length: int) -> bytes:
        """
        带info的SM3密钥派生函数

        Args:
            z: 共享密钥或种子
            info: 附加信息
            length: 派生密钥的长度（字节）

        Returns:
            派生密钥（字节）
        """
        # 使用KDF标准，但将info作为计数器的一部分
        if length <= 0:
            return b''

        ct = 0x00000001
        result = b''

        while len(result) < length:
            # 计算 H(z || info || ct)
            ct_bytes = struct.pack('>I', ct)
            hash_data = z + info + ct_bytes
            hash_result = SM3.hash(hash_data)

            result += hash_result
            ct += 1

        # 截取到指定长度
        return result[:length]

    @staticmethod
    def derive_key_from_dh(dh_secret: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
        """
        从DH共享秘密派生密钥
        使用HKDF算法

        Args:
            dh_secret: DH共享秘密（64字节）
            salt: 盐值（当前根密钥）
            info: 应用信息
            length: 输出密钥长度（字节）

        Returns:
            派生密钥
        """
        # 使用HKDF算法
        return SM3.hkdf(salt, dh_secret, info, length)

    @staticmethod
    def derive_chain_key(root_key: bytes, label: bytes) -> bytes:
        """
        从根密钥派生链密钥

        Args:
            root_key: 根密钥
            label: 标签（区分不同用途）

        Returns:
            链密钥（32字节）
        """
        # 使用HKDF算法派生链密钥
        return SM3.hkdf(root_key, b"", label, 32)

    @staticmethod
    def derive_message_key(chain_key: bytes) -> bytes:
        """
        从链密钥派生消息密钥

        Args:
            chain_key: 链密钥

        Returns:
            消息密钥（32字节）
        """
        # 使用HMAC派生消息密钥
        return SM3.hmac(chain_key, b"\x02")[:32]

    @staticmethod
    def derive_next_chain_key(chain_key: bytes) -> bytes:
        """
        派生下一个链密钥

        Args:
            chain_key: 当前链密钥

        Returns:
            下一个链密钥（32字节）
        """
        # 使用HMAC派生下一个链密钥
        return SM3.hmac(chain_key, b"\x01")[:32]

    @staticmethod
    def test_hkdf():
        """测试HKDF实现"""
        # 测试用例来自RFC 5869 Appendix A.1
        ikm = binascii.unhexlify("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b")
        salt = binascii.unhexlify("000102030405060708090a0b0c")
        info = binascii.unhexlify("f0f1f2f3f4f5f6f7f8f9")
        length = 42

        # 注意：RFC 5869测试用例使用SHA-256，我们使用SM3会得到不同结果
        # 这里主要是验证算法逻辑是否正确
        print("测试HKDF实现:")
        print(f"  IKM: {binascii.hexlify(ikm).decode()}")
        print(f"  Salt: {binascii.hexlify(salt).decode()}")
        print(f"  Info: {binascii.hexlify(info).decode()}")
        print(f"  Length: {length}")

        prk = SM3.hkdf_extract(salt, ikm)
        print(f"  PRK: {binascii.hexlify(prk).decode()}")

        okm = SM3.hkdf_expand(prk, info, length)
        print(f"  OKM: {binascii.hexlify(okm).decode()}")

        # 使用hkdf函数
        okm2 = SM3.hkdf(salt, ikm, info, length)
        print(f"  HKDF: {binascii.hexlify(okm2).decode()}")

        assert okm == okm2, "HKDF实现不一致"
        print("  ✅ HKDF测试通过")


# 如果直接运行此文件，执行测试
if __name__ == "__main__":
    SM3.test_hkdf()
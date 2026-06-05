from __future__ import annotations

import hmac


S_BOX = (
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
)

RCON = (
    0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40,
    0x80, 0x1B, 0x36, 0x6C, 0xD8, 0xAB, 0x4D, 0x9A,
)


def _xtime(value: int) -> int:
    value <<= 1
    if value & 0x100:
        value ^= 0x11B
    return value & 0xFF


def _mul3(value: int) -> int:
    return _xtime(value) ^ value


def _rot_word(word: list[int]) -> list[int]:
    return word[1:] + word[:1]


def _sub_word(word: list[int]) -> list[int]:
    return [S_BOX[item] for item in word]


class AES256:
    def __init__(self, key: bytes):
        if len(key) != 32:
            raise ValueError("AES-256 requer chave de 32 bytes.")
        self._round_keys = self._expand_key(key)

    @staticmethod
    def _expand_key(key: bytes) -> list[bytes]:
        words = [list(key[index:index + 4]) for index in range(0, len(key), 4)]
        for index in range(8, 60):
            temp = words[index - 1].copy()
            if index % 8 == 0:
                temp = _sub_word(_rot_word(temp))
                temp[0] ^= RCON[index // 8]
            elif index % 8 == 4:
                temp = _sub_word(temp)
            words.append([left ^ right for left, right in zip(words[index - 8], temp)])
        return [b"".join(bytes(word) for word in words[4 * round_index:4 * round_index + 4]) for round_index in range(15)]

    @staticmethod
    def _add_round_key(state: list[int], round_key: bytes) -> None:
        for index, value in enumerate(round_key):
            state[index] ^= value

    @staticmethod
    def _sub_bytes(state: list[int]) -> None:
        for index, value in enumerate(state):
            state[index] = S_BOX[value]

    @staticmethod
    def _shift_rows(state: list[int]) -> None:
        current = state.copy()
        for row in range(4):
            for column in range(4):
                state[row + 4 * column] = current[row + 4 * ((column + row) % 4)]

    @staticmethod
    def _mix_columns(state: list[int]) -> None:
        for column in range(4):
            offset = 4 * column
            a0, a1, a2, a3 = state[offset:offset + 4]
            state[offset] = _xtime(a0) ^ _mul3(a1) ^ a2 ^ a3
            state[offset + 1] = a0 ^ _xtime(a1) ^ _mul3(a2) ^ a3
            state[offset + 2] = a0 ^ a1 ^ _xtime(a2) ^ _mul3(a3)
            state[offset + 3] = _mul3(a0) ^ a1 ^ a2 ^ _xtime(a3)

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != 16:
            raise ValueError("Bloco AES precisa ter 16 bytes.")
        state = list(block)
        self._add_round_key(state, self._round_keys[0])
        for round_index in range(1, 14):
            self._sub_bytes(state)
            self._shift_rows(state)
            self._mix_columns(state)
            self._add_round_key(state, self._round_keys[round_index])
        self._sub_bytes(state)
        self._shift_rows(state)
        self._add_round_key(state, self._round_keys[14])
        return bytes(state)


def _inc32(block: bytes) -> bytes:
    prefix = block[:12]
    counter = (int.from_bytes(block[12:], "big") + 1) & 0xFFFFFFFF
    return prefix + counter.to_bytes(4, "big")


def _gf_mul(left: int, right: int) -> int:
    z = 0
    v = left
    reduction = 0xE1000000000000000000000000000000
    for bit in range(128):
        if (right >> (127 - bit)) & 1:
            z ^= v
        if v & 1:
            v = (v >> 1) ^ reduction
        else:
            v >>= 1
    return z


def _padded_blocks(data: bytes):
    for index in range(0, len(data), 16):
        block = data[index:index + 16]
        if len(block) < 16:
            block = block + b"\x00" * (16 - len(block))
        yield block


def _ghash(hash_subkey: int, aad: bytes, ciphertext: bytes) -> bytes:
    value = 0
    for block in _padded_blocks(aad):
        value = _gf_mul(value ^ int.from_bytes(block, "big"), hash_subkey)
    for block in _padded_blocks(ciphertext):
        value = _gf_mul(value ^ int.from_bytes(block, "big"), hash_subkey)
    lengths = (len(aad) * 8).to_bytes(8, "big") + (len(ciphertext) * 8).to_bytes(8, "big")
    value = _gf_mul(value ^ int.from_bytes(lengths, "big"), hash_subkey)
    return value.to_bytes(16, "big")


def _make_j0(aes: AES256, iv: bytes, hash_subkey: int) -> bytes:
    if len(iv) == 12:
        return iv + b"\x00\x00\x00\x01"
    return _ghash(hash_subkey, b"", iv)


def _ctr_crypt(aes: AES256, j0: bytes, data: bytes) -> bytes:
    output = bytearray()
    counter = _inc32(j0)
    for index in range(0, len(data), 16):
        stream = aes.encrypt_block(counter)
        block = data[index:index + 16]
        output.extend(byte ^ stream[position] for position, byte in enumerate(block))
        counter = _inc32(counter)
    return bytes(output)


def aes_256_gcm_encrypt(key: bytes, iv: bytes, plaintext: bytes, aad: bytes = b"") -> tuple[bytes, bytes]:
    aes = AES256(key)
    hash_subkey = int.from_bytes(aes.encrypt_block(b"\x00" * 16), "big")
    j0 = _make_j0(aes, iv, hash_subkey)
    ciphertext = _ctr_crypt(aes, j0, plaintext)
    tag_mask = aes.encrypt_block(j0)
    auth_tag = bytes(left ^ right for left, right in zip(tag_mask, _ghash(hash_subkey, aad, ciphertext)))
    return ciphertext, auth_tag


def aes_256_gcm_decrypt(key: bytes, iv: bytes, ciphertext: bytes, tag: bytes, aad: bytes = b"") -> bytes:
    if len(tag) != 16:
        raise ValueError("Tag GCM invalida.")
    aes = AES256(key)
    hash_subkey = int.from_bytes(aes.encrypt_block(b"\x00" * 16), "big")
    j0 = _make_j0(aes, iv, hash_subkey)
    tag_mask = aes.encrypt_block(j0)
    expected_tag = bytes(left ^ right for left, right in zip(tag_mask, _ghash(hash_subkey, aad, ciphertext)))
    if not hmac.compare_digest(expected_tag, tag):
        raise ValueError("Falha na autenticacao AES-GCM.")
    return _ctr_crypt(aes, j0, ciphertext)


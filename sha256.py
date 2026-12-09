"""Самостоятельная реализация SHA-256 по FIPS 180-4."""

from collections.abc import Callable


_MASK32 = 0xFFFFFFFF
_INITIAL_STATE = (
    0x6A09E667,
    0xBB67AE85,
    0x3C6EF372,
    0xA54FF53A,
    0x510E527F,
    0x9B05688C,
    0x1F83D9AB,
    0x5BE0CD19,
)
_ROUND_CONSTANTS = (
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5,
    0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
    0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3,
    0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
    0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC,
    0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7,
    0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
    0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13,
    0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
    0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3,
    0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5,
    0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
    0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208,
    0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
)


def _rotate_right(value: int, amount: int) -> int:
    return ((value >> amount) | (value << (32 - amount))) & _MASK32


def _write_log(log: Callable[[str], None] | None, message: str) -> None:
    if log is not None:
        log(message)


def sha256(
    data: bytes,
    log: Callable[[str], None] | None = None,
    log_detail: bool = False,
) -> bytes:
    """Возвращает 32-байтовый хеш SHA-256 и при необходимости пишет журнал."""
    if not isinstance(data, bytes):
        raise TypeError("data должен иметь тип bytes")

    bit_length = len(data) * 8
    if bit_length >= 1 << 64:
        raise ValueError("SHA-256 принимает сообщение длиной менее 2^64 бит")

    _write_log(log, f"SHA-256: исходная длина = {len(data)} байт ({bit_length} бит)")
    padded = data + b"\x80"
    padding_length = (56 - len(padded) % 64) % 64
    padded += bytes(padding_length)
    padded += bit_length.to_bytes(8, "big")
    block_count = len(padded) // 64
    _write_log(log, f"Дополнение: {padding_length} нулевых байт и 8 байт длины сообщения")
    _write_log(log, f"Разбиение на 512-битные блоки: {block_count}")

    state = list(_INITIAL_STATE)
    _write_log(log, "Начальные слова: " + " ".join(f"{word:08x}" for word in state))

    for block_index in range(block_count):
        block = padded[block_index * 64:(block_index + 1) * 64]
        words = [int.from_bytes(block[offset:offset + 4], "big") for offset in range(0, 64, 4)]
        if log_detail and log is not None:
            for index in range(16):
                _write_log(log, f"Блок {block_index + 1}, W[{index:02d}] = {words[index]:08x}")

        for index in range(16, 64):
            previous = words[index - 15]
            sigma0 = _rotate_right(previous, 7) ^ _rotate_right(previous, 18) ^ (previous >> 3)
            previous = words[index - 2]
            sigma1 = _rotate_right(previous, 17) ^ _rotate_right(previous, 19) ^ (previous >> 10)
            word = (words[index - 16] + sigma0 + words[index - 7] + sigma1) & _MASK32
            words.append(word)
            if log_detail and log is not None:
                _write_log(log, f"Блок {block_index + 1}, W[{index:02d}] = {word:08x}")

        a, b, c, d, e, f, g, h = state
        for round_index in range(64):
            sum1 = _rotate_right(e, 6) ^ _rotate_right(e, 11) ^ _rotate_right(e, 25)
            choose = (e & f) ^ ((~e) & g)
            temp1 = (h + sum1 + choose + _ROUND_CONSTANTS[round_index] + words[round_index]) & _MASK32
            sum0 = _rotate_right(a, 2) ^ _rotate_right(a, 13) ^ _rotate_right(a, 22)
            majority = (a & b) ^ (a & c) ^ (b & c)
            temp2 = (sum0 + majority) & _MASK32

            h = g
            g = f
            f = e
            e = (d + temp1) & _MASK32
            d = c
            c = b
            b = a
            a = (temp1 + temp2) & _MASK32

            if log_detail and log is not None:
                round_state = (a, b, c, d, e, f, g, h)
                _write_log(
                    log,
                    f"Блок {block_index + 1}, раунд {round_index:02d}: T1 = {temp1:08x}, T2 = {temp2:08x}; a..h = "
                    + " ".join(f"{word:08x}" for word in round_state),
                )

        state = [
            (old + new) & _MASK32
            for old, new in zip(state, (a, b, c, d, e, f, g, h))
        ]
        _write_log(
            log,
            f"Блок {block_index + 1}/{block_count} обработан: "
            + " ".join(f"{word:08x}" for word in state),
        )

    digest = b"".join(word.to_bytes(4, "big") for word in state)
    _write_log(log, f"Итоговый SHA-256: {digest.hex()}")
    return digest


def sha256_hex(
    data: bytes,
    log: Callable[[str], None] | None = None,
    log_detail: bool = False,
) -> str:
    """Возвращает SHA-256 в виде 64 шестнадцатеричных символов."""
    return sha256(data, log=log, log_detail=log_detail).hex()

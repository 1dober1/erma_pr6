"""Goldwasser–Micali probabilistic encryption on quadratic residues."""

from dataclasses import dataclass

from number_theory import bytes_to_bits, bits_to_bytes, gcd, generate_prime, legendre_symbol, mod_pow


def quiet(message):
    pass


@dataclass(frozen=True)
class GMPublicKey:
    n: int
    x: int


@dataclass(frozen=True)
class GMPrivateKey:
    p: int
    q: int


@dataclass(frozen=True)
class GMKeyPair:
    public: GMPublicKey
    private: GMPrivateKey


def generate_keys(bits, rng, rounds=32, log=quiet, rng_log=None, log_detail=False):
    if bits < 8:
        raise ValueError("Битность каждого простого числа должна быть не меньше 8")
    log("=== ГЕНЕРАЦИЯ КЛЮЧЕЙ GOLDWASSER–MICALI ===")
    log(f"Требуется: p и q по {bits} бит, p ≠ q, p mod 4 = q mod 4 = 3")
    if rng_log is not None:
        rng_log("GM: формирование простого p")
    p = generate_prime(bits, rng, rounds=rounds, require_3mod4=True, log=log, rng_log=rng_log)
    if rng_log is not None:
        rng_log("GM: формирование простого q")
    while True:
        q = generate_prime(bits, rng, rounds=rounds, require_3mod4=True, log=log, rng_log=rng_log)
        if p != q:
            break
        log("q совпало с p; формируется другое q")
    n = p * q
    log(f"n = p * q = {p} * {q} = {n}")
    if rng_log is not None:
        rng_log("GM: выбор кандидатов для x")
    steps = log if log_detail else None
    while True:
        x = rng.randrange(2, n, log=rng_log) if rng_log is not None else rng.randrange(2, n)
        if gcd(x, n) != 1:
            log(f"Кандидат x = {x}: НОД(x, n) ≠ 1, кандидат отклонён")
            continue
        lp = legendre_symbol(x, p, steps)
        lq = legendre_symbol(x, q, steps)
        log(f"Кандидат x = {x}: (x/p) = {lp}, (x/q) = {lq}")
        if lp == -1 and lq == -1:
            break
        log("x должен быть квадратичным невычетом по обоим простым модулям")
    log(f"Открытый ключ GM: (n, x) = ({n}, {x})")
    log(f"Закрытый ключ GM: (p, q) = ({p}, {q})")
    return GMKeyPair(GMPublicKey(n, x), GMPrivateKey(p, q))


def _validate_public(public):
    if public.n < 3 or public.n % 2 == 0 or not 1 < public.x < public.n:
        raise ValueError("Некорректный открытый ключ GM")
    if gcd(public.x, public.n) != 1:
        raise ValueError("Параметр x открытого ключа GM не взаимно прост с n")


def encrypt_bytes(data, public, rng, log=quiet):
    if not isinstance(data, bytes):
        raise TypeError("Для шифрования требуются байты")
    _validate_public(public)
    bits = bytes_to_bits(data)
    ciphertext = []
    log("=== ШИФРОВАНИЕ GOLDWASSER–MICALI ===")
    log(f"Исходные данные: {len(data)} байт, {len(bits)} бит; порядок бит — от старшего к младшему")
    log(f"Открытый ключ получателя: n = {public.n}, x = {public.x}")
    log("Формула для каждого бита: c = r^2 * x^b mod n, НОД(r, n) = 1")
    for index, bit in enumerate(bits):
        while True:
            r = rng.randrange(2, public.n)
            common = gcd(r, public.n)
            if common == 1:
                break
            log(f"Бит {index}: r = {r}, НОД(r, n) = {common}; выбирается новое r")
        x_power = public.x if bit else 1
        r_squared = mod_pow(r, 2, public.n)
        c = r_squared * x_power % public.n
        ciphertext.append(c)
        log(f"Бит {index}: b = {bit}, r = {r}, НОД({r}, {public.n}) = 1")
        log(f"  r^2 mod n = {r}^2 mod {public.n} = {r_squared}")
        log(f"  c = {r}^2 * {public.x}^{bit} mod {public.n} = {c}")
    log(f"Шифртекст сформирован: {len(ciphertext)} целых чисел")
    return ciphertext


def decrypt_bytes(ciphertext, keys, log=quiet, log_detail=False):
    if not isinstance(ciphertext, (list, tuple)):
        raise ValueError("Шифртекст GM должен быть последовательностью целых чисел")
    if len(ciphertext) % 8:
        raise ValueError("Ошибка расшифрования: количество элементов не кратно 8")
    p, q = keys.private.p, keys.private.q
    n = keys.public.n
    if p * q != n:
        raise ValueError("Ошибка расшифрования: закрытый ключ не соответствует модулю n")
    bits = []
    log("=== РАСШИФРОВАНИЕ GOLDWASSER–MICALI ===")
    log(f"Закрытый ключ владельца: p = {p}, q = {q}, n = {n}")
    log("Бит 0: (c/p) = (c/q) = 1; бит 1: (c/p) = (c/q) = -1")
    steps = log if log_detail else None
    try:
        for index, c in enumerate(ciphertext):
            if not isinstance(c, int) or isinstance(c, bool) or not 0 < c < n:
                raise ValueError(f"элемент {index} вне диапазона 1…n-1")
            if gcd(c, n) != 1:
                raise ValueError(f"элемент {index} не взаимно прост с n")
            lp = legendre_symbol(c, p, steps)
            lq = legendre_symbol(c, q, steps)
            if lp == lq == 1:
                bit = 0
            elif lp == lq == -1:
                bit = 1
            else:
                raise ValueError(f"несовместимые символы Лежандра у элемента {index}")
            bits.append(bit)
            log(f"Элемент {index}: c = {c}; (c/p) = {lp}, (c/q) = {lq}; восстановлен бит {bit}")
        data = bits_to_bytes(bits)
    except (ValueError, TypeError, ArithmeticError) as exc:
        log(f"ОШИБКА РАСШИФРОВАНИЯ: {exc}")
        raise ValueError(f"Ошибка расшифрования: {exc}") from exc
    log(f"Расшифрование выполнено: восстановлено {len(data)} байт")
    return data


def encrypt_text(text, public, rng, log=quiet):
    if not isinstance(text, str):
        raise TypeError("Сообщение должно быть строкой")
    data = text.encode("utf-8")
    log(f"UTF-8: {len(data)} байт; hex = {data.hex()}")
    return encrypt_bytes(data, public, rng, log)


def decrypt_text(ciphertext, keys, log=quiet, log_detail=False):
    data = decrypt_bytes(ciphertext, keys, log, log_detail)
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        log(f"ОШИБКА РАСШИФРОВАНИЯ: байты не образуют UTF-8: {exc}")
        raise ValueError("Ошибка расшифрования: восстановленные байты не являются UTF-8") from exc
    log(f"Восстановленный текст UTF-8: {text}")
    return text

"""Non-interactive Guillou–Quisquater digital signature."""

from dataclasses import dataclass

from number_theory import gcd, generate_prime, inverse, mod_pow
from sha256 import sha256


def quiet(message):
    pass


@dataclass(frozen=True)
class GQPublicKey:
    n: int
    e: int
    J: int


@dataclass(frozen=True)
class GQPrivateKey:
    a: int
    p: int
    q: int


@dataclass(frozen=True)
class GQKeyPair:
    public: GQPublicKey
    private: GQPrivateKey


@dataclass(frozen=True)
class GQSignature:
    s: int
    l: int


def generate_keys(bits, rng, rounds=32, log=quiet, rng_log=None):
    if bits < 136:
        raise ValueError("Для e < n битность каждого простого числа GQ должна быть не меньше 136")
    log("=== ГЕНЕРАЦИЯ КЛЮЧЕЙ GUILLOU–QUISQUATER ===")
    if rng_log is not None:
        rng_log("GQ: формирование простого p")
    p = generate_prime(bits, rng, rounds=rounds, log=log, rng_log=rng_log)
    if rng_log is not None:
        rng_log("GQ: формирование простого q")
    while True:
        q = generate_prime(bits, rng, rounds=rounds, log=log, rng_log=rng_log)
        if p != q:
            break
        log("q совпало с p; формируется другое q")
    n = p * q
    phi = (p - 1) * (q - 1)
    log(f"n = p * q = {p} * {q} = {n}")
    log(f"phi = (p - 1)(q - 1) = {p - 1} * {q - 1} = {phi}")
    log("Формируется простое e из 257 бит: весь 256-битный SHA-256 меньше e")
    if rng_log is not None:
        rng_log("GQ: формирование простого e")
    while True:
        e = generate_prime(257, rng, rounds=rounds, log=log, rng_log=rng_log)
        if gcd(e, phi) == 1:
            break
        log(f"НОД(e, phi) ≠ 1; формируется другое e")
    log(f"e = {e}; НОД(e, phi) = 1; e > 2^256 - 1")
    if rng_log is not None:
        rng_log("GQ: выбор кандидатов для a")
    while True:
        a = rng.randrange(2, n, log=rng_log) if rng_log is not None else rng.randrange(2, n)
        if gcd(a, n) == 1:
            break
    a_e = mod_pow(a, e, n)
    J = inverse(a_e, n, log)
    if J * a_e % n != 1:
        raise ArithmeticError("Не выполнено ключевое соотношение GQ")
    log(f"Секретное a = {a}; НОД(a, n) = 1")
    log(f"a^e mod n = {a_e}")
    log(f"J = inverse(a^e mod n, n) = {J}")
    log(f"Проверка: J * a^e mod n = {J} * {a_e} mod {n} = 1")
    log(f"Открытый ключ GQ: (n, e, J) = ({n}, {e}, {J})")
    log(f"Закрытые параметры GQ: a = {a}, p = {p}, q = {q}")
    return GQKeyPair(GQPublicKey(n, e, J), GQPrivateKey(a, p, q))


def encode_value(value, n):
    if not isinstance(value, int) or not 0 <= value < n:
        raise ValueError("Значение для кодирования должно принадлежать диапазону 0…n-1")
    return value.to_bytes((n.bit_length() + 7) // 8, "big")


def challenge(message, value, n, log=quiet):
    encoded = encode_value(value, n)
    digest = sha256(message + encoded)
    result = int.from_bytes(digest, "big")
    log(f"encode(value): фиксированная длина {(n.bit_length() + 7) // 8} байт, hex = {encoded.hex()}")
    log(f"SHA-256(m || encode(value)) = {digest.hex()}")
    log(f"l = int(хеш, 16) = {result}")
    return result


def _validate_key_pair(keys):
    public, private = keys.public, keys.private
    if private.p * private.q != public.n:
        raise ValueError("Секретные простые числа не соответствуют модулю GQ")
    if public.e.bit_length() != 257 or public.e % 2 == 0 or public.n <= public.e:
        raise ValueError("Показатель e не удовлетворяет требованиям GQ")
    if public.n % 2 == 0 or gcd(public.e, (private.p - 1) * (private.q - 1)) != 1:
        raise ValueError("Параметры n и e не удовлетворяют требованиям GQ")
    if not 1 < private.a < public.n or gcd(private.a, public.n) != 1:
        raise ValueError("Некорректный секретный параметр a")
    if not 1 < public.J < public.n:
        raise ValueError("Некорректный открытый параметр J")
    if public.J * mod_pow(private.a, public.e, public.n) % public.n != 1:
        raise ValueError("Открытый и закрытый ключи GQ не согласованы")


def sign_bytes(message, keys, rng, log=quiet, k=None):
    if not isinstance(message, bytes):
        raise TypeError("Сообщение для подписи должно быть байтами")
    _validate_key_pair(keys)
    public, private = keys.public, keys.private
    n, e, a = public.n, public.e, private.a
    log("=== СОЗДАНИЕ ЦИФРОВОЙ ПОДПИСИ GQ ===")
    log(f"Сообщение: {len(message)} байт; hex = {message.hex()}")
    log(f"n = {n}, e = {e}, J = {public.J}; секретное a = {a}")
    if k is None:
        while True:
            k = rng.randrange(2, n)
            if gcd(k, n) == 1:
                break
        log("Выбран новый одноразовый параметр k")
    elif not isinstance(k, int) or not 1 < k < n or gcd(k, n) != 1:
        raise ValueError("k должен быть взаимно прост с n и принадлежать диапазону 2…n-1")
    else:
        log("ВНИМАНИЕ: k задан явно для специальной учебной демонстрации")
    log(f"k = {k}; НОД(k, n) = 1")
    r = mod_pow(k, e, n)
    log(f"r = k^e mod n = {k}^{e} mod {n} = {r}")
    l = challenge(message, r, n, log)
    if not 0 <= l < e:
        raise ArithmeticError("Значение вызова вне допустимого диапазона")
    a_l = mod_pow(a, l, n)
    s = k * a_l % n
    log(f"a^l mod n = {a}^{l} mod {n} = {a_l}")
    log(f"s = k * a^l mod n = {k} * {a_l} mod {n} = {s}")
    log(f"Подпись GQ: (s, l) = ({s}, {l})")
    return GQSignature(s, l)


def verify_bytes(message, signature, public, log=quiet):
    log("=== ПРОВЕРКА ЦИФРОВОЙ ПОДПИСИ GQ ===")
    log(f"Открытый ключ отправителя: n = {public.n}, e = {public.e}, J = {public.J}")
    try:
        if not isinstance(message, bytes) or not isinstance(signature, GQSignature):
            raise ValueError("Некорректные типы сообщения или подписи")
        n, e, J = public.n, public.e, public.J
        if (n < 3 or n % 2 == 0 or n <= e or e.bit_length() != 257 or e % 2 == 0
                or not 1 < J < n or gcd(J, n) != 1):
            raise ValueError("Некорректный открытый ключ")
        s, l = signature.s, signature.l
        if type(s) is not int or type(l) is not int:
            raise ValueError("Компоненты подписи должны быть целыми числами")
        if not 0 < s < n or gcd(s, n) != 1:
            raise ValueError("s вне диапазона или не взаимно прост с n")
        if not 0 <= l < e:
            raise ValueError("l вне диапазона 0…e-1")
        log(f"Проверки допустимости пройдены: 0 < s < n, НОД(s, n) = 1, 0 ≤ l < e")
        s_e = mod_pow(s, e, n)
        J_l = mod_pow(J, l, n)
        u = s_e * J_l % n
        log(f"s^e mod n = {s_e}; J^l mod n = {J_l}")
        log(f"u = s^e * J^l mod n = {s_e} * {J_l} mod {n} = {u}")
        l_new = challenge(message, u, n, log)
        valid = l_new == l
        log(f"Сравнение: l_new = {l_new}; l = {l}")
        log("ПОДПИСЬ ВЕРНА" if valid else "ПОДПИСЬ НЕВЕРНА")
        return valid
    except (ValueError, TypeError, ArithmeticError, OverflowError) as exc:
        log(f"ПОДПИСЬ НЕВЕРНА: {exc}")
        return False


def sign_text(text, keys, rng, log=quiet, k=None):
    if not isinstance(text, str):
        raise TypeError("Сообщение должно быть строкой")
    return sign_bytes(text.encode("utf-8"), keys, rng, log, k)


def verify_text(text, signature, public, log=quiet):
    if not isinstance(text, str):
        return False
    return verify_bytes(text.encode("utf-8"), signature, public, log)

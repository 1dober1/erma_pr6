"""Математические операции для учебных криптографических алгоритмов."""

from dataclasses import dataclass
from math import isqrt
from time import monotonic
from typing import Any, Callable, Iterable, NamedTuple


Log = Callable[[str], None] | None


@dataclass
class FactorizationResult:
    factors: dict[int, int]
    complete: bool
    iterations: int
    log: list[str]


class CarmichaelResult(NamedTuple):
    result: bool | None
    factors: dict[int, int]
    complete: bool
    log: list[str]


def _require_int(name: str, value: Any) -> None:
    if not isinstance(value, int) or isinstance(value, bool):
        raise TypeError(f"{name} должно быть целым числом")


def _emit(log: Log, message: str) -> None:
    if log is not None:
        if not callable(log):
            raise TypeError("log должен быть вызываемым объектом или None")
        log(message)


def _randbelow(rng: Any, upper: int, log: Log = None) -> int:
    method = getattr(rng, "randbelow", None)
    if not callable(method):
        raise TypeError("rng должен предоставлять метод randbelow(upper)")
    value = method(upper, log=log) if log is not None else method(upper)
    _require_int("результат rng.randbelow", value)
    if not 0 <= value < upper:
        raise ValueError("rng.randbelow вернул значение вне допустимого диапазона")
    return value


def _validate_test_arguments(n: int, rounds: int, rng: Any, bases: Iterable[int] | None, log: Log) -> None:
    _require_int("n", n)
    _require_int("rounds", rounds)
    if rounds < 1:
        raise ValueError("rounds должно быть не меньше 1")
    if log is not None and not callable(log):
        raise TypeError("log должен быть вызываемым объектом или None")
    if bases is None and n > 3 and n % 2 == 1:
        method = getattr(rng, "randbelow", None)
        if not callable(method):
            raise TypeError("rng должен предоставлять метод randbelow(upper)")


def _iter_bases(n: int, rounds: int, rng: Any, bases: Iterable[int] | None) -> Iterable[tuple[int, int]]:
    if bases is None:
        for round_number in range(1, rounds + 1):
            yield round_number, 2 + _randbelow(rng, n - 3)
        return
    try:
        selected = tuple(bases)
    except TypeError as exc:
        raise TypeError("bases должно быть итерируемой последовательностью целых чисел") from exc
    if not selected:
        raise ValueError("bases не должно быть пустым")
    for round_number, base in enumerate(selected, 1):
        _require_int(f"основание в раунде {round_number}", base)
        if not 2 <= base <= n - 2:
            raise ValueError(f"основание в раунде {round_number} должно быть в диапазоне [2, {n - 2}]")
        yield round_number, base


def gcd(a: int, b: int) -> int:
    """Возвращает неотрицательный наибольший общий делитель."""
    _require_int("a", a)
    _require_int("b", b)
    a, b = abs(a), abs(b)
    while b:
        a, b = b, a % b
    return a


def extended_gcd(a: int, b: int, log: Log = None) -> tuple[int, int, int]:
    """Возвращает (g, x, y), для которых a*x + b*y = g = НОД(a, b)."""
    _require_int("a", a)
    _require_int("b", b)
    _emit(log, f"Расширенный алгоритм Евклида: a = {a}, b = {b}")
    old_r, r = abs(a), abs(b)
    old_s, s = 1, 0
    old_t, t = 0, 1
    while r:
        quotient = old_r // r
        _emit(log, f"{old_r} = {quotient} * {r} + {old_r - quotient * r}")
        old_r, r = r, old_r - quotient * r
        old_s, s = s, old_s - quotient * s
        old_t, t = t, old_t - quotient * t
    if a < 0:
        old_s = -old_s
    if b < 0:
        old_t = -old_t
    _emit(log, f"НОД = {old_r}; коэффициенты: x = {old_s}, y = {old_t}")
    _emit(log, f"Проверка: ({a}) * ({old_s}) + ({b}) * ({old_t}) = {a * old_s + b * old_t}")
    return old_r, old_s, old_t


def inverse(a: int, modulus: int, log: Log = None) -> int:
    """Вычисляет мультипликативный обратный элемент по модулю."""
    _require_int("a", a)
    _require_int("modulus", modulus)
    if modulus <= 1:
        raise ValueError("modulus должно быть больше 1")
    _emit(log, f"Поиск inverse({a}, {modulus}) расширенным алгоритмом Евклида")
    divisor, coefficient, _ = extended_gcd(a, modulus, log)
    if divisor != 1:
        raise ValueError(f"Обратный элемент не существует: НОД({a}, {modulus}) = {divisor}")
    result = coefficient % modulus
    _emit(log, f"Обратный элемент: {result}; проверка: {a} * {result} mod {modulus} = {a * result % modulus}")
    return result


def mod_pow(base: int, exponent: int, modulus: int, log: Log = None) -> int:
    """Быстрое возведение в степень по модулю методом square-and-multiply."""
    _require_int("base", base)
    _require_int("exponent", exponent)
    _require_int("modulus", modulus)
    if exponent < 0:
        raise ValueError("exponent должно быть неотрицательным")
    if modulus <= 0:
        raise ValueError("modulus должно быть положительным")
    result = 1 % modulus
    factor = base % modulus
    power = exponent
    if log is not None:
        _emit(log, f"Быстрое возведение в степень: {base}^{exponent} mod {modulus}; основание по модулю = {factor}")
    while power:
        if log is not None:
            index = exponent.bit_length() - power.bit_length()
            _emit(log, f"  Бит {index} показателя: {power & 1}; множитель = {factor}; результат = {result}")
        if power & 1:
            product = result * factor % modulus
            if log is not None:
                _emit(log, f"  Умножение: {result} * {factor} mod {modulus} = {product}")
            result = product
        power >>= 1
        if power:
            square = factor * factor % modulus
            if log is not None:
                _emit(log, f"  Квадрат: {factor}^2 mod {modulus} = {square}")
            factor = square
    if log is not None:
        _emit(log, f"Итог: {base}^{exponent} mod {modulus} = {result}")
    return result


def legendre_symbol(a: int, p: int, log: Log = None) -> int:
    """Вычисляет символ Лежандра; p должно быть заранее проверенным нечётным простым."""
    _require_int("a", a)
    _require_int("p", p)
    if p < 3 or p % 2 == 0:
        raise ValueError("p должно быть нечётным простым числом, большим 2")
    exponent = (p - 1) // 2
    value = mod_pow(a, exponent, p, log)
    if log is not None:
        _emit(log, f"Критерий Эйлера: a^((p - 1)/2) mod p = {a}^(({p} - 1)/2) mod {p} "
                   f"= {a}^{exponent} mod {p} = {value}")
    if value not in (0, 1, p - 1):
        raise ValueError("p не удовлетворяет критерию Эйлера; требуется заранее проверенное простое p")
    symbol = -1 if value == p - 1 else value
    if log is not None:
        _emit(log, f"Символ Лежандра: ({a}/{p}) = {symbol}")
    return symbol


def jacobi_symbol(a: int, n: int, log: Log = None) -> int:
    """Вычисляет символ Якоби для положительного нечётного n."""
    _require_int("a", a)
    _require_int("n", n)
    if n < 1 or n % 2 == 0:
        raise ValueError("n должно быть положительным нечётным числом")
    if log is not None:
        _emit(log, f"Символ Якоби ({a}/{n}): a mod n = {a % n}, знак = 1")
    a %= n
    result = 1
    while a:
        while a % 2 == 0:
            a //= 2
            if n % 8 in (3, 5):
                result = -result
            if log is not None:
                _emit(log, f"  Выделение двойки: a/2 = {a}, {n} mod 8 = {n % 8}, знак = {result}")
        a, n = n, a
        if a % 4 == 3 and n % 4 == 3:
            result = -result
        if log is not None:
            _emit(log, f"  Взаимность: обмен a и n -> ({a}, {n}); остатки по модулю 4: "
                       f"{a % 4}, {n % 4}; знак = {result}")
            _emit(log, f"  Сокращение: {a} mod {n} = {a % n}")
        a %= n
    result = result if n == 1 else 0
    if log is not None:
        _emit(log, f"  Итог: a = 0, n = {n}, символ Якоби = {result}")
    return result


def sieve_eratosthenes(limit: int) -> list[int]:
    """Возвращает все простые числа, не превосходящие limit."""
    _require_int("limit", limit)
    if limit < 2:
        return []
    sieve = bytearray(b"\x01") * (limit + 1)
    sieve[0:2] = b"\x00\x00"
    for p in range(2, isqrt(limit) + 1):
        if sieve[p]:
            start = p * p
            sieve[start:limit + 1:p] = b"\x00" * (((limit - start) // p) + 1)
    return [number for number in range(2, limit + 1) if sieve[number]]


def _small_or_even(n: int, log: Log) -> bool | None:
    if n < 2:
        _emit(log, f"n = {n} не является ни простым, ни составным")
        return False
    if n in (2, 3):
        _emit(log, f"Простое: n = {n}")
        return True
    if n % 2 == 0:
        _emit(log, f"Составное: n = {n} чётное")
        return False
    return None


def fermat(
    n: int, rounds: int = 16, rng: Any = None, bases: Iterable[int] | None = None,
    log: Log = None, log_detail: bool = False,
) -> bool:
    """Тест Ферма; True означает «вероятно простое», а не доказанную простоту."""
    _validate_test_arguments(n, rounds, rng, bases, log)
    verdict = _small_or_even(n, log)
    if verdict is not None:
        return verdict
    _emit(log, f"Тест Ферма: n = {n}, проверка a^(n-1) mod n = 1")
    for round_number, base in _iter_bases(n, rounds, rng, bases):
        common = gcd(base, n)
        if common != 1:
            _emit(log, f"Раунд {round_number}: a = {base}, НОД({base}, {n}) = {common} != 1")
            _emit(log, f"Составное: найден нетривиальный делитель {common}")
            return False
        value = mod_pow(base, n - 1, n, log if log_detail else None)
        _emit(log, f"Раунд {round_number}: a = {base}; {base}^{n - 1} mod {n} = {value}")
        if value != 1:
            _emit(log, f"Раунд {round_number}: {value} != 1, условие Ферма не выполнено")
            _emit(log, f"Составное: n = {n}")
            return False
        _emit(log, f"Раунд {round_number}: {value} = 1, раунд пройден")
    _emit(log, f"Вероятно простое: n = {n}; результат теста Ферма не доказывает простоту")
    return True


def miller_rabin(
    n: int,
    rounds: int = 32,
    rng: Any = None,
    bases: Iterable[int] | None = None,
    log: Log = None,
    log_detail: bool = False,
) -> bool:
    """Тест Миллера — Рабина; True означает «вероятно простое»."""
    _validate_test_arguments(n, rounds, rng, bases, log)
    verdict = _small_or_even(n, log)
    if verdict is not None:
        return verdict
    d = n - 1
    s = 0
    while d % 2 == 0:
        s += 1
        d //= 2
    _emit(log, f"Тест Миллера — Рабина: n = {n}; n - 1 = {n - 1} = 2^{s} * {d}")
    for round_number, base in _iter_bases(n, rounds, rng, bases):
        common = gcd(base, n)
        if common != 1:
            _emit(log, f"Раунд {round_number}: a = {base}, НОД({base}, {n}) = {common} != 1")
            _emit(log, f"Составное: найден нетривиальный делитель {common}")
            return False
        x = mod_pow(base, d, n, log if log_detail else None)
        _emit(log, f"Раунд {round_number}: a = {base}; x_0 = {base}^{d} mod {n} = {x}")
        if x in (1, n - 1):
            _emit(log, f"Раунд {round_number}: x_0 = {x}, раунд пройден без возведения в квадрат")
            continue
        passed = False
        for square_number in range(1, s):
            x = x * x % n
            _emit(log, f"Раунд {round_number}, квадрат {square_number}: x_{square_number} = {x} (mod {n})")
            if x == n - 1:
                _emit(log, f"Раунд {round_number}: x_{square_number} = n - 1 = {n - 1}, раунд пройден")
                passed = True
                break
            if x == 1:
                _emit(log, f"Раунд {round_number}: x_{square_number} = 1 до появления n - 1")
                _emit(log, f"Составное: n = {n}")
                return False
        if not passed:
            _emit(log, f"Раунд {round_number}: значение n - 1 = {n - 1} не получено")
            _emit(log, f"Составное: n = {n}")
            return False
    _emit(log, f"Вероятно простое: n = {n}; результат теста Миллера — Рабина не доказывает простоту")
    return True


def solovay_strassen(
    n: int,
    rounds: int = 16,
    rng: Any = None,
    bases: Iterable[int] | None = None,
    log: Log = None,
    log_detail: bool = False,
) -> bool:
    """Тест Соловея — Штрассена; True означает «вероятно простое»."""
    _validate_test_arguments(n, rounds, rng, bases, log)
    verdict = _small_or_even(n, log)
    if verdict is not None:
        return verdict
    exponent = (n - 1) // 2
    steps = log if log_detail else None
    _emit(log, f"Тест Соловея — Штрассена: n = {n}, (n - 1) / 2 = {exponent}")
    for round_number, base in _iter_bases(n, rounds, rng, bases):
        common = gcd(base, n)
        if common != 1:
            _emit(log, f"Раунд {round_number}: a = {base}, НОД({base}, {n}) = {common} != 1")
            _emit(log, f"Составное: найден нетривиальный делитель {common}")
            return False
        jacobi = jacobi_symbol(base, n, steps)
        value = mod_pow(base, exponent, n, steps)
        expected = jacobi % n
        _emit(log, f"Раунд {round_number}: a = {base}; символ Якоби ({base}/{n}) = {jacobi}")
        _emit(log, f"Раунд {round_number}: {base}^{exponent} mod {n} = {value}; ожидается {expected}")
        if value != expected:
            _emit(log, f"Раунд {round_number}: {value} != {expected}, раунд не пройден")
            _emit(log, f"Составное: n = {n}")
            return False
        _emit(log, f"Раунд {round_number}: {value} = {expected}, раунд пройден")
    _emit(log, f"Вероятно простое: n = {n}; результат теста Соловея — Штрассена не доказывает простоту")
    return True


def generate_prime(
    bits: int,
    rng: Any,
    rounds: int = 32,
    require_3mod4: bool = False,
    log: Log = None,
    rng_log: Log = None,
) -> int:
    """Генерирует вероятно простое число заданной битности."""
    _require_int("bits", bits)
    _require_int("rounds", rounds)
    if bits < 2:
        raise ValueError("bits должно быть не меньше 2")
    if rounds < 1:
        raise ValueError("rounds должно быть не меньше 1")
    if log is not None and not callable(log):
        raise TypeError("log должен быть вызываемым объектом или None")
    if not callable(getattr(rng, "randbelow", None)):
        raise TypeError("rng должен предоставлять метод randbelow(upper)")
    small_primes = sieve_eratosthenes(1000)
    high_bit = 1 << (bits - 1)
    attempt = 0
    _emit(log, f"Генерация вероятно простого числа: bits = {bits}, раундов Миллера — Рабина = {rounds}")
    while True:
        attempt += 1
        if rng_log is not None:
            _emit(rng_log, f"Попытка {attempt}: случайная часть {bits}-битного кандидата в диапазоне [0, {high_bit})")
        candidate = high_bit + _randbelow(rng, high_bit, rng_log)
        candidate |= 1
        _emit(log, f"Попытка {attempt}: независимый кандидат p = {candidate}; старший бит установлен, число нечётное")
        if candidate.bit_length() != bits:
            raise RuntimeError("Внутренняя ошибка: битность кандидата не совпадает с заданной")
        if require_3mod4 and candidate % 4 != 3:
            _emit(log, f"Попытка {attempt}: p mod 4 = {candidate % 4} != 3, кандидат отклонён")
            continue
        rejected = False
        for prime in small_primes:
            if candidate == prime:
                _emit(log, f"Малопростой отсев: p = {prime} само является малым простым")
                break
            if prime * prime > candidate:
                break
            if candidate % prime == 0:
                _emit(log, f"Малопростой отсев: {candidate} = {prime} * {candidate // prime}, кандидат отклонён")
                rejected = True
                break
        if rejected:
            continue
        _emit(log, "Малопростой отсев: малых простых делителей не найдено")
        if not miller_rabin(candidate, rounds=rounds, rng=rng, log=log):
            _emit(log, f"Попытка {attempt}: кандидат {candidate} не прошёл тест Миллера — Рабина")
            continue
        _emit(log, f"Вероятно простое: p = {candidate}; битность = {bits}, простота не гарантирована")
        return candidate


def factorize(
    n: int,
    max_iterations: int | None = 100_000,
    max_divisor: int | None = None,
    deadline: float | None = None,
    log: Log = None,
) -> FactorizationResult:
    """Раскладывает n пробным делением; deadline задаётся в шкале time.monotonic()."""
    _require_int("n", n)
    if n < 2:
        raise ValueError("n должно быть не меньше 2")
    if max_iterations is not None:
        _require_int("max_iterations", max_iterations)
        if max_iterations < 0:
            raise ValueError("max_iterations должно быть неотрицательным или None")
    if max_divisor is not None:
        _require_int("max_divisor", max_divisor)
        if max_divisor < 2:
            raise ValueError("max_divisor должно быть не меньше 2 или None")
    if deadline is not None and not isinstance(deadline, (int, float)):
        raise TypeError("deadline должно быть числом в шкале time.monotonic() или None")
    if log is not None and not callable(log):
        raise TypeError("log должен быть вызываемым объектом или None")
    journal: list[str] = []

    def write(message: str) -> None:
        journal.append(message)
        _emit(log, message)

    write(f"Факторизация пробным делением: n = {n}")
    factors: dict[int, int] = {}
    remaining = n
    divisor = 2
    iterations = 0
    stop_reason: str | None = None
    while remaining > 1 and divisor * divisor <= remaining:
        if max_iterations is not None and iterations >= max_iterations:
            stop_reason = f"достигнуто max_iterations = {max_iterations}"
            break
        if max_divisor is not None and divisor > max_divisor:
            stop_reason = f"достигнуто max_divisor = {max_divisor}"
            break
        if deadline is not None and monotonic() >= deadline:
            stop_reason = "истёк deadline"
            break
        iterations += 1
        remainder = remaining % divisor
        write(f"Проба {iterations}: {remaining} mod {divisor} = {remainder}")
        if remainder == 0:
            exponent = 0
            while remaining % divisor == 0:
                remaining //= divisor
                exponent += 1
                write(f"Деление: найден множитель {divisor}, остаток = {remaining}")
            factors[divisor] = exponent
            write(f"Простой множитель: {divisor}^{exponent}")
        divisor = 3 if divisor == 2 else divisor + 2
    if stop_reason is None:
        if remaining > 1:
            factors[remaining] = factors.get(remaining, 0) + 1
            write(f"Оставшийся множитель простой: {remaining}")
        write(f"Факторизация завершена: {factors}")
        return FactorizationResult(factors, True, iterations, journal)
    write(f"Факторизация не завершена: {stop_reason}; неразложенный остаток = {remaining}")
    return FactorizationResult(factors, False, iterations, journal)


def carmichael_check(
    n: int,
    max_iterations: int | None = 100_000,
    max_divisor: int | None = None,
    deadline: float | None = None,
    log: Log = None,
) -> CarmichaelResult:
    """Проверяет критерий Корсельта; None означает незавершённую факторизацию."""
    _require_int("n", n)
    if log is not None and not callable(log):
        raise TypeError("log должен быть вызываемым объектом или None")
    if n < 2:
        message = f"Не является числом Кармайкла: n = {n} меньше 2"
        _emit(log, message)
        return CarmichaelResult(False, {}, True, [message])
    heading = f"Проверка числа Кармайкла по критерию Корсельта: n = {n}"
    _emit(log, heading)
    factorization = factorize(n, max_iterations, max_divisor, deadline, log)
    journal = factorization.log
    journal.insert(0, heading)

    def write(message: str) -> None:
        journal.append(message)
        _emit(log, message)

    factors = factorization.factors
    if not factorization.complete:
        write("Проверка не завершена: полное разложение на простые множители не получено")
        return CarmichaelResult(None, factors, False, journal)
    if len(factors) == 1 and n in factors and factors[n] == 1:
        write(f"Не является числом Кармайкла: n = {n} простое, а требуется составное число")
        return CarmichaelResult(False, factors, True, journal)
    write(f"Число составное; разложение: {factors}")
    for prime, exponent in factors.items():
        if exponent != 1:
            write(f"Нарушена свобода от квадратов: {prime}^{exponent} делит {n}")
            write("Не является числом Кармайкла")
            return CarmichaelResult(False, factors, True, journal)
    write("Число свободно от квадратов: все простые множители имеют кратность 1")
    for prime in factors:
        divisor = prime - 1
        remainder = (n - 1) % divisor
        write(f"Условие Корсельта: (n - 1) mod (p - 1) = ({n} - 1) mod ({prime} - 1) = {remainder}")
        if remainder != 0:
            write(f"Условие не выполнено для p = {prime}: {remainder} != 0")
            write("Не является числом Кармайкла")
            return CarmichaelResult(False, factors, True, journal)
        write(f"Условие выполнено для p = {prime}: {n - 1} делится на {divisor}")
    write(f"Число Кармайкла: n = {n} удовлетворяет всем условиям критерия Корсельта")
    return CarmichaelResult(True, factors, True, journal)


def bytes_to_bits(data: bytes | bytearray | memoryview) -> list[int]:
    """Преобразует байты в биты, старший бит каждого байта идёт первым."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("data должно быть bytes, bytearray или memoryview")
    raw = bytes(data)
    return [(byte >> shift) & 1 for byte in raw for shift in range(7, -1, -1)]


def bits_to_bytes(bits: Iterable[int]) -> bytes:
    """Собирает биты в байты; количество битов должно делиться на 8."""
    try:
        values = tuple(bits)
    except TypeError as exc:
        raise TypeError("bits должно быть итерируемой последовательностью битов") from exc
    if len(values) % 8:
        raise ValueError("Количество битов должно делиться на 8")
    result = bytearray()
    for offset in range(0, len(values), 8):
        byte = 0
        for bit in values[offset:offset + 8]:
            _require_int("bit", bit)
            if bit not in (0, 1):
                raise ValueError("Каждый бит должен быть равен 0 или 1")
            byte = (byte << 1) | bit
        result.append(byte)
    return bytes(result)

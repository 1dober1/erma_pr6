"""Демонстрации отказа от авторства и повторного использования k."""

from dataclasses import dataclass

from guillou_quisquater import GQPrivateKey, GQKeyPair, sign_bytes, verify_bytes
from number_theory import extended_gcd, gcd, inverse, mod_pow


def quiet(message):
    pass


@dataclass(frozen=True)
class AttackResult:
    succeeded: bool
    summary: str
    recovered_a: int | None = None


def sender_repudiation(message, signature, trusted_public, log=quiet):
    log("=== АТАКА ОТПРАВИТЕЛЯ: ОТКАЗ ОТ АВТОРСТВА ===")
    log("Отправитель отрицает авторство; проверяется сохранённая подпись ранее подтверждённым ключом")
    valid = verify_bytes(message.encode("utf-8"), signature, trusted_public, log)
    log("Отказ опровергнут при доверии к открытому ключу" if valid else "Сохранённая подпись не подтверждена")
    return AttackResult(not valid, "Подпись подтверждена" if valid else "Подпись не подтверждена")


def _signed_pow(value, exponent, modulus):
    if exponent >= 0:
        return mod_pow(value, exponent, modulus)
    return mod_pow(inverse(value, modulus), -exponent, modulus)


def reuse_gq_nonce(first_message, second_message, keys, rng, log=quiet):
    log("=== УЧЕБНАЯ АТАКА: ПОВТОРНОЕ ИСПОЛЬЗОВАНИЕ k GQ ===")
    if first_message == second_message:
        raise ValueError("Сообщения должны различаться")
    n, e = keys.public.n, keys.public.e
    while True:
        k = rng.randrange(2, n)
        if gcd(k, n) == 1:
            break
    first = sign_bytes(first_message.encode("utf-8"), keys, rng, log, k=k)
    second = sign_bytes(second_message.encode("utf-8"), keys, rng, log, k=k)
    if first.l == second.l:
        raise ValueError("Хеши вызовов совпали; повторите демонстрацию с другим сообщением")
    log(f"Общий k = {k} использован намеренно только в этом сценарии атаки")
    log(f"Подпись 1: s1 = {first.s}, l1 = {first.l}")
    log(f"Подпись 2: s2 = {second.s}, l2 = {second.l}")
    s2_inverse = inverse(second.s, n, log)
    R = first.s * s2_inverse % n
    difference = first.l - second.l
    log(f"R = s1 * inverse(s2, n) mod n = {first.s} * {s2_inverse} mod {n} = {R}")
    log(f"R = a^(l1-l2) mod n; d = l1-l2 = {difference}")
    common = gcd(difference, e)
    log(f"НОД(d, e) = НОД({difference}, {e}) = {common}")
    if common != 1:
        raise ValueError("НОД(l1-l2, e) ≠ 1; повторите с другими сообщениями")
    g, u, v = extended_gcd(difference, e, log=log)
    if g != 1:
        raise ArithmeticError("Не удалось получить коэффициенты Безу")
    log(f"Расширенный Евклид: ({u})*d + ({v})*e = 1")
    public_a_e = inverse(keys.public.J, n, log)
    log(f"J^(-1) mod n = a^e mod n = {public_a_e}")
    from_R = _signed_pow(R, u, n)
    from_public = _signed_pow(public_a_e, v, n)
    recovered = from_R * from_public % n
    log(f"a = R^u * (J^(-1))^v mod n")
    log(f"a = {from_R} * {from_public} mod {n} = {recovered}")
    if recovered != keys.private.a:
        raise ArithmeticError("Восстановленный параметр не совпал с секретным a")
    forged_keys = GQKeyPair(keys.public, GQPrivateKey(recovered, keys.private.p, keys.private.q))
    forged_message = "Подпись создана после восстановления секретного параметра"
    forged_signature = sign_bytes(forged_message.encode("utf-8"), forged_keys, rng, log)
    verified = verify_bytes(forged_message.encode("utf-8"), forged_signature, keys.public, log)
    log(f"Проверка новой подписи открытым ключом отправителя: {verified}")
    return AttackResult(verified, "Секретный параметр восстановлен", recovered)

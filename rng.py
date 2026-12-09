"""Учебный генератор случайных чисел на основе системных измерений."""

from collections.abc import Callable
from dataclasses import dataclass
import os
import platform
import struct
import sys
import threading
import time

from number_theory import gcd
from sha256 import sha256


@dataclass(frozen=True)
class SystemProfile:
    """Параметры процессора, среды Python и бинарной упаковки."""

    architecture: str
    python_bits: int
    word_bytes: int
    word_bits: int
    binary_format: str

    def blocks_for(self, bits: int) -> int:
        _check_nonnegative(bits, "bits")
        return (bits + 255) // 256

    def words_for(self, bits: int) -> int:
        _check_nonnegative(bits, "bits")
        return (bits + self.word_bits - 1) // self.word_bits

    def summary_lines(self, bits: int) -> list[str]:
        _check_nonnegative(bits, "bits")
        return [
            f"Архитектура процессора: {self.architecture}",
            f"Разрядность среды Python: {self.python_bits} бит",
            f"Машинное слово: {self.word_bytes} байт ({self.word_bits} бит)",
            f"Формат бинарной упаковки struct: {self.binary_format}",
            f"Размер генерируемого числа: {bits} бит",
            f"Необходимо блоков SHA-256: {self.blocks_for(bits)}",
            f"Необходимо машинных слов: {self.words_for(bits)}",
        ]


def _check_nonnegative(value: int, name: str) -> None:
    if type(value) is not int:
        raise TypeError(f"{name} должен быть целым числом")
    if value < 0:
        raise ValueError(f"{name} не должен быть отрицательным")


def detect_system_profile() -> SystemProfile:
    """Определяет архитектуру и формат упаковки машинного слова."""
    word_bytes = struct.calcsize("P")
    if word_bytes not in (4, 8):
        raise RuntimeError(f"Неподдерживаемый размер машинного слова: {word_bytes} байт")
    byte_order = "<" if sys.byteorder == "little" else ">"
    word_code = "Q" if word_bytes == 8 else "I"
    return SystemProfile(
        architecture=platform.machine() or platform.processor() or "неизвестно",
        python_bits=word_bytes * 8,
        word_bytes=word_bytes,
        word_bits=word_bytes * 8,
        binary_format=byte_order + word_code,
    )


def _write_log(log: Callable[[str], None] | None, message: str) -> None:
    if log is not None:
        log(message)


class SystemRandom:
    """Хранит состояние SHA-256 и счётчик; доступ к ним защищён блокировкой."""

    def __init__(self, measurement_count: int = 32, profile: SystemProfile | None = None) -> None:
        if type(measurement_count) is not int:
            raise TypeError("measurement_count должен быть целым числом")
        if measurement_count < 1:
            raise ValueError("measurement_count должен быть положительным")
        self.profile = profile if profile is not None else detect_system_profile()
        self.measurement_count = measurement_count
        self._word_mask = (1 << self.profile.word_bits) - 1
        self._state = bytes(32)
        self._counter = 0
        self._mouse_events: list[tuple[int, int, int, int]] = []
        self._last_mouse_timestamp: int | None = None
        self._lock = threading.RLock()
        self.collect_measurements()

    def _pack_values(self, values: list[int]) -> bytes:
        return b"".join(
            struct.pack(self.profile.binary_format, value & self._word_mask)
            for value in values
        )

    def _measure_system(self, count: int) -> list[int]:
        values: list[int] = []
        while len(values) < count:
            wall_start = time.time_ns()
            performance_start = time.perf_counter_ns()
            process_start = time.process_time_ns()
            pid = os.getpid()
            work = (wall_start ^ performance_start ^ process_start ^ pid) & self._word_mask
            for step in range(16):
                work = ((work << 5) ^ (work >> 3) ^ (step * 0x9E3779B1)) & self._word_mask
            wall_end = time.time_ns()
            performance_end = time.perf_counter_ns()
            process_end = time.process_time_ns()
            measurements = (
                wall_start,
                wall_end,
                performance_start,
                performance_end,
                process_start,
                process_end,
                performance_end - performance_start,
                process_end - process_start,
                work,
                pid,
            )
            values.extend(measurements[:count - len(values)])
        return values

    def _mix_measurements(self, values: list[int], log: Callable[[str], None] | None) -> None:
        packed = self._pack_values(values)
        _write_log(log, f"Бинарное представление ({self.profile.binary_format}), hex: {packed.hex()}")
        _write_log(log, f"Состояние до смешивания: {self._state.hex()}")
        counter = self._counter
        self._state = sha256(b"\x01" + self._state + counter.to_bytes(16, "big") + packed)
        self._counter = counter + 1
        _write_log(log, f"Начальное состояние генератора: {self._state.hex()}")
        _write_log(log, f"Счётчик после смешивания: {self._counter}")

    def collect_measurements(
        self,
        count: int | None = None,
        log: Callable[[str], None] | None = None,
    ) -> list[int]:
        """Собирает системные значения и события мыши и обновляет состояние."""
        if count is None:
            count = self.measurement_count
        if type(count) is not int:
            raise TypeError("count должен быть целым числом")
        if count < 1:
            raise ValueError("count должен быть положительным")

        with self._lock:
            _write_log(
                log,
                "Источники: time_ns, perf_counter_ns, process_time_ns, джиттер последовательных "
                "операций, PID и события мыши",
            )
            system_values = self._measure_system(count)
            _write_log(log, "Полученные системные значения: " + ", ".join(map(str, system_values)))
            mouse_events = self._mouse_events
            self._mouse_events = []
            mouse_values = [value for event in mouse_events for value in event]
            if mouse_events:
                _write_log(log, f"События мыши (x, y, время, интервал): {mouse_events}")
            values = system_values + mouse_values
            _write_log(log, f"Количество системных измерений: {len(system_values)}")
            _write_log(log, f"Количество событий мыши: {len(mouse_events)}")
            _write_log(log, f"Общее количество значений: {len(values)}")
            self._mix_measurements(values, log)
            return values

    def add_mouse_event(self, x: int, y: int, timestamp: int | None = None) -> None:
        """Добавляет координаты, время события и интервал от предыдущего события."""
        if type(x) is not int or type(y) is not int:
            raise TypeError("x и y должны быть целыми числами")
        if timestamp is None:
            timestamp = time.time_ns()
        elif type(timestamp) is not int:
            raise TypeError("timestamp должен быть целым числом")
        with self._lock:
            interval = 0 if self._last_mouse_timestamp is None else timestamp - self._last_mouse_timestamp
            if len(self._mouse_events) == 256:
                self._mouse_events.pop(0)
            self._mouse_events.append((x, y, timestamp, interval))
            self._last_mouse_timestamp = timestamp

    def _random_bits(
        self,
        bits: int,
        log: Callable[[str], None] | None,
        set_top_bit: bool,
    ) -> int:
        with self._lock:
            for line in self.profile.summary_lines(bits):
                _write_log(log, line)
            self.collect_measurements(log=log)
            block_count = self.profile.blocks_for(bits)
            blocks: list[bytes] = []
            for block_index in range(block_count):
                counter = self._counter
                self._state = sha256(b"\x02" + self._state + counter.to_bytes(16, "big"))
                self._counter = counter + 1
                blocks.append(self._state)
                _write_log(
                    log,
                    f"Блок {block_index + 1}/{block_count}: счётчик = {counter}, "
                    f"SHA-256 = {self._state.hex()}",
                )
            value = int.from_bytes(b"".join(blocks), "big") >> (block_count * 256 - bits)
            if set_top_bit:
                value |= 1 << (bits - 1)
            _write_log(log, f"Полученное число: {value}")
            _write_log(log, f"Заданная битность: {bits}; фактическая битность: {value.bit_length()}")
            return value

    def randbits(self, bits: int, log: Callable[[str], None] | None = None) -> int:
        """Возвращает число точной битности; старший бит всегда установлен."""
        _check_nonnegative(bits, "bits")
        if bits == 0:
            _write_log(log, "Полученное число: 0; заданная битность: 0")
            return 0
        return self._random_bits(bits, log, set_top_bit=True)

    def randbelow(self, limit: int, log: Callable[[str], None] | None = None) -> int:
        """Возвращает значение от 0 до limit - 1 методом отбрасывания."""
        if type(limit) is not int:
            raise TypeError("limit должен быть целым числом")
        if limit <= 0:
            raise ValueError("limit должен быть положительным")
        if limit == 1:
            _write_log(log, "Диапазон [0, 1): полученное число 0, битность 0")
            return 0

        bits = (limit - 1).bit_length()
        attempt = 0
        while True:
            attempt += 1
            candidate = self._random_bits(bits, log, set_top_bit=False)
            accepted = candidate < limit
            _write_log(
                log,
                f"Попытка {attempt}: candidate = {candidate}, limit = {limit}, "
                f"принято = {accepted}",
            )
            if accepted:
                return candidate

    def randrange(
        self,
        start: int,
        stop: int,
        log: Callable[[str], None] | None = None,
    ) -> int:
        """Возвращает значение из полуинтервала [start, stop)."""
        if type(start) is not int or type(stop) is not int:
            raise TypeError("start и stop должны быть целыми числами")
        if stop <= start:
            raise ValueError("stop должен быть больше start")
        value = start + self.randbelow(stop - start, log=log)
        _write_log(log, f"Итог для [{start}, {stop}): {value}; битность: {value.bit_length()}")
        return value

    def randodd(self, bits: int, log: Callable[[str], None] | None = None) -> int:
        """Возвращает нечётное число точной заданной битности."""
        _check_nonnegative(bits, "bits")
        if bits == 0:
            raise ValueError("Нечётное число не может иметь нулевую битность")
        value = self.randbits(bits, log=log) | 1
        _write_log(log, f"Нечётное число: {value}; битность: {value.bit_length()}")
        return value

    def coprime(self, modulus: int, log: Callable[[str], None] | None = None) -> int:
        """Возвращает r из [1, modulus), для которого НОД(r, modulus) = 1."""
        if type(modulus) is not int:
            raise TypeError("modulus должен быть целым числом")
        if modulus <= 1:
            raise ValueError("modulus должен быть больше 1")
        attempt = 0
        while True:
            attempt += 1
            candidate = self.randbelow(modulus - 1, log=log) + 1
            divisor = gcd(candidate, modulus)
            _write_log(
                log,
                f"Проверка взаимной простоты {attempt}: НОД({candidate}, {modulus}) = {divisor}",
            )
            if divisor == 1:
                return candidate

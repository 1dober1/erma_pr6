"""Two-window Tkinter interface for the local cryptographic demonstration."""

import copy
import queue
import threading
import tkinter as tk
from datetime import datetime
from tkinter import filedialog, messagebox, simpledialog
from tkinter.scrolledtext import ScrolledText
from tkinter import ttk

import attacks
import goldwasser_micali as gm
import guillou_quisquater as gq
import number_theory as nt
from rng import SystemRandom, detect_system_profile
from sha256 import sha256_hex


LOG_CATEGORIES = (
    "Все операции", "Ключи", "Генератор случайных чисел", "Простые числа",
    "Числа Кармайкла", "Сообщения", "Атаки",
)
PRIME_TESTS = {"Ферма": nt.fermat, "Миллер–Рабин": nt.miller_rabin, "Соловей–Штрассен": nt.solovay_strassen}


def set_text(widget, value):
    state = str(widget.cget("state"))
    widget.configure(state="normal")
    widget.delete("1.0", "end")
    widget.insert("1.0", value)
    widget.configure(state=state)


def append_log_line(widget, message):
    widget.configure(state="normal")
    widget.insert("end", message + "\n")
    widget.see("end")
    widget.configure(state="disabled")


def public_text(keys):
    if not keys:
        return "Открытые ключи не получены"
    return (
        f"Goldwasser–Micali\nn = {keys['gm'].n}\nx = {keys['gm'].x}\n\n"
        f"Guillou–Quisquater\nn = {keys['gq'].n}\ne = {keys['gq'].e}\nJ = {keys['gq'].J}"
    )


class Application:
    def __init__(self):
        self.events = queue.Queue()
        self.sender = ParticipantWindow(self, tk.Tk(), "Отправитель")
        self.receiver = ParticipantWindow(self, tk.Toplevel(self.sender.window), "Получатель")
        screen_width = self.sender.window.winfo_screenwidth()
        screen_height = self.sender.window.winfo_screenheight()
        width = max(680, min(820, (screen_width - 60) // 2))
        height = max(620, min(760, screen_height - 100))
        self.sender.window.geometry(f"{width}x{height}+20+30")
        self.receiver.window.geometry(f"{width}x{height}+{width + 30}+30")
        self.sender.peer = self.receiver
        self.receiver.peer = self.sender
        self.mediator = None
        self.sender.window.protocol("WM_DELETE_WINDOW", self.close)
        self.receiver.window.protocol("WM_DELETE_WINDOW", self.close)
        self.sender.window.after(50, self.process_events)
        self.log(self.sender, "Ключи", "До выбора битности определены параметры среды выполнения")
        for line in detect_system_profile().summary_lines(160):
            self.log(self.sender, "Генератор случайных чисел", line)
            self.log(self.receiver, "Генератор случайных чисел", line)

    def log(self, participant, category, message):
        self.events.put(("log", participant, category, str(message)))

    def process_events(self):
        try:
            for _ in range(2000):
                event = self.events.get_nowait()
                if event[0] == "log":
                    _, participant, category, message = event
                    participant.append_log(category, message)
                elif event[0] == "task":
                    _, owner, revision, callback, result, error = event
                    owner.finish_task()
                    category = "Атаки" if owner == self.mediator else "Сообщения"
                    if revision is not None and revision != owner.message_revision:
                        owner.log(category, "Данные изменились. Результат фоновой операции не применён")
                        if owner is not self.mediator:
                            owner.record_event("Данные изменились. Результат вычисления отброшен")
                        continue
                    if error is None:
                        callback(result)
                    else:
                        owner.log(category, f"ОШИБКА: {error}")
                        if owner is not self.mediator:
                            owner.record_event("Ошибка вычисления")
                        messagebox.showerror("Ошибка", str(error), parent=owner.window)
        except queue.Empty:
            pass
        if self.sender.window.winfo_exists():
            self.sender.window.after(50, self.process_events)

    def run_task(self, owner, function, callback, message_bound=False):
        if not owner.begin_task():
            return
        revision = owner.message_revision if message_bound else None
        def worker():
            try:
                result = function()
                error = None
            except Exception as exc:
                result, error = None, exc
            self.events.put(("task", owner, revision, callback, result, error))
        threading.Thread(target=worker, daemon=True).start()

    def transfer_keys(self, source):
        if not source.gm_keys or not source.gq_keys:
            messagebox.showwarning("Ключи", "Сначала сгенерируйте обе пары ключей", parent=source.window)
            return
        actual = source.public_keys()
        if self.mediator:
            self.mediator.observe_keys(source.role, actual)
        delivered = actual
        if self.mediator and self.mediator.intercept.get() and self.mediator.substitute.get():
            if not self.mediator.gm_keys or not self.mediator.gq_keys:
                messagebox.showwarning("Посредник", "Сначала сгенерируйте ключи посредника", parent=source.window)
                return
            delivered = self.mediator.public_keys()
            self.mediator.log("Атаки", f"Перехвачена передача: {source.role} → {source.peer.role}")
            self.mediator.log("Атаки", f"Открытые ключи {source.role} заменены ключами посредника")
            source.log("Атаки", "Передача перехвачена посредником: получателю отправлены подменённые открытые ключи")
        source.peer.receive_public_keys(delivered)
        source.record_event("Открытые ключи переданы")
        source.peer.record_event("Открытые ключи получены")
        source.log("Ключи", f"Открытые ключи переданы участнику «{source.peer.role}»; закрытые ключи не передавались")
        source.peer.log("Ключи", f"Получены открытые ключи участника «{source.role}»")

    def deliver_packet(self, packet):
        if self.mediator and self.mediator.intercept.get():
            self.mediator.accept_packet(packet)
        else:
            self.receiver.receive_packet(packet)

    def open_mediator(self):
        if self.mediator is None:
            self.mediator = MediatorWindow(self, tk.Toplevel(self.sender.window))
        self.mediator.window.deiconify()
        self.mediator.window.lift()

    def run(self):
        self.sender.window.mainloop()

    def close(self):
        self.sender.window.destroy()


class ParticipantWindow:
    def __init__(self, app, window, role):
        self.app = app
        self.window = window
        self.role = role
        self.peer = None
        self.rng = SystemRandom()
        self.gm_keys = None
        self.gq_keys = None
        self.peer_keys = None
        self.packet = None
        self.decrypted_text = None
        self.computed_hash = ""
        self.last_verified = None
        self.hash_text = None
        self.encryption_key = None
        self.signature = None
        self.ciphertext = None
        self.digest = ""
        self.detailed_hash = tk.BooleanVar(value=False)
        self.detailed_keys = tk.BooleanVar(value=False)
        self.detailed_primes = tk.BooleanVar(value=False)
        self.message_revision = 0
        self.busy = False
        self.logs = {name: [] for name in LOG_CATEGORIES}
        self.window.title(f"{role} — GM + GQ + SHA-256")
        self.window.minsize(680, 620)
        self.status = tk.StringVar(value="Готово")
        self.key_status = tk.StringVar(value="Ключи не созданы")
        self.notebook = ttk.Notebook(window)
        self.notebook.pack(fill="both", expand=True, padx=6, pady=6)
        self.build_message_tab()
        self.build_keys_tab()
        self.build_rng_tab()
        self.build_prime_tab()
        self.build_carmichael_tab()
        self.build_attacks_tab()
        self.build_log_tab()
        ttk.Label(window, textvariable=self.status, relief="sunken", anchor="w").pack(
            side="bottom", fill="x", padx=6, pady=(0, 6), before=self.notebook)
        events = ttk.Labelframe(window, text="События")
        events.pack(side="bottom", fill="x", padx=6, pady=(0, 6), before=self.notebook)
        self.event_log = ScrolledText(events, height=3, wrap="word", state="disabled")
        self.event_log.pack(fill="x")
        window.bind("<Motion>", self.mouse_moved, add="+")

    def public_keys(self):
        return {"gm": self.gm_keys.public, "gq": self.gq_keys.public}

    def log(self, category, message):
        self.app.log(self, category, message)

    def record_event(self, message):
        now = datetime.now()
        append_log_line(self.event_log, f"{now.hour}:{now.minute:02d} - {message}")

    def append_log(self, category, message):
        for target in (category, "Все операции"):
            self.logs[target].append(message)
        if self.log_category.get() in (category, "Все операции"):
            append_log_line(self.log_text, message)
        if category == "Простые числа":
            append_log_line(self.prime_log, message)
        elif category == "Числа Кармайкла":
            append_log_line(self.carmichael_log, message)

    def begin_task(self):
        if self.busy:
            messagebox.showinfo("Вычисление", "Дождитесь завершения текущей операции", parent=self.window)
            return False
        self.busy = True
        self.status.set("Вычисление выполняется в фоновом потоке…")
        return True

    def finish_task(self):
        self.busy = False
        self.status.set("Готово")

    def mouse_moved(self, event):
        self.rng.add_mouse_event(event.x_root, event.y_root)

    def make_tab(self, title):
        frame = ttk.Frame(self.notebook, padding=8)
        self.notebook.add(frame, text=title)
        return frame

    def build_message_tab(self):
        tab = self.make_tab("Сообщение")
        tab.columnconfigure(0, weight=1)
        if self.role == "Отправитель":
            ttk.Label(tab, text="Исходное сообщение").grid(row=0, column=0, sticky="w")
            self.source_text = tk.Text(tab, height=4, wrap="word")
            self.source_text.grid(row=1, column=0, sticky="ew")
            self.source_text.insert("1.0", "Привет! Это подписанное и зашифрованное сообщение.")
            self.source_text.edit_modified(False)
            self.source_text.bind("<<Modified>>", self.message_changed)
            buttons = ttk.Frame(tab)
            buttons.grid(row=2, column=0, sticky="ew", pady=5)
            for title, command in (("1. Вычислить SHA-256", self.calculate_hash),
                                   ("2. Создать подпись GQ", self.create_signature),
                                   ("3. Зашифровать GM", self.encrypt_message),
                                   ("4. Передать получателю", self.send_message)):
                ttk.Button(buttons, text=title, command=command).pack(side="left", padx=2)
            ttk.Checkbutton(tab, text="Подробный журнал SHA-256: слова и 64 раунда",
                            variable=self.detailed_hash).grid(row=3, column=0, sticky="w")
            self.hash_value = ScrolledText(tab, height=2, wrap="char", state="disabled")
            self.hash_value.grid(row=4, column=0, sticky="ew")
            ttk.Label(tab, text="Цифровая подпись GQ: s и l (полные значения)").grid(row=5, column=0, sticky="w")
            self.signature_value = ScrolledText(tab, height=5, wrap="char", state="disabled")
            self.signature_value.grid(row=6, column=0, sticky="ew")
            ttk.Label(tab, text="Шифртекст GM: последовательность целых чисел, по одному на бит").grid(
                row=7, column=0, sticky="w")
            self.cipher_value = ScrolledText(tab, height=13, wrap="char", state="disabled")
            self.cipher_value.grid(row=8, column=0, sticky="nsew")
            tab.rowconfigure(8, weight=1)
        else:
            ttk.Label(tab, text="Полученный шифртекст GM").grid(row=0, column=0, sticky="w")
            self.cipher_value = ScrolledText(tab, height=8, wrap="char", state="disabled")
            self.cipher_value.grid(row=1, column=0, sticky="nsew")
            ttk.Label(tab, text="Полученный SHA-256").grid(row=2, column=0, sticky="w")
            self.hash_value = ScrolledText(tab, height=2, wrap="char", state="disabled")
            self.hash_value.grid(row=3, column=0, sticky="ew")
            ttk.Label(tab, text="Полученная подпись GQ").grid(row=4, column=0, sticky="w")
            self.signature_value = ScrolledText(tab, height=4, wrap="char", state="disabled")
            self.signature_value.grid(row=5, column=0, sticky="ew")
            buttons = ttk.Frame(tab)
            buttons.grid(row=6, column=0, sticky="ew", pady=5)
            for title, command in (("1. Расшифровать", self.decrypt_message),
                                   ("2. Вычислить хеш", self.calculate_received_hash),
                                   ("3. Сравнить хеши", self.compare_hashes),
                                   ("4. Проверить подпись", self.verify_signature)):
                ttk.Button(buttons, text=title, command=command).pack(side="left", padx=2)
            ttk.Label(tab, text="Восстановленное сообщение").grid(row=7, column=0, sticky="w")
            self.restored_text = tk.Text(tab, height=4, wrap="word", state="disabled")
            self.restored_text.grid(row=8, column=0, sticky="ew")
            ttk.Label(tab, text="SHA-256 восстановленного сообщения").grid(row=9, column=0, sticky="w")
            self.computed_hash_value = ScrolledText(tab, height=2, wrap="char", state="disabled")
            self.computed_hash_value.grid(row=10, column=0, sticky="ew")
            ttk.Checkbutton(tab, text="Подробный журнал SHA-256 и вычислений GM",
                            variable=self.detailed_hash).grid(row=11, column=0, sticky="w")
            self.decrypt_status = tk.StringVar(value="Расшифрование не выполнялось")
            self.hash_status = tk.StringVar(value="Хеши не сравнивались")
            self.signature_status = tk.StringVar(value="Подпись не проверялась")
            for variable in (self.decrypt_status, self.hash_status, self.signature_status):
                ttk.Label(tab, textvariable=variable, font=("TkDefaultFont", 10, "bold")).grid(sticky="w", pady=2)
            tab.rowconfigure(1, weight=1)

    def build_keys_tab(self):
        tab = self.make_tab("Ключи")
        controls = ttk.Frame(tab)
        controls.pack(fill="x")
        ttk.Label(controls, text="Битность p и q:").pack(side="left")
        self.key_bits = ttk.Combobox(controls, values=(136, 160, 192, 256, 384, 512), width=6, state="readonly")
        self.key_bits.set("160")
        self.key_bits.pack(side="left", padx=4)
        ttk.Button(controls, text="Сгенерировать независимые GM и GQ",
                   command=self.generate_keys).pack(side="left", padx=4)
        ttk.Button(controls, text="Передать открытые ключи",
                   command=lambda: self.app.transfer_keys(self)).pack(side="left", padx=4)
        ttk.Checkbutton(tab, text="Подробный журнал случайных параметров и проверки x",
                        variable=self.detailed_keys).pack(anchor="w")
        ttk.Label(tab, textvariable=self.key_status).pack(anchor="w", pady=4)
        panes = ttk.Panedwindow(tab, orient="horizontal")
        panes.pack(fill="both", expand=True)
        own = ttk.Labelframe(panes, text="Собственные открытые и закрытые ключи (только локально)")
        peer = ttk.Labelframe(panes, text="Полученные открытые ключи другого участника")
        panes.add(own, weight=1)
        panes.add(peer, weight=1)
        self.own_keys_text = ScrolledText(own, wrap="char", state="disabled")
        self.own_keys_text.pack(fill="both", expand=True)
        self.peer_keys_text = ScrolledText(peer, wrap="char", state="disabled")
        self.peer_keys_text.pack(fill="both", expand=True)
        set_text(self.own_keys_text, "Ключи не созданы")
        set_text(self.peer_keys_text, "Открытые ключи не получены")

    def build_rng_tab(self):
        tab = self.make_tab("Генератор случайных чисел")
        profile = detect_system_profile()
        text = "\n".join(profile.summary_lines(int(self.key_bits.get())))
        set_text_widget = ScrolledText(tab, height=9, wrap="word")
        set_text_widget.pack(fill="x")
        set_text_widget.insert("1.0", text)
        controls = ttk.Frame(tab)
        controls.pack(fill="x", pady=5)
        ttk.Label(controls, text="Битность числа:").pack(side="left")
        self.rng_bits = ttk.Spinbox(controls, from_=1, to=4096, width=8)
        self.rng_bits.set("64")
        self.rng_bits.pack(side="left", padx=4)
        ttk.Button(controls, text="Сформировать случайное число", command=self.generate_random).pack(side="left")
        self.random_value = ScrolledText(tab, wrap="char")
        self.random_value.pack(fill="both", expand=True)
        ttk.Label(tab, text="Источники: системные таймеры, время операций, координаты и интервалы событий мыши.\n"
                            "Генератор учебный; доказанная криптографическая стойкость не заявляется.").pack(anchor="w")

    def build_prime_tab(self):
        tab = self.make_tab("Простые числа")
        controls = ttk.Frame(tab)
        controls.pack(fill="x")
        ttk.Label(controls, text="Число n:").pack(side="left")
        self.prime_number = ttk.Entry(controls, width=28)
        self.prime_number.insert(0, "561")
        self.prime_number.pack(side="left", padx=3)
        ttk.Label(controls, text="Биты:").pack(side="left")
        self.prime_bits = ttk.Spinbox(controls, from_=2, to=512, width=5)
        self.prime_bits.set("32")
        self.prime_bits.pack(side="left")
        ttk.Button(controls, text="Сгенерировать число",
                   command=self.generate_prime_candidate).pack(side="left", padx=3)
        ttk.Label(controls, text="Раунды:").pack(side="left")
        self.prime_rounds = ttk.Spinbox(controls, from_=1, to=128, width=4)
        self.prime_rounds.set("16")
        self.prime_rounds.pack(side="left")
        buttons = ttk.Frame(tab)
        buttons.pack(fill="x", pady=4)
        for name in PRIME_TESTS:
            ttk.Button(buttons, text=name, command=lambda n=name: self.run_prime_tests(n)).pack(side="left", padx=2)
        ttk.Button(buttons, text="Все тесты", command=lambda: self.run_prime_tests("Все")).pack(side="left", padx=2)
        ttk.Checkbutton(tab, text="Подробные шаги возведения в степень и вычисления символа Якоби",
                        variable=self.detailed_primes).pack(anchor="w")
        self.prime_results = ttk.Treeview(tab, columns=("test", "verdict"), show="headings", height=3)
        self.prime_results.heading("test", text="Тест")
        self.prime_results.heading("verdict", text="Результат")
        self.prime_results.column("test", width=180)
        self.prime_results.pack(fill="x")
        self.prime_log = ScrolledText(tab, wrap="word", state="disabled")
        self.prime_log.pack(fill="both", expand=True, pady=(4, 0))

    def build_carmichael_tab(self):
        tab = self.make_tab("Числа Кармайкла")
        controls = ttk.Frame(tab)
        controls.pack(fill="x")
        ttk.Label(controls, text="Число n:").pack(side="left")
        self.carmichael_number = ttk.Entry(controls, width=30)
        self.carmichael_number.insert(0, "561")
        self.carmichael_number.pack(side="left", padx=4)
        ttk.Button(controls, text="Проверить по критерию Корсельта", command=self.check_carmichael).pack(side="left")
        examples = ttk.Frame(tab)
        examples.pack(fill="x", pady=4)
        ttk.Label(examples, text="Примеры:").pack(side="left")
        for value in (561, 1105, 1729, 2465):
            ttk.Button(examples, text=str(value),
                       command=lambda v=value: self.set_carmichael(v)).pack(side="left", padx=2)
        ttk.Button(examples, text="561 и тест Ферма, основание 2",
                   command=self.demo_561).pack(side="left", padx=8)
        self.carmichael_log = ScrolledText(tab, wrap="word", state="disabled")
        self.carmichael_log.pack(fill="both", expand=True)

    def build_attacks_tab(self):
        tab = self.make_tab("Атаки")
        ttk.Label(tab, text="Атаки выполняются на текущих данных приложения. Специальные режимы отмечаются в журнале.",
                  wraplength=740).pack(anchor="w", pady=(0, 8))
        if self.role == "Отправитель":
            ttk.Button(tab, text="Подписать одно сообщение и отправить другое",
                       command=self.attack_switch).pack(fill="x", pady=3)
            ttk.Button(tab, text="Отказ от авторства ранее проверенного сообщения",
                       command=self.attack_repudiation).pack(fill="x", pady=3)
            ttk.Button(tab, text="Повторное использование k в двух подписях GQ",
                       command=self.attack_nonce_reuse).pack(fill="x", pady=3)
            ttk.Button(tab, text="Открыть окно посредника", command=self.app.open_mediator).pack(fill="x", pady=3)
        else:
            ttk.Button(tab, text="Изменить сообщение и пересчитать хеш",
                       command=self.attack_tamper).pack(fill="x", pady=3)
            ttk.Button(tab, text="Подписать сообщение собственным ключом от имени отправителя",
                       command=self.attack_forge).pack(fill="x", pady=3)
        ttk.Label(tab, text="Прямой обмен открытыми ключами не подтверждает их принадлежность участнику.\n"
                            "Передаваемый открытый хеш предназначен только для учебной демонстрации.",
                  wraplength=740).pack(anchor="w", pady=8)

    def build_log_tab(self):
        tab = self.make_tab("Ход вычислений")
        controls = ttk.Frame(tab)
        controls.pack(fill="x")
        ttk.Label(controls, text="Категория:").pack(side="left")
        self.log_category = ttk.Combobox(controls, values=LOG_CATEGORIES, state="readonly", width=30)
        self.log_category.set("Все операции")
        self.log_category.pack(side="left", padx=4)
        self.log_category.bind("<<ComboboxSelected>>", lambda event: self.refresh_log())
        ttk.Button(controls, text="Очистить журнал", command=self.clear_log).pack(side="left", padx=4)
        ttk.Button(controls, text="Сохранить журнал…", command=self.save_log).pack(side="left", padx=4)
        self.log_text = ScrolledText(tab, wrap="none", state="disabled")
        self.log_text.pack(fill="both", expand=True, pady=4)

    def refresh_log(self):
        set_text(self.log_text, "\n".join(self.logs[self.log_category.get()]))

    def clear_log(self):
        category = self.log_category.get()
        if category == "Все операции":
            for name in self.logs:
                self.logs[name].clear()
        else:
            self.logs[category].clear()
            self.logs["Все операции"] = [
                line for name, lines in self.logs.items() if name != "Все операции" for line in lines
            ]
        self.refresh_log()

    def save_log(self):
        if not messagebox.askyesno("Сохранение журнала",
                                   "Журнал может содержать закрытые ключи и одноразовые секреты. Продолжить?",
                                   parent=self.window):
            return
        path = filedialog.asksaveasfilename(parent=self.window, defaultextension=".txt",
                                            initialfile=f"{self.role}-журнал.txt",
                                            filetypes=(("Текстовый файл", "*.txt"),))
        if not path:
            return
        with open(path, "w", encoding="utf-8") as stream:
            for category in LOG_CATEGORIES[1:]:
                stream.write(f"\n===== {category} =====\n")
                stream.write("\n".join(self.logs[category]))
                stream.write("\n")
        self.status.set(f"Журнал сохранён: {path}")

    def generate_keys(self):
        bits = int(self.key_bits.get())
        detailed = self.detailed_keys.get()
        self.log("Ключи", f"=== ДИАГНОСТИКА СИСТЕМЫ ПЕРЕД ГЕНЕРАЦИЕЙ {bits}-БИТНЫХ p и q ===")
        for line in detect_system_profile().summary_lines(bits):
            self.log("Ключи", line)
        def operation():
            rng_log = (lambda line: self.log("Генератор случайных чисел", line)) if detailed else None
            gm_keys = gm.generate_keys(bits, self.rng, log=lambda line: self.log("Ключи", line),
                                       rng_log=rng_log, log_detail=detailed)
            gq_keys = gq.generate_keys(bits, self.rng, log=lambda line: self.log("Ключи", line), rng_log=rng_log)
            if gm_keys.private.p in (gq_keys.private.p, gq_keys.private.q) or gm_keys.private.q in (
                    gq_keys.private.p, gq_keys.private.q):
                raise ArithmeticError("Обнаружено повторное использование простых чисел; повторите генерацию")
            return gm_keys, gq_keys
        def completed(result):
            self.gm_keys, self.gq_keys = result
            self.peer_keys = None
            self.message_revision += 1
            if self.role == "Отправитель":
                self.reset_sender_message()
            else:
                self.reset_decryption("Расшифрование не выполнялось")
            self.key_status.set(f"Готово: GM p/q по {bits} бит; GQ p/q по {bits} бит; e GQ — 257 бит")
            text = public_text(self.public_keys()) + (
                f"\n\nЗакрытый ключ GM\np = {self.gm_keys.private.p}\nq = {self.gm_keys.private.q}"
                f"\n\nЗакрытые параметры GQ\na = {self.gq_keys.private.a}\n"
                f"p = {self.gq_keys.private.p}\nq = {self.gq_keys.private.q}"
            )
            set_text(self.own_keys_text, text)
            set_text(self.peer_keys_text, "Открытые ключи не получены")
            self.log("Ключи", "Генерация четырёх независимых простых чисел и двух пар ключей завершена")
            self.record_event("Сгенерированы ключи GM и GQ")
        self.app.run_task(self, operation, completed)

    def receive_public_keys(self, keys):
        self.peer_keys = copy.deepcopy(keys)
        set_text(self.peer_keys_text, public_text(self.peer_keys))
        self.message_revision += 1
        if self.role == "Отправитель":
            self.reset_encryption()
        else:
            self.reset_verification()

    def generate_random(self):
        bits = int(self.rng_bits.get())
        def operation():
            return self.rng.randbits(bits, log=lambda line: self.log("Генератор случайных чисел", line))
        def completed(value):
            set_text(self.random_value,
                     f"{value}\n\nДвоичное представление:\n{value:0{bits}b}\nБитность: {value.bit_length()}")
            self.record_event("Сгенерировано случайное число")
        self.app.run_task(self, operation, completed)

    def generate_prime_candidate(self):
        bits = int(self.prime_bits.get())
        def operation():
            return self.rng.randbits(bits, log=lambda line: self.log("Простые числа", line))
        def completed(value):
            self.prime_number.delete(0, "end")
            self.prime_number.insert(0, str(value))
        self.app.run_task(self, operation, completed)

    def run_prime_tests(self, selected):
        try:
            n = int(self.prime_number.get())
            rounds = int(self.prime_rounds.get())
        except ValueError:
            messagebox.showerror("Простые числа", "Введите целое число и число раундов", parent=self.window)
            return
        names = tuple(PRIME_TESTS) if selected == "Все" else (selected,)
        detailed = self.detailed_primes.get()
        def operation():
            results = []
            for name in names:
                self.log("Простые числа", f"\n=== {name.upper()}: n = {n} ===")
                verdict = PRIME_TESTS[name](n, rounds=rounds, rng=self.rng,
                                            log=lambda line: self.log("Простые числа", line), log_detail=detailed)
                if n < 2:
                    label = "Ни простое, ни составное"
                elif n in (2, 3):
                    label = "Простое"
                else:
                    label = "Вероятно простое" if verdict else "Составное"
                results.append((name, label))
            return results
        def completed(results):
            for row in self.prime_results.get_children():
                self.prime_results.delete(row)
            for name, verdict in results:
                self.prime_results.insert("", "end", values=(name, verdict))
            self.record_event(f"Завершена проверка простоты числа {n}")
        self.app.run_task(self, operation, completed)

    def set_carmichael(self, value):
        self.carmichael_number.delete(0, "end")
        self.carmichael_number.insert(0, str(value))

    def check_carmichael(self):
        try:
            n = int(self.carmichael_number.get())
        except ValueError:
            messagebox.showerror("Числа Кармайкла", "Введите целое число", parent=self.window)
            return
        def operation():
            return nt.carmichael_check(n, log=lambda line: self.log("Числа Кармайкла", line))
        def completed(result):
            verdict = result.result
            text = ("Проверка не завершена" if verdict is None else
                    "Число Кармайкла" if verdict else "Не является числом Кармайкла")
            self.log("Числа Кармайкла", f"ИТОГ: {text}")
            self.record_event(f"Проверка по Корсельту: {text.lower()}")
        self.app.run_task(self, operation, completed)

    def demo_561(self):
        def operation():
            nt.carmichael_check(561, log=lambda line: self.log("Числа Кармайкла", line))
            result = nt.fermat(561, bases=[2], log=lambda line: self.log("Числа Кармайкла", line))
            self.log("Числа Кармайкла", f"561 составное, но тест Ферма при a = 2 вернул: {result}")
        self.app.run_task(self, operation, lambda result: None)

    def message_changed(self, event):
        if not self.source_text.edit_modified():
            return
        self.source_text.edit_modified(False)
        self.message_revision += 1
        self.reset_sender_message()

    def reset_sender_message(self):
        self.hash_text = None
        self.digest = ""
        set_text(self.hash_value, "")
        self.reset_signature()

    def reset_signature(self):
        self.signature = None
        set_text(self.signature_value, "")
        self.reset_encryption()

    def reset_encryption(self):
        self.ciphertext = self.encryption_key = None
        set_text(self.cipher_value, "")

    def current_message(self):
        return self.source_text.get("1.0", "end-1c")

    def calculate_hash(self):
        message = self.current_message()
        self.message_revision += 1
        self.log("Сообщения", "=== SHA-256 ИСХОДНОГО СООБЩЕНИЯ ===")
        self.digest = sha256_hex(message.encode("utf-8"), log=lambda line: self.log("Сообщения", line),
                                 log_detail=self.detailed_hash.get())
        self.hash_text = message
        set_text(self.hash_value, self.digest)
        self.reset_signature()
        self.record_event("Вычислен SHA-256 исходного сообщения")

    def create_signature(self):
        message = self.current_message()
        if not self.gq_keys:
            messagebox.showwarning("Подпись", "Сначала сгенерируйте ключи GQ", parent=self.window)
            return
        if self.hash_text != message:
            messagebox.showwarning("Подпись", "Сначала вычислите SHA-256 текущего сообщения", parent=self.window)
            return
        keys = self.gq_keys
        def operation():
            return gq.sign_text(message, keys, self.rng, log=lambda line: self.log("Сообщения", line))
        def completed(signature):
            self.signature = signature
            set_text(self.signature_value, f"s = {signature.s}\nl = {signature.l}")
            self.reset_encryption()
            self.record_event("Создана подпись GQ")
        self.app.run_task(self, operation, completed, message_bound=True)

    def encrypt_message(self):
        message = self.current_message()
        if not self.peer_keys:
            messagebox.showwarning("Шифрование", "Сначала получите открытые ключи получателя", parent=self.window)
            return
        if self.signature is None or self.hash_text != message:
            messagebox.showwarning("Шифрование", "Сначала создайте подпись текущего сообщения", parent=self.window)
            return
        public = self.peer_keys["gm"]
        def operation():
            return gm.encrypt_text(message, public, self.rng, log=lambda line: self.log("Сообщения", line))
        def completed(ciphertext):
            self.ciphertext = ciphertext
            self.encryption_key = public
            set_text(self.cipher_value, "\n".join(map(str, ciphertext)))
            self.log("Сообщения", "Шифрование выполнено открытым ключом GM получателя")
            self.record_event("Сообщение зашифровано")
        self.app.run_task(self, operation, completed, message_bound=True)

    def send_message(self):
        message = self.current_message()
        if (self.hash_text != message or self.ciphertext is None or self.signature is None or not self.peer_keys
                or self.encryption_key != self.peer_keys["gm"]):
            messagebox.showwarning("Передача", "Хеш, подпись, шифртекст или открытый ключ не соответствуют сообщению",
                                   parent=self.window)
            return
        self.app.deliver_packet({"ciphertext": self.ciphertext, "digest": self.digest, "signature": self.signature})
        self.log("Сообщения", "Получателю переданы только шифртекст, SHA-256 и подпись (s, l)")
        self.record_event("Пакет отправлен")

    def receive_packet(self, packet):
        required = {"ciphertext", "digest", "signature"}
        if not isinstance(packet, dict) or set(packet) != required:
            raise ValueError("Получен некорректный пакет данных")
        if not isinstance(packet["ciphertext"], list) or not isinstance(packet["digest"], str):
            raise ValueError("Получен некорректный пакет данных")
        if len(packet["digest"]) != 64:
            raise ValueError("SHA-256 должен содержать 64 шестнадцатеричных символа")
        try:
            int(packet["digest"], 16)
        except ValueError as exc:
            raise ValueError("Полученный хеш содержит недопустимые символы") from exc
        if any(type(value) is not int for value in packet["ciphertext"]):
            raise ValueError("Элементы шифртекста должны быть целыми числами")
        if not isinstance(packet["signature"], gq.GQSignature):
            raise ValueError("Получена подпись неправильного формата")
        self.packet = copy.deepcopy(packet)
        self.message_revision += 1
        set_text(self.cipher_value, "\n".join(map(str, self.packet["ciphertext"])))
        set_text(self.hash_value, self.packet["digest"])
        set_text(self.signature_value, f"s = {self.packet['signature'].s}\nl = {self.packet['signature'].l}")
        self.reset_decryption("Получен пакет; расшифрование не выполнялось")
        self.log("Сообщения",
                 f"Получены {len(self.packet['ciphertext'])} элементов шифртекста, хеш и подпись")
        self.record_event("Получен пакет")

    def reset_decryption(self, status):
        self.decrypted_text = None
        self.computed_hash = ""
        set_text(self.restored_text, "")
        set_text(self.computed_hash_value, "")
        self.decrypt_status.set(status)
        self.hash_status.set("Хеши не сравнивались")
        self.reset_verification()

    def reset_verification(self):
        self.last_verified = None
        self.signature_status.set("Подпись не проверялась")

    def decrypt_message(self):
        if not self.packet or not self.gm_keys:
            messagebox.showwarning("Расшифрование", "Нужны полученный пакет и собственные ключи GM", parent=self.window)
            return
        ciphertext = tuple(self.packet["ciphertext"])
        keys = self.gm_keys
        detailed = self.detailed_hash.get()
        def operation():
            try:
                return gm.decrypt_text(ciphertext, keys, log=lambda line: self.log("Сообщения", line),
                                       log_detail=detailed)
            except ValueError as exc:
                return exc
        def completed(result):
            self.message_revision += 1
            if isinstance(result, ValueError):
                self.reset_decryption("Ошибка расшифрования")
                self.log("Сообщения", f"ОШИБКА РАСШИФРОВАНИЯ: {result}")
                self.record_event("Ошибка расшифрования")
                return
            self.reset_decryption("Расшифрование выполнено")
            self.decrypted_text = result
            set_text(self.restored_text, result)
            self.record_event("Сообщение расшифровано")
        self.app.run_task(self, operation, completed, message_bound=True)

    def calculate_received_hash(self):
        if self.decrypted_text is None:
            messagebox.showwarning("Хеш", "Сначала расшифруйте сообщение", parent=self.window)
            return
        self.computed_hash = sha256_hex(self.decrypted_text.encode("utf-8"),
                                        log=lambda line: self.log("Сообщения", line),
                                        log_detail=self.detailed_hash.get())
        set_text(self.computed_hash_value, self.computed_hash)
        self.hash_status.set("Хеши не сравнивались")
        self.record_event("Вычислен SHA-256 восстановленного сообщения")

    def compare_hashes(self):
        if not self.packet or not self.computed_hash:
            messagebox.showwarning("Хеш", "Сначала получите пакет и вычислите хеш восстановленного сообщения",
                                   parent=self.window)
            return
        matches = self.packet["digest"] == self.computed_hash
        status = "Хеши совпадают" if matches else "Хеши не совпадают"
        self.hash_status.set(status)
        self.record_event(status)
        self.log("Сообщения", f"Переданный хеш: {self.packet['digest']}\nВычисленный хеш: {self.computed_hash}")
        self.log("Сообщения", "ХЕШИ СОВПАДАЮТ" if matches else "ХЕШИ НЕ СОВПАДАЮТ")

    def verify_signature(self):
        if not self.packet or self.decrypted_text is None or not self.peer_keys:
            messagebox.showwarning("Подпись", "Нужны пакет, восстановленный текст и открытый ключ GQ отправителя",
                                   parent=self.window)
            return
        signature = self.packet["signature"]
        public = self.peer_keys["gq"]
        text = self.decrypted_text
        def operation():
            return gq.verify_text(text, signature, public, log=lambda line: self.log("Сообщения", line))
        def completed(valid):
            status = "Подпись верна" if valid else "Подпись неверна"
            self.signature_status.set(status)
            self.record_event(status)
            self.last_verified = None
            if valid:
                self.last_verified = {"message": text, "signature": signature, "public": public}
        self.app.run_task(self, operation, completed, message_bound=True)

    def attack_switch(self):
        if not self.gq_keys or not self.peer_keys:
            messagebox.showwarning("Атака", "Сгенерируйте ключи и обменяйтесь открытыми ключами", parent=self.window)
            return
        original = self.current_message()
        revision = self.message_revision
        changed = simpledialog.askstring(
            "Атака отправителя", "Подписывается текущий текст.\nВведите другой текст для отправки:",
            initialvalue=original + " [изменено]", parent=self.window)
        if not changed or changed == original or revision != self.message_revision:
            return
        keys = self.gq_keys
        public = self.peer_keys["gm"]
        def operation():
            signature = gq.sign_text(original, keys, self.rng,
                                     log=lambda line: self.log("Атаки", line))
            digest = sha256_hex(changed.encode("utf-8"))
            ciphertext = gm.encrypt_text(changed, public, self.rng,
                                         log=lambda line: self.log("Атаки", line))
            return {"ciphertext": ciphertext, "digest": digest, "signature": signature}
        def completed(packet):
            self.app.deliver_packet(packet)
            self.log("Атаки", "Отправлен изменённый текст с новым хешом, но первоначальной подписью")
        self.app.run_task(self, operation, completed, message_bound=True)

    def attack_repudiation(self):
        saved = self.peer.last_verified
        if not saved:
            messagebox.showwarning("Атака", "У получателя ещё нет успешно проверенной подписи", parent=self.window)
            return
        def operation():
            return attacks.sender_repudiation(saved["message"], saved["signature"], saved["public"],
                                              log=lambda line: self.log("Атаки", line))
        self.app.run_task(self, operation, lambda result: self.log("Атаки", result.summary))

    def attack_nonce_reuse(self):
        if not self.gq_keys:
            messagebox.showwarning("Атака", "Сначала сгенерируйте ключи GQ", parent=self.window)
            return
        first = self.current_message()
        second = simpledialog.askstring("Повторное использование k", "Второе сообщение:",
                                        initialvalue=first + " — вторая версия", parent=self.window)
        if not second or second == first:
            return
        def operation():
            return attacks.reuse_gq_nonce(first, second, self.gq_keys, self.rng,
                                          log=lambda line: self.log("Атаки", line))
        def completed(result):
            self.log("Атаки",
                     f"{result.summary}; a = {result.recovered_a}; новая подпись проверена: {result.succeeded}")
        self.app.run_task(self, operation, completed)

    def attack_tamper(self):
        if not self.packet or self.decrypted_text is None:
            messagebox.showwarning("Атака", "Сначала расшифруйте полученное сообщение", parent=self.window)
            return
        revision = self.message_revision
        changed = simpledialog.askstring("Атака получателя", "Изменённый текст:",
                                         initialvalue=self.decrypted_text + " [подделано]", parent=self.window)
        if not changed or changed == self.decrypted_text or revision != self.message_revision:
            return
        self.message_revision += 1
        self.decrypted_text = changed
        self.packet["digest"] = sha256_hex(changed.encode("utf-8"))
        set_text(self.restored_text, changed)
        set_text(self.hash_value, self.packet["digest"])
        self.computed_hash = self.packet["digest"]
        set_text(self.computed_hash_value, self.computed_hash)
        self.hash_status.set("Хеши совпадают (хеш пересчитан после изменения)")
        self.reset_verification()
        self.log("Атаки", "Получатель изменил текст, пересчитал SHA-256 и сохранил исходную подпись")

    def attack_forge(self):
        if not self.gq_keys or not self.peer_keys:
            messagebox.showwarning("Атака", "Нужны собственные ключи GQ и настоящий открытый ключ отправителя",
                                   parent=self.window)
            return
        revision = self.message_revision
        message = simpledialog.askstring("Подделка подписи", "Сообщение, которое получатель подписывает своим ключом:",
                                         initialvalue=self.decrypted_text or "Поддельное сообщение", parent=self.window)
        if message is None or revision != self.message_revision:
            return
        keys = self.gq_keys
        public = self.peer_keys["gq"]
        def operation():
            forged = gq.sign_text(message, keys, self.rng, log=lambda line: self.log("Атаки", line))
            valid = gq.verify_text(message, forged, public, log=lambda line: self.log("Атаки", line))
            return forged, valid
        def completed(result):
            forged, valid = result
            self.message_revision += 1
            self.reset_decryption("Расшифрование не выполнялось")
            self.decrypted_text = message
            self.packet = {"ciphertext": [], "digest": sha256_hex(message.encode("utf-8")), "signature": forged}
            set_text(self.restored_text, message)
            set_text(self.signature_value, f"s = {forged.s}\nl = {forged.l}")
            set_text(self.hash_value, self.packet["digest"])
            set_text(self.cipher_value, "")
            self.computed_hash = self.packet["digest"]
            set_text(self.computed_hash_value, self.computed_hash)
            self.hash_status.set("Хеши совпадают")
            self.signature_status.set("Подпись неверна" if not valid else "Подпись верна")
            self.log("Атаки", f"Проверка настоящим ключом отправителя: {valid}")
        self.app.run_task(self, operation, completed, message_bound=True)


class MediatorWindow:
    def __init__(self, app, window):
        self.app = app
        self.window = window
        self.rng = SystemRandom()
        self.gm_keys = None
        self.gq_keys = None
        self.observed_keys = {}
        self.packet = None
        self.busy = False
        self.message_revision = 0
        self.window.title("Посредник — локальная демонстрация атак")
        self.window.geometry("760x680+220+100")
        self.intercept = tk.BooleanVar(value=False)
        self.substitute = tk.BooleanVar(value=False)
        self.relay = tk.BooleanVar(value=True)
        for setting in (self.intercept, self.substitute, self.relay):
            setting.trace_add("write", self.relay_inputs_changed)
        ttk.Checkbutton(window, text="Перехватывать передачу сообщений",
                        variable=self.intercept).pack(anchor="w", padx=8, pady=2)
        ttk.Checkbutton(window, text="Подменять открытые ключи участников собственными",
                        variable=self.substitute).pack(anchor="w", padx=8, pady=2)
        ttk.Checkbutton(window, text="После подмены ключей расшифровать, изменить, подписать и передать получателю",
                        variable=self.relay).pack(anchor="w", padx=8, pady=2)
        controls = ttk.Frame(window)
        controls.pack(fill="x", padx=8, pady=4)
        ttk.Button(controls, text="Сгенерировать свои ключи (160 бит)", command=self.generate_keys).pack(side="left")
        ttk.Button(controls, text="Изменить шифртекст", command=self.change_ciphertext).pack(side="left", padx=3)
        ttk.Button(controls, text="Изменить хеш", command=self.change_hash).pack(side="left", padx=3)
        ttk.Button(controls, text="Изменить подпись", command=self.change_signature).pack(side="left", padx=3)
        ttk.Label(window, text="Текст для полной атаки с подменой ключей").pack(anchor="w", padx=8)
        self.message = tk.Text(window, height=3)
        self.message.pack(fill="x", padx=8)
        self.message.insert("1.0", "Сообщение изменено посредником")
        self.message.edit_modified(False)
        self.message.bind("<<Modified>>", self.message_changed)
        ttk.Button(window, text="Передать текущий перехваченный пакет получателю", command=self.forward).pack(pady=4)
        self.log_text = ScrolledText(window, wrap="word")
        self.log_text.pack(fill="both", expand=True, padx=8, pady=4)
        self.log("Атаки", "Все действия выполняются локально; сетевое взаимодействие не используется")
        window.protocol("WM_DELETE_WINDOW", window.withdraw)

    def public_keys(self):
        return {"gm": self.gm_keys.public, "gq": self.gq_keys.public}

    def log(self, category, message):
        self.app.log(self, category, message)

    def append_log(self, category, message):
        self.log_text.insert("end", message + "\n")
        self.log_text.see("end")

    def begin_task(self):
        if self.busy:
            return False
        self.busy = True
        return True

    def finish_task(self):
        self.busy = False

    def relay_inputs_changed(self, *_):
        self.message_revision += 1

    def message_changed(self, event):
        if self.message.edit_modified():
            self.message.edit_modified(False)
            self.relay_inputs_changed()

    def generate_keys(self):
        def operation():
            return (gm.generate_keys(160, self.rng, log=self.log_adapter),
                    gq.generate_keys(160, self.rng, log=self.log_adapter))
        def completed(keys):
            self.gm_keys, self.gq_keys = keys
            self.relay_inputs_changed()
            self.log("Атаки", "Собственные независимые ключи GM и GQ посредника созданы")
        self.app.run_task(self, operation, completed)

    def log_adapter(self, line):
        self.log("Атаки", line)

    def observe_keys(self, role, keys):
        self.observed_keys[role] = copy.deepcopy(keys)
        if role == "Получатель":
            self.relay_inputs_changed()
        self.log("Атаки", f"Просмотрены открытые ключи участника «{role}»")

    def accept_packet(self, packet):
        self.packet = copy.deepcopy(packet)
        self.relay_inputs_changed()
        self.log("Атаки", f"Перехвачен пакет: {len(packet['ciphertext'])} элементов, хеш {packet['digest']}")
        self.log("Атаки", "Шифртекст: " + ", ".join(map(str, packet["ciphertext"])))
        self.log("Атаки", f"Подпись: s = {packet['signature'].s}, l = {packet['signature'].l}")
        if self.substitute.get() and self.relay.get():
            self.relay_modified()

    def relay_modified(self):
        if not self.gm_keys or not self.gq_keys or "Получатель" not in self.observed_keys:
            self.log("Атаки", "Для полной атаки нужны ключи посредника и открытый GM-ключ настоящего получателя")
            return
        text = self.message.get("1.0", "end-1c")
        ciphertext = tuple(self.packet["ciphertext"])
        decryption_keys, signing_keys = self.gm_keys, self.gq_keys
        public = self.observed_keys["Получатель"]["gm"]
        def operation():
            try:
                original = gm.decrypt_text(ciphertext, decryption_keys, log=self.log_adapter)
                self.log("Атаки", f"Посредник расшифровал исходный текст своим ключом: {original}")
            except ValueError as exc:
                self.log("Атаки", f"Не удалось расшифровать пакет: {exc}")
                raise ValueError(
                    "Пакет не был зашифрован ключом посредника; повторите обмен с подменой ключей") from exc
            signature = gq.sign_text(text, signing_keys, self.rng, log=self.log_adapter)
            encrypted = gm.encrypt_text(text, public, self.rng, log=self.log_adapter)
            return {"ciphertext": encrypted, "digest": sha256_hex(text.encode("utf-8")), "signature": signature}
        def completed(packet):
            self.packet = packet
            self.app.receiver.receive_packet(packet)
            self.log("Атаки", "Получателю передан новый пакет; при подменённых ключах его проверки могут пройти")
        self.app.run_task(self, operation, completed, message_bound=True)

    def change_ciphertext(self):
        if not self.packet or not self.packet["ciphertext"]:
            self.log("Атаки", "Нет перехваченного шифртекста")
            return
        original = self.packet["ciphertext"][0]
        self.packet["ciphertext"][0] = original + 1
        self.relay_inputs_changed()
        self.log("Атаки", f"Первый элемент шифртекста изменён: {original} → {original + 1}")

    def change_hash(self):
        if not self.packet:
            return
        old = self.packet["digest"]
        replacement = ("0" if old[:1] != "0" else "1") + old[1:]
        self.packet["digest"] = replacement
        self.relay_inputs_changed()
        self.log("Атаки", f"Хеш изменён: {old} → {replacement}")

    def change_signature(self):
        if not self.packet:
            return
        signature = self.packet["signature"]
        new_s = signature.s + 1
        self.packet["signature"] = gq.GQSignature(new_s, signature.l)
        self.relay_inputs_changed()
        self.log("Атаки", f"Компонент s изменён: {signature.s} → {new_s}")

    def forward(self):
        if not self.packet:
            return
        self.app.receiver.receive_packet(self.packet)
        self.log("Атаки", "Текущий перехваченный пакет передан получателю")


def run():
    Application().run()

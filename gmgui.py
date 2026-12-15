"""Графічний інтерфейс Лаб2: обмін зображеннями в парі через Goldwasser–Micali-3072."""

import hashlib
import os
import queue
import subprocess
import sys
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

ROOT = os.path.dirname(os.path.abspath(__file__))
PAIR = os.path.join(ROOT, "pair")
CLI = [sys.executable, os.path.join(ROOT, "descli.py")]
ENV = dict(os.environ, PYTHONIOENCODING="utf-8", PYTHONUTF8="1")


class App:
    def __init__(self, root: tk.Tk):
        self.root = root
        root.title("Лаб2 — Goldwasser–Micali: обмін у парі")
        root.geometry("900x720")
        os.makedirs(PAIR, exist_ok=True)

        nb = ttk.Notebook(root)
        nb.pack(fill="x", padx=8, pady=6)
        self.v = {}
        self._keys_tab(nb)
        self._encrypt_tab(nb)
        self._decrypt_tab(nb)
        self._tools_tab(nb)

        ttk.Label(root, text="Результат:").pack(anchor="w", padx=10)
        self.out = tk.Text(root, height=20, font=("Menlo", 12), wrap="word")
        self.out.pack(fill="both", expand=True, padx=8, pady=(0, 8))
        self.q = queue.Queue()
        self.poll()

    def poll(self):
        while not self.q.empty():
            self.log(self.q.get())
        self.root.after(100, self.poll)

    def var(self, name, value=""):
        self.v[name] = tk.StringVar(value=value)
        return self.v[name]

    def row(self, parent, r, label, name, browse=None, show=None, value=""):
        ttk.Label(parent, text=label).grid(row=r, column=0, sticky="w", padx=6, pady=4)
        e = ttk.Entry(parent, textvariable=self.var(name, value), width=60, show=show or "")
        e.grid(row=r, column=1, sticky="we", padx=6)
        if browse:
            ttk.Button(parent, text="Обрати…", command=lambda: self.pick(name, browse)).grid(row=r, column=2, padx=6)

    def pick(self, name, kind):
        if kind == "save":
            path = filedialog.asksaveasfilename(initialdir=PAIR, initialfile=os.path.basename(self.v[name].get()))
        else:
            path = filedialog.askopenfilename(initialdir=PAIR)
        if path:
            self.v[name].set(path)

    def tab(self, nb, title):
        f = ttk.Frame(nb, padding=8)
        f.columnconfigure(1, weight=1)
        nb.add(f, text=title)
        return f

    # ---------- вкладки ----------
    def _keys_tab(self, nb):
        f = self.tab(nb, "1. Мої ключі")
        self.row(f, 0, "Ім'я (латиницею):", "name", value="sofiia")
        self.row(f, 1, "Пароль до закритого ключа:", "gen_pw", show="•")
        ttk.Button(f, text="Створити пару ключів GM-3072", command=self.genkey).grid(row=2, column=1, sticky="w", pady=6)
        ttk.Separator(f).grid(row=3, column=0, columnspan=3, sticky="we", pady=6)
        self.row(f, 4, "Відкритий ключ для звірки:", "fp_key", browse="open")
        ttk.Button(f, text="Показати відбиток SHA-256", command=self.fingerprint).grid(row=5, column=1, sticky="w", pady=6)

    def _encrypt_tab(self, nb):
        f = self.tab(nb, "2. Зашифрувати")
        self.row(f, 0, "Картинка:", "enc_in", browse="open")
        self.row(f, 1, "Відкритий ключ адресатки:", "enc_key", browse="open")
        self.row(f, 2, "Куди зберегти .hyb:", "enc_out", browse="save")
        ttk.Label(f, text="Алгоритм / режим:").grid(row=3, column=0, sticky="w", padx=6)
        box = ttk.Frame(f)
        box.grid(row=3, column=1, sticky="w")
        ttk.Combobox(box, textvariable=self.var("alg", "AES-256"), state="readonly", width=10,
                     values=("AES-256", "AES-192", "AES-128", "DES")).pack(side="left")
        ttk.Combobox(box, textvariable=self.var("mode", "gcm"), state="readonly", width=6,
                     values=("gcm", "cbc", "ecb")).pack(side="left", padx=6)
        ttk.Label(box, text="(GCM — лише для AES)").pack(side="left")
        ttk.Button(f, text="Зашифрувати", command=self.encrypt).grid(row=4, column=1, sticky="w", pady=6)

    def _decrypt_tab(self, nb):
        f = self.tab(nb, "3. Розшифрувати")
        self.row(f, 0, "Контейнер .hyb:", "dec_in", browse="open")
        self.row(f, 1, "Мій закритий ключ:", "dec_key", browse="open")
        self.row(f, 2, "Пароль:", "dec_pw", show="•")
        self.row(f, 3, "Куди зберегти картинку:", "dec_out", browse="save")
        ttk.Button(f, text="Розшифрувати", command=self.decrypt).grid(row=4, column=1, sticky="w", pady=6)

    def _tools_tab(self, nb):
        f = self.tab(nb, "4. Перевірки")
        self.row(f, 0, "Файл:", "tool_file", browse="open")
        b = ttk.Frame(f)
        b.grid(row=1, column=1, sticky="w", pady=6)
        ttk.Button(b, text="SHA-256 файла", command=self.sha).pack(side="left")
        ttk.Button(b, text="Заголовок .hyb", command=self.inspect).pack(side="left", padx=6)
        ttk.Button(b, text="Зіпсувати 1 біт → bad.hyb", command=self.tamper).pack(side="left")
        b2 = ttk.Frame(f)
        b2.grid(row=2, column=1, sticky="w", pady=6)
        ttk.Button(b2, text="Відкрити теку pair", command=self.open_pair).pack(side="left")
        ttk.Button(b2, text="Відкрити файл", command=self.open_file).pack(side="left", padx=6)
        ttk.Button(b2, text="Запустити тести GM", command=self.tests).pack(side="left")

    # ---------- дії ----------
    def log(self, text):
        self.out.insert("end", text + "\n")
        self.out.see("end")

    def run(self, args, title, hide=()):
        shown = " ".join(("***" if a in hide else a) for a in args)
        self.log(f"\n=== {title} ===\n$ descli.py {shown}")

        def work():
            p = subprocess.run(CLI + args, cwd=ROOT, capture_output=True, text=True, stdin=subprocess.DEVNULL,
                               encoding="utf-8", errors="replace", env=ENV)
            text = (p.stdout + p.stderr).strip() or "(без виводу)"
            self.q.put(text + ("" if p.returncode == 0 else "\n✗ ПОМИЛКА"))

        threading.Thread(target=work, daemon=True).start()

    def need(self, *names):
        for n in names:
            if not self.v[n].get().strip():
                messagebox.showwarning("Не заповнено", "Заповніть усі поля.")
                return False
        return True

    def genkey(self):
        if not self.need("name", "gen_pw"):
            return
        n, pw = self.v["name"].get().strip(), self.v["gen_pw"].get()
        pub, key = f"pair/{n}.pub.pem", f"pair/{n}.key.pem"
        extra = []
        if os.path.exists(os.path.join(ROOT, key)) or os.path.exists(os.path.join(ROOT, pub)):
            if not messagebox.askyesno("Увага", f"Ключі {n} уже є в теці pair. Перезаписати новими?"):
                return
            extra = ["--force"]
        self.v["dec_key"].set(os.path.join(ROOT, key))
        self.run(["gm-genkey", "--out-public", pub, "--out-private", key, "--password", pw] + extra, "Створення ключів", hide=(pw,))

    def fingerprint(self):
        if self.need("fp_key"):
            self.run(["fingerprint", "--key", self.v["fp_key"].get()], "Відбиток ключа")

    def encrypt(self):
        if not self.v["enc_out"].get().strip() and self.v["enc_in"].get():
            self.v["enc_out"].set(os.path.join(PAIR, "for_partner.hyb"))
        if not self.need("enc_in", "enc_key", "enc_out"):
            return
        alg, mode = self.v["alg"].get(), self.v["mode"].get()
        if alg == "DES" and mode == "gcm":
            messagebox.showwarning("Режим", "GCM доступний лише для AES. Для DES оберіть cbc або ecb.")
            return
        self.run(["hybrid-encrypt", "--in", self.v["enc_in"].get(), "--out", self.v["enc_out"].get(),
                  "--recipient", self.v["enc_key"].get(), "--algorithm", alg, "--mode", mode], "Шифрування")

    def decrypt(self):
        if not self.v["dec_out"].get().strip() and self.v["dec_in"].get():
            self.v["dec_out"].set(os.path.join(PAIR, "received_image"))
        if not self.need("dec_in", "dec_key", "dec_pw", "dec_out"):
            return
        pw = self.v["dec_pw"].get()
        self.run(["hybrid-decrypt", "--in", self.v["dec_in"].get(), "--out", self.v["dec_out"].get(),
                  "--private", self.v["dec_key"].get(), "--password", pw], "Розшифрування", hide=(pw,))

    def sha(self):
        if not self.need("tool_file"):
            return
        path = self.v["tool_file"].get()
        h = hashlib.sha256()
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
        self.log(f"\n=== SHA-256 ===\n{h.hexdigest()}  {os.path.basename(path)}")

    def inspect(self):
        if self.need("tool_file"):
            self.run(["hybrid-inspect", "--in", self.v["tool_file"].get()], "Заголовок контейнера")

    def tamper(self):
        if not self.need("tool_file"):
            return
        src = self.v["tool_file"].get()
        data = bytearray(open(src, "rb").read())
        if len(data) <= 3000:
            messagebox.showwarning("Файл", "Файл замалий.")
            return
        data[3000] ^= 1
        dst = os.path.join(os.path.dirname(src), "bad.hyb")
        open(dst, "wb").write(data)
        self.log(f"\n=== Зіпсовано байт 3000 (1 біт) ===\n{dst}")

    def open_path(self, path):
        opener = "open" if sys.platform == "darwin" else ("explorer" if os.name == "nt" else "xdg-open")
        subprocess.Popen([opener, path])

    def open_pair(self):
        self.open_path(PAIR)

    def open_file(self):
        if self.need("tool_file"):
            self.open_path(self.v["tool_file"].get())

    def tests(self):
        self.log("\n=== Тести GM (≈40 с) ===")

        def work():
            p = subprocess.run([sys.executable, "-m", "pytest", "-q", "tests/test_gm.py", "tests/test_hybrid_gm.py"],
                               cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace", env=ENV)
            self.q.put((p.stdout + p.stderr).strip().splitlines()[-1])

        threading.Thread(target=work, daemon=True).start()


def main():
    root = tk.Tk()
    App(root)
    root.mainloop()


if __name__ == "__main__":
    main()

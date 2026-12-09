#!/usr/bin/env python3
from __future__ import annotations

import codecs
import filecmp
import json
import os
import re
import shutil
import sys
import tempfile
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

try:
    from PIL import Image
except ModuleNotFoundError:
    sys.exit("Не знайдено бібліотеку Pillow. Запустіть програму через віртуальне середовище: .venv/bin/python desgui.py")

from descrypto import ciphers, compare, container, image_demo, keys
from descrypto.benchmark import measure_call
from descrypto.des import check_key_parity

ROOT = os.path.dirname(os.path.abspath(__file__))
INDEX_PATH = os.path.join(ROOT, "gui", "index.html")
DEFAULT_PORT = 8765
MAX_UPLOAD = 512 * (1 << 20)
PREVIEW_SIDE = 640
HEXDUMP_BYTES = 160
TEXT_PREVIEW_BYTES = 4096
CIPHER_PREVIEW_BYTES = 512
CONTENT_TYPES = {
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".bmp": "image/bmp",
    ".gif": "image/gif",
    ".webp": "image/webp",
}


class GuiError(ValueError):
    pass


def _safe_ext(name: str, default: str = ".bin") -> str:
    ext = os.path.splitext(name or "")[1].lower()
    return ext if re.fullmatch(r"\.[a-z0-9]{1,5}", ext) else default


def _hexdump(data: bytes) -> str:
    lines = []
    for offset in range(0, len(data), 16):
        chunk = data[offset : offset + 16]
        pairs = " ".join(chunk[i : i + 2].hex() for i in range(0, len(chunk), 2))
        text = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{offset:08x}: {pairs:<39}  {text}")
    return "\n".join(lines)


def _text_preview(path: str) -> dict | None:
    with open(path, "rb") as fh:
        data = fh.read(TEXT_PREVIEW_BYTES + 1)
    if b"\x00" in data:
        return None
    try:
        text = codecs.getincrementaldecoder("utf-8")().decode(data[:TEXT_PREVIEW_BYTES])
    except UnicodeDecodeError:
        return None
    return {"text": text, "truncated": len(data) > TEXT_PREVIEW_BYTES}


def _raw_text(data: bytes) -> str:
    text = data.decode("utf-8", errors="replace")
    return "".join(ch if ch.isprintable() or ch == "\n" else "·" for ch in text)


def _viewable_image(path: str) -> bool:
    if os.path.splitext(path)[1].lower() not in CONTENT_TYPES:
        return False
    try:
        with Image.open(path) as im:
            im.verify()
    except Exception:
        return False
    return True


class App:
    def __init__(self):
        self.workdir = tempfile.mkdtemp(prefix="crypto_gui_")
        self.lock = threading.Lock()
        self.input_name = None
        self.source_name = None

    def close(self) -> None:
        shutil.rmtree(self.workdir, ignore_errors=True)

    def path(self, name: str) -> str:
        return os.path.join(self.workdir, name)

    def _key(self, params: dict | None = None) -> bytes:
        if not os.path.isfile(self.path("key.bin")):
            raise GuiError("Спочатку згенеруйте або завантажте ключ")
        key = keys.load_key(self.path("key.bin"), algorithm=None)
        if params is not None:
            algorithm, size = self._variant(params)
            if (size and len(key) != size) or algorithm != ciphers.algorithm_for_key(key):
                raise GuiError(
                    f"Ключ має {len(key)} байтів ({ciphers.label(ciphers.algorithm_for_key(key), len(key))}), "
                    f"а вибрано {params.get('algorithm')}: згенеруйте новий ключ або виберіть інший файл"
                )
        return key

    @staticmethod
    def _variant(params: dict) -> tuple[str, int | None]:
        try:
            return ciphers.parse_algorithm(params.get("algorithm") or "DES")
        except ValueError as exc:
            raise GuiError(str(exc)) from exc

    def _input(self) -> str:
        if not self.input_name:
            raise GuiError("Спочатку виберіть файл")
        return self.path(self.input_name)

    def _key_info(self, key: bytes, show: bool) -> dict:
        algorithm = ciphers.algorithm_for_key(key)
        return {
            "algorithm": ciphers.label(algorithm, len(key)),
            "length": len(key),
            "parity_ok": check_key_parity(key) if algorithm == "DES" else None,
            "hex": key.hex() if show else None,
            "file": "key.bin",
        }

    def save_upload(self, kind: str, name: str, tmp_path: str) -> dict:
        if kind == "file":
            return self._save_file(name, tmp_path)
        if kind == "key":
            return self._save_key(tmp_path)
        if kind == "container":
            return self._save_container(tmp_path)
        if kind == "vault":
            return self._save_vault(tmp_path)
        raise GuiError(f"Невідомий тип завантаження: {kind!r}")

    def _save_vault(self, tmp_path: str) -> dict:
        with open(tmp_path, "rb") as fh:
            blob = fh.read()
        if len(blob) in (8, 16, 24, 32):
            raise GuiError(
                f"Це звичайний ключ ({len(blob)} байтів, як key.bin), а не сховище під паролем: "
                "виберіть «Зчитати з двійкового файла» або збережіть key.enc кнопкою «Зберегти сховище key.enc»"
            )
        if not blob.startswith(keys._KS_MAGIC) or len(blob) - keys._KS_OVERHEAD not in (8, 16, 24, 32):
            raise GuiError("Це не файл сховища ключа (очікується сигнатура DESKS1 і довжина 78/86/94/102 байти)")
        os.replace(tmp_path, self.path("vault_upload.enc"))
        return {"size": len(blob)}

    @staticmethod
    def _password(params: dict) -> str:
        password = str(params.get("password") or "")
        if not password:
            raise GuiError("Введіть пароль до сховища ключа")
        return password

    def step_vaultopen(self, params: dict) -> dict:
        if not os.path.isfile(self.path("vault_upload.enc")):
            raise GuiError("Спочатку виберіть файл сховища ключа")
        key = keys.load_key_encrypted(self.path("vault_upload.enc"), self._password(params))
        keys.save_key(key, self.path("key.bin"))
        return self._key_info(key, bool(params.get("show_key")))

    def step_vault(self, params: dict) -> dict:
        password = self._password(params)
        key = self._key()
        path = self.path("key.enc")
        keys.save_key_encrypted(key, path, password)
        with open(path, "rb") as fh:
            blob = fh.read()
        magic = len(keys._KS_MAGIC)
        parts = [
            ("сигнатура", blob[:magic]),
            ("salt (для scrypt)", blob[magic : magic + 16]),
            ("nonce", blob[magic + 16 : magic + 32]),
            ("зашифрований ключ", blob[magic + 32 : magic + 32 + len(key)]),
            ("HMAC-SHA256", blob[magic + 32 + len(key) :]),
        ]

        def attempt(file_path: str, pw: str) -> dict:
            try:
                ok = keys.load_key_encrypted(file_path, pw) == key
                return {"opened": True, "matches": ok, "error": None}
            except ValueError as exc:
                return {"opened": False, "matches": False, "error": str(exc)}

        tampered = self.path("key_tampered.enc")
        broken = bytearray(blob)
        broken[magic + 32] ^= 0x01
        with open(tampered, "wb") as fh:
            fh.write(broken)
        return {
            "file": "key.enc",
            "size": len(blob),
            "parts": [{"name": n, "length": len(b), "hex": b.hex()} for n, b in parts],
            "right_password": attempt(path, password),
            "wrong_password": attempt(path, password + "x"),
            "tampered": attempt(tampered, password),
        }

    def _save_file(self, name: str, tmp_path: str) -> dict:
        try:
            with Image.open(tmp_path) as im:
                width, height = im.size
                preview = im.convert("RGB")
        except Exception:
            preview = None
        for old in os.listdir(self.workdir):
            if old != "key.bin":
                os.remove(self.path(old))
        self.input_name = "input" + _safe_ext(name)
        self.source_name = os.path.basename(name) or self.input_name
        os.replace(tmp_path, self.path(self.input_name))
        info = {
            "name": self.source_name,
            "size": os.path.getsize(self.path(self.input_name)),
            "is_image": preview is not None,
        }
        if preview is None:
            info["text_preview"] = _text_preview(self.path(self.input_name))
            return info
        scaled = max(width, height) > PREVIEW_SIDE
        if scaled:
            preview.thumbnail((PREVIEW_SIDE, PREVIEW_SIDE))
        preview.save(self.path("preview.png"), format="PNG")
        info.update(
            width=width,
            height=height,
            preview="preview.png",
            preview_width=preview.size[0],
            preview_height=preview.size[1],
            preview_bytes=preview.size[0] * preview.size[1] * 3,
            scaled=scaled,
        )
        return info

    def _save_key(self, tmp_path: str) -> dict:
        size = os.path.getsize(tmp_path)
        if size not in (8, 16, 24, 32):
            with open(tmp_path, "rb") as fh:
                head = fh.read(len(keys._KS_MAGIC))
            if head == keys._KS_MAGIC and size - keys._KS_OVERHEAD in (8, 16, 24, 32):
                raise GuiError(
                    f"Це сховище ключа під паролем (сигнатура DESKS1, {size} байтів), а не сам ключ: "
                    "угорі сторінки виберіть «Відкрити сховище ключа під паролем (.enc)», введіть пароль, "
                    "збережіть ключ кнопкою «Зберегти ключ у файл key.bin» і виберіть тут key.bin"
                )
            raise GuiError(
                f"Некоректна довжина ключа: {size} байтів (потрібно 8 для DES або 16/24/32 для AES)"
            )
        if size == 8:
            with open(tmp_path, "rb") as fh:
                keys.check_not_weak(fh.read())
        os.replace(tmp_path, self.path("key.bin"))
        return self._key_info(self._key(), False)

    def _save_container(self, tmp_path: str) -> dict:
        header = container.read_header(tmp_path)
        os.replace(tmp_path, self.path("upload.enc"))
        return {"header": header, "size": os.path.getsize(self.path("upload.enc"))}

    def run_step(self, step: str, params: dict) -> dict:
        handler = getattr(self, "step_" + step.replace("-", "_"), None)
        if handler is None:
            raise GuiError(f"Невідомий крок: {step!r}")
        with self.lock:
            return handler(params)

    def step_genkey(self, params: dict) -> dict:
        algorithm, size = self._variant(params)
        key = keys.generate_key(algorithm=ciphers.label(algorithm, size or 16))
        keys.save_key(key, self.path("key.bin"))
        return self._key_info(key, bool(params.get("show_key")))

    def step_keyinfo(self, params: dict) -> dict:
        return self._key_info(self._key(), bool(params.get("show_key")))

    def step_encrypt(self, params: dict) -> dict:
        try:
            algorithm, mode, padding = ciphers.check_params(
                self._variant(params)[0], params.get("mode", "cbc"), params.get("padding", "pkcs7")
            )
        except ValueError as exc:
            raise GuiError(str(exc)) from exc
        src, key = self._input(), self._key(params)
        out = self.path("encrypted.enc")
        header, own = compare.measure(
            lambda: container.encrypt_file(src, out, key, mode, padding, algorithm=algorithm),
            os.path.getsize(src),
        )
        versus = compare.compare_encrypt(src, out, self.path("library.enc"), key, own)
        with open(out, "rb") as fh:
            head = fh.read(HEXDUMP_BYTES)
            header_bytes = int.from_bytes(head[7:9], "big")
            fh.seek(9 + header_bytes)
            cipher = fh.read(CIPHER_PREVIEW_BYTES)
        return {
            "file": "encrypted.enc",
            "header": header,
            "header_bytes": header_bytes,
            "cipher_hexdump": _hexdump(cipher[:HEXDUMP_BYTES]),
            "cipher_text": _raw_text(cipher),
            "cipher_bytes": os.path.getsize(out) - 9 - header_bytes - header["tag_length"],
            "size": os.path.getsize(out),
            "orig_size": os.path.getsize(src),
            "hexdump": _hexdump(head),
            "seconds": own["seconds"],
            "peak_mb": own["peak_mb"],
            "compare": versus,
        }

    def step_decrypt(self, params: dict) -> dict:
        src, key = self._input(), self._key()
        enc = self.path("encrypted.enc")
        if not os.path.isfile(enc):
            raise GuiError("Спочатку зашифруйте файл")
        name = "decrypted" + os.path.splitext(src)[1]
        header, own = compare.measure(
            lambda: container.decrypt_file(enc, self.path(name), key), os.path.getsize(src)
        )
        versus = compare.compare_decrypt(enc, self.path(name), self.path("library" + os.path.splitext(src)[1]), key, own)
        return {
            "file": name,
            "text_preview": _text_preview(self.path(name)),
            "image": _viewable_image(self.path(name)),
            "size": header["orig_length"],
            "identical": filecmp.cmp(src, self.path(name), shallow=False),
            "seconds": own["seconds"],
            "peak_mb": own["peak_mb"],
            "compare": versus,
        }

    def step_wrongkey(self, params: dict) -> dict:
        enc = self.path("encrypted.enc")
        if not os.path.isfile(enc):
            raise GuiError("Спочатку зашифруйте файл")
        good = self._key()
        variant = ciphers.label(ciphers.algorithm_for_key(good), len(good))
        wrong = keys.generate_key(algorithm=variant)
        while wrong == good:
            wrong = keys.generate_key(algorithm=variant)
        out = self.path("wrong_key_output.bin")
        try:
            container.decrypt_file(enc, out, wrong)
        except ValueError as exc:
            rejected, message = True, str(exc)
        else:
            rejected, message = False, "Неправильний ключ не було виявлено"
        leftover = os.path.exists(out) or os.path.exists(out + ".part")
        if os.path.exists(out):
            os.remove(out)
        return {"rejected": rejected, "message": message, "leftover": leftover}

    def step_tamper(self, params: dict) -> dict:
        enc = self.path("encrypted.enc")
        if not os.path.isfile(enc):
            raise GuiError("Спочатку зашифруйте файл")
        header = container.read_header(enc)
        with open(enc, "rb") as fh:
            blob = bytearray(fh.read())
        start = 9 + int.from_bytes(blob[7:9], "big")
        body = len(blob) - start - header["tag_length"]
        position = start + max(0, body // 2 - 1)
        blob[position] ^= 0x01
        broken = self.path("tampered.enc")
        with open(broken, "wb") as fh:
            fh.write(blob)
        out = self.path("tampered_output.bin")
        try:
            container.decrypt_file(broken, out, self._key())
        except ValueError as exc:
            rejected, message = True, str(exc)
        else:
            rejected, message = False, "Зміну не виявлено: файл розшифровано, але його вміст пошкоджено"
        leftover = os.path.exists(out + ".part")
        for path in (out, broken):
            if os.path.exists(path):
                os.remove(path)
        return {
            "mode": header["mode"],
            "offset": position - start,
            "rejected": rejected,
            "message": message,
            "leftover": leftover,
        }

    def step_pixels(self, params: dict) -> dict:
        mode = str(params.get("mode", "ecb")).lower()
        if mode not in image_demo.DEMO_MODES:
            raise GuiError(f"Шифрування пікселів підтримує лише режими {image_demo.DEMO_MODES}")
        self._input()
        if not os.path.isfile(self.path("preview.png")):
            raise GuiError("Шифрування пікселів доступне лише для зображень")
        key = self._key(params)
        algorithm = ciphers.algorithm_for_key(key)
        name = f"pixels_{mode}.png"
        meta, seconds, peak_mb = measure_call(
            lambda: image_demo.encrypt_pixels(
                self.path("preview.png"), self.path(name), key, mode, algorithm=algorithm
            )
        )
        with Image.open(self.path(name)) as im:
            size = list(im.size)
        return {
            "file": name,
            "mode": mode,
            "iv": meta["iv"],
            "size": size,
            "meta_file": name + ".meta.json",
            "seconds": seconds,
            "peak_mb": peak_mb,
        }

    def step_restore(self, params: dict) -> dict:
        mode = str(params.get("mode", "ecb")).lower()
        src = self.path(f"pixels_{mode}.png")
        if not os.path.isfile(src):
            raise GuiError("Спочатку виконайте шифрування пікселів")
        key = self._key()
        name = f"restored_{mode}.png"
        _, seconds, peak_mb = measure_call(
            lambda: image_demo.decrypt_pixels(src, self.path(name), key)
        )
        with Image.open(self.path("preview.png")) as a, Image.open(self.path(name)) as b:
            identical = a.convert("RGB").tobytes() == b.convert("RGB").tobytes()
        return {
            "file": name,
            "mode": mode,
            "identical": identical,
            "seconds": seconds,
            "peak_mb": peak_mb,
        }

    def step_decrypt_upload(self, params: dict) -> dict:
        enc = self.path("upload.enc")
        if not os.path.isfile(enc):
            raise GuiError("Спочатку виберіть файл контейнера .enc")
        key = self._key()
        header = container.read_header(enc)
        name = "result" + _safe_ext("x" + str(header.get("orig_type") or ""), ".bin")
        header, own = compare.measure(
            lambda: container.decrypt_file(enc, self.path(name), key), header["orig_length"]
        )
        versus = compare.compare_decrypt(enc, self.path(name), self.path("library_" + name), key, own)
        return {
            "file": name,
            "text_preview": _text_preview(self.path(name)),
            "image": _viewable_image(self.path(name)),
            "header": header,
            "size": header["orig_length"],
            "seconds": own["seconds"],
            "peak_mb": own["peak_mb"],
            "compare": versus,
        }


def make_handler(app: App):
    class Handler(BaseHTTPRequestHandler):
        server_version = "CryptoGui/2.0"

        def log_message(self, fmt, *args):
            pass

        def _send(self, status: int, body: bytes, content_type: str, extra=None) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            for name, value in (extra or {}).items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(body)

        def _json(self, status: int, payload: dict) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self._send(status, body, "application/json; charset=utf-8")

        def _error(self, exc: Exception, status: int = 400) -> None:
            self._json(status, {"error": str(exc)})

        def do_GET(self):
            url = urlparse(self.path)
            if url.path in ("/", "/index.html"):
                with open(INDEX_PATH, "rb") as fh:
                    self._send(200, fh.read(), "text/html; charset=utf-8")
                return
            if url.path.startswith("/file/"):
                self._serve_file(url.path[len("/file/"):], parse_qs(url.query))
                return
            self._error(GuiError("Сторінку не знайдено"), 404)

        def _serve_file(self, name: str, query: dict) -> None:
            if not re.fullmatch(r"[A-Za-z0-9_.\-]+", name) or not os.path.isfile(app.path(name)):
                self._error(GuiError("Файл не знайдено"), 404)
                return
            ext = os.path.splitext(name)[1].lower()
            extra = {}
            if "download" in query:
                extra["Content-Disposition"] = f'attachment; filename="{name}"'
            with open(app.path(name), "rb") as fh:
                body = fh.read()
            self._send(200, body, CONTENT_TYPES.get(ext, "application/octet-stream"), extra)

        def do_POST(self):
            url = urlparse(self.path)
            try:
                if url.path == "/api/upload":
                    self._json(200, self._upload(parse_qs(url.query)))
                elif url.path == "/api/step":
                    length = int(self.headers.get("Content-Length") or 0)
                    params = json.loads(self.rfile.read(length) or b"{}")
                    self._json(200, app.run_step(str(params.get("step", "")), params))
                else:
                    self._error(GuiError("Сторінку не знайдено"), 404)
            except (ValueError, OSError, KeyError) as exc:
                self._error(exc)
            except Exception as exc:
                self._error(GuiError(f"Внутрішня помилка: {exc}"), 500)

        def _upload(self, query: dict) -> dict:
            kind = (query.get("kind") or [""])[0]
            name = (query.get("name") or ["file"])[0]
            length = int(self.headers.get("Content-Length") or 0)
            if length <= 0:
                raise GuiError("Порожній файл")
            if length > MAX_UPLOAD:
                raise GuiError("Файл завеликий для графічного інтерфейсу; скористайтесь descli.py")
            fd, tmp_path = tempfile.mkstemp(prefix="upload_", dir=tempfile.gettempdir())
            try:
                with os.fdopen(fd, "wb") as fh:
                    remaining = length
                    while remaining:
                        chunk = self.rfile.read(min(remaining, 1 << 16))
                        if not chunk:
                            raise GuiError("Завантаження перервано")
                        fh.write(chunk)
                        remaining -= len(chunk)
                with app.lock:
                    return app.save_upload(kind, name, tmp_path)
            finally:
                if os.path.exists(tmp_path):
                    os.remove(tmp_path)

    return Handler


def make_server(port: int = DEFAULT_PORT) -> tuple[ThreadingHTTPServer, App]:
    app = App()
    try:
        server = ThreadingHTTPServer(("127.0.0.1", port), make_handler(app))
    except OSError:
        server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(app))
    return server, app


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    server, app = make_server()
    url = f"http://127.0.0.1:{server.server_address[1]}/"
    print(f"Графічний інтерфейс DES/AES: {url}")
    print("Щоб зупинити, натисніть Ctrl+C у цьому вікні.")
    if "--no-browser" not in argv:
        threading.Timer(0.3, webbrowser.open, args=(url,)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nЗупинено.")
    finally:
        server.server_close()
        app.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())

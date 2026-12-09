import json
import os
import threading
import urllib.error
import urllib.request

import pytest

import desgui


@pytest.fixture
def gui():
    server, app = desgui.make_server(port=0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    yield base, app
    server.shutdown()
    server.server_close()
    app.close()


def _post(url, body, content_type="application/octet-stream"):
    request = urllib.request.Request(url, data=body, headers={"Content-Type": content_type})
    try:
        with urllib.request.urlopen(request) as response:
            return response.status, json.loads(response.read())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read())


def _upload(base, kind, path):
    with open(path, "rb") as fh:
        body = fh.read()
    return _post(f"{base}/api/upload?kind={kind}&name={os.path.basename(path)}", body)


def _step(base, name, **params):
    body = json.dumps({"step": name, **params}).encode("utf-8")
    return _post(f"{base}/api/step", body, "application/json")


def test_index_page(gui):
    base, _ = gui
    with urllib.request.urlopen(base + "/") as response:
        page = response.read().decode("utf-8")
    assert response.status == 200
    assert "DES" in page and "AES" in page and "GCM" in page


@pytest.mark.parametrize("mode,padding", [("cbc", "pkcs7"), ("ecb", "x923"), ("cbc", "pkcs5")])
def test_full_pipeline(gui, sample_images, mode, padding):
    base, app = gui
    status, info = _upload(base, "file", sample_images[".png"])
    assert status == 200 and info["is_image"] and info["width"] == 64 and info["height"] == 48

    status, key = _step(base, "genkey")
    assert status == 200 and key["length"] == 8 and key["parity_ok"] and key["hex"] is None

    status, enc = _step(base, "encrypt", mode=mode, padding=padding)
    assert status == 200
    assert enc["header"]["mode"] == mode and enc["header"]["padding"] == padding
    assert "  IMGENC" in enc["hexdump"].splitlines()[0]
    assert enc["seconds"] >= 0 and enc["peak_mb"] > 0

    status, dec = _step(base, "decrypt")
    assert status == 200 and dec["identical"] and dec["image"] and dec["text_preview"] is None

    status, wrong = _step(base, "wrongkey")
    assert status == 200 and wrong["rejected"] and not wrong["leftover"]

    for pixel_mode in ("ecb", "cbc"):
        status, pix = _step(base, "pixels", mode=pixel_mode)
        assert status == 200 and pix["size"] == [64, 48]
        status, back = _step(base, "restore", mode=pixel_mode)
        assert status == 200 and back["identical"]

    with urllib.request.urlopen(f"{base}/file/encrypted.enc?download=1") as response:
        assert response.read()[:6] == b"IMGENC"
    assert not [name for name in os.listdir(app.workdir) if name.endswith(".part")]


@pytest.mark.parametrize("mode,padding", [("cbc", "pkcs7"), ("ecb", "x923")])
def test_text_file_pipeline(gui, tmp_path, mode, padding):
    base, app = gui
    text = "Привіт, DES! Це текстовий файл.\n" * 40
    note = tmp_path / "note.txt"
    note.write_bytes(text.encode("utf-8"))

    status, info = _upload(base, "file", str(note))
    assert status == 200 and not info["is_image"] and info["size"] == note.stat().st_size
    assert "preview" not in info and info["text_preview"]["text"] == text

    assert _step(base, "genkey")[0] == 200
    status, enc = _step(base, "encrypt", mode=mode, padding=padding)
    assert status == 200 and enc["header"]["orig_type"] == ".txt"
    assert enc["header"]["orig_length"] == note.stat().st_size

    assert enc["cipher_bytes"] % 8 == 0 and enc["cipher_bytes"] > note.stat().st_size
    assert enc["cipher_hexdump"] and "Привіт" not in enc["cipher_text"]

    status, dec = _step(base, "decrypt")
    assert status == 200 and dec["identical"] and dec["file"] == "decrypted.txt"
    assert dec["text_preview"] == {"text": text, "truncated": False} and not dec["image"]
    with urllib.request.urlopen(f"{base}/file/decrypted.txt?download=1") as response:
        assert response.read().decode("utf-8") == text

    status, wrong = _step(base, "wrongkey")
    assert status == 200 and wrong["rejected"] and not wrong["leftover"]

    status, error = _step(base, "pixels", mode="ecb")
    assert status == 400 and "лише для зображень" in error["error"]
    assert not [name for name in os.listdir(app.workdir) if name.endswith(".part")]


def test_image_then_text_drops_preview(gui, sample_images, tmp_path):
    base, app = gui
    assert _upload(base, "file", sample_images[".png"])[1]["is_image"]
    note = tmp_path / "broken.png"
    note.write_bytes(b"this is not an image")
    status, info = _upload(base, "file", str(note))
    assert status == 200 and not info["is_image"]
    assert not os.path.exists(app.path("preview.png"))


def test_show_key_only_on_request(gui):
    base, _ = gui
    status, key = _step(base, "genkey", show_key=True)
    assert status == 200 and len(key["hex"]) == 16


def test_rejects_bad_inputs(gui, sample_images, tmp_path):
    base, _ = gui
    short_key = tmp_path / "key.bin"
    short_key.write_bytes(b"\x01\x02\x03")
    status, error = _upload(base, "key", str(short_key))
    assert status == 400 and "довжина ключа" in error["error"]

    weak_key = tmp_path / "weak.bin"
    weak_key.write_bytes(bytes.fromhex("0101010101010101"))
    status, error = _upload(base, "key", str(weak_key))
    assert status == 400 and "слабкий" in error["error"]

    status, error = _step(base, "encrypt", mode="cbc", padding="pkcs7")
    assert status == 400 and "error" in error

    _upload(base, "file", sample_images[".png"])
    _step(base, "genkey")
    status, error = _step(base, "encrypt", mode="gcm", padding="pkcs7")
    assert status == 400 and "Режим" in error["error"]

    status, error = _upload(base, "container", sample_images[".png"])
    assert status == 400 and "сигнатура" in error["error"]


def test_decrypt_uploaded_container(gui, sample_images, tmp_path):
    from descrypto import container, keys

    base, _ = gui
    key_path = tmp_path / "k.bin"
    keys.save_key(keys.generate_key(), str(key_path))
    enc_path = tmp_path / "img.enc"
    container.encrypt_file(sample_images[".jpg"], str(enc_path), keys.load_key(str(key_path)), "cbc")

    assert _upload(base, "container", str(enc_path))[0] == 200
    assert _upload(base, "key", str(key_path))[0] == 200
    status, result = _step(base, "decrypt_upload")
    assert status == 200 and result["file"] == "result.jpg"
    assert result["image"] and result["text_preview"] is None
    with urllib.request.urlopen(f"{base}/file/result.jpg") as response, open(sample_images[".jpg"], "rb") as fh:
        assert response.read() == fh.read()

    other = tmp_path / "other.bin"
    keys.save_key(keys.generate_key(), str(other))
    _upload(base, "key", str(other))
    status, error = _step(base, "decrypt_upload")
    assert status == 400 and "error" in error


@pytest.mark.parametrize("variant,mode,padding", [
    ("AES-128", "gcm", "pkcs7"), ("AES-256", "cbc", "x923"), ("AES-192", "ecb", "pkcs7"),
])
def test_aes_pipeline(gui, sample_images, variant, mode, padding):
    base, app = gui
    assert _upload(base, "file", sample_images[".png"])[0] == 200

    status, key = _step(base, "genkey", algorithm=variant)
    size = int(variant[4:]) // 8
    assert status == 200 and key["length"] == size and key["algorithm"] == variant
    assert key["parity_ok"] is None

    status, enc = _step(base, "encrypt", algorithm=variant, mode=mode, padding=padding)
    assert status == 200 and enc["header"]["algorithm"] == "AES"
    assert enc["header"]["key_bits"] == size * 8
    if mode == "gcm":
        assert enc["header"]["padding"] == "none" and len(enc["header"]["tag"]) == 32
        assert enc["cipher_bytes"] == enc["orig_size"]
    else:
        assert enc["cipher_bytes"] % 16 == 0

    assert enc["compare"]["available"] and enc["compare"]["same"]
    assert enc["compare"]["own"]["seconds"] > 0 and enc["compare"]["lib"]["seconds"] > 0

    status, dec = _step(base, "decrypt")
    assert status == 200 and dec["identical"]
    assert dec["compare"]["same"] and dec["compare"]["ratio"] > 1

    status, wrong = _step(base, "wrongkey")
    assert status == 200 and wrong["rejected"] and not wrong["leftover"]

    status, tamper = _step(base, "tamper")
    assert status == 200 and tamper["mode"] == mode and not tamper["leftover"]
    if mode == "gcm":
        assert tamper["rejected"] and "Автентифікація" in tamper["message"]

    for pixel_mode in ("ecb", "cbc"):
        status, pix = _step(base, "pixels", mode=pixel_mode, algorithm=variant)
        assert status == 200 and pix["size"] == [64, 48]
        status, back = _step(base, "restore", mode=pixel_mode)
        assert status == 200 and back["identical"]
    assert not [name for name in os.listdir(app.workdir) if name.endswith(".part")]


def test_aes_rejects_mismatched_choices(gui, sample_images, tmp_path):
    base, _ = gui
    _upload(base, "file", sample_images[".png"])
    _step(base, "genkey", algorithm="AES-128")
    status, error = _step(base, "encrypt", algorithm="AES-256", mode="cbc", padding="pkcs7")
    assert status == 400 and "16 байтів" in error["error"]
    status, error = _step(base, "encrypt", algorithm="AES-128", mode="cbc", padding="pkcs5")
    assert status == 400 and "PKCS#5" in error["error"]
    status, error = _step(base, "encrypt", algorithm="DES", mode="cbc", padding="pkcs7")
    assert status == 400 and "DES" in error["error"]
    status, error = _step(base, "genkey", algorithm="AES-100")
    assert status == 400 and "алгоритм" in error["error"]

    key = tmp_path / "k.bin"
    key.write_bytes(os.urandom(24))
    status, info = _upload(base, "key", str(key))
    assert status == 200 and info["algorithm"] == "AES-192"
    key.write_bytes(os.urandom(20))
    status, error = _upload(base, "key", str(key))
    assert status == 400 and "довжина ключа" in error["error"]


def test_decrypt_uploaded_gcm_container(gui, sample_images, tmp_path):
    from descrypto import container, keys

    base, _ = gui
    key = keys.generate_key(algorithm="AES-256")
    key_path = tmp_path / "k.bin"
    keys.save_key(key, str(key_path))
    enc_path = tmp_path / "img.enc"
    container.encrypt_file(sample_images[".bmp"], str(enc_path), key, "gcm", algorithm="AES")

    status, info = _upload(base, "container", str(enc_path))
    assert status == 200 and info["header"]["mode"] == "gcm" and info["header"]["tag"]
    assert _upload(base, "key", str(key_path))[0] == 200
    status, result = _step(base, "decrypt_upload")
    assert status == 200 and result["file"] == "result.bmp"

    blob = bytearray(enc_path.read_bytes())
    blob[-5] ^= 0x01
    enc_path.write_bytes(blob)
    assert _upload(base, "container", str(enc_path))[0] == 200
    status, error = _step(base, "decrypt_upload")
    assert status == 400 and "Автентифікація" in error["error"]


def test_password_vault(gui, tmp_path):
    base, app = gui
    status, key = _step(base, "genkey", algorithm="AES-128", show_key=True)
    assert status == 200
    status, vault = _step(base, "vault", password="s3cret")
    assert status == 200 and vault["size"] == 86
    assert vault["right_password"] == {"opened": True, "matches": True, "error": None}
    assert not vault["wrong_password"]["opened"] and "MAC" in vault["wrong_password"]["error"]
    assert not vault["tampered"]["opened"]
    assert _step(base, "vault", password="")[0] == 400

    stored = tmp_path / "key.enc"
    stored.write_bytes(open(app.path("key.enc"), "rb").read())
    os.remove(app.path("key.bin"))
    assert _upload(base, "vault", str(stored))[0] == 200
    assert _step(base, "vaultopen", password="wrong")[0] == 400
    status, opened = _step(base, "vaultopen", password="s3cret", show_key=True)
    assert status == 200 and opened["hex"] == key["hex"]

    junk = tmp_path / "junk.enc"
    junk.write_bytes(b"x" * 86)
    assert _upload(base, "vault", str(junk))[0] == 400

# Лабораторна робота №1 — DES і AES

Власні реалізації блокових шифрів **DES** (режими **ECB**, **CBC**) і
**AES-128/192/256** (режими **ECB**, **CBC**, **GCM**) зі схемами доповнення,
контейнером зашифрованого файла, демонстраційним шифруванням пікселів, потоковою
обробкою великих файлів, вимірюванням швидкодії та автоматизованими тестами.

> ⚠️ DES тут — **лише навчальний**. Ефективна довжина ключа 56 біт; не
> використовувати для захисту реальних даних. ECB також лише для демонстрації:
> він зберігає візуальні структури зображення.

## Структура

| Модуль | Призначення |
|---|---|
| `config/des_tables.json` | усі стандартні таблиці DES (IP, FP, E, P, PC1, PC2, зсуви, S-блоки) |
| `descrypto/des_tables.py` | завантаження й **валідація** таблиць: повнота, діапазони, повторення, взаємна оберненість IP/FP, сумарний зсув = 28 |
| `descrypto/des.py` | сам шифр: IP/FP, розширення E, S-блоки, P, розклад 16 раундових ключів, функція Фейстеля, 16 раундів, шифр/дешифр одного блока, біти парності ключа |
| `descrypto/aes.py` | AES-128/192/256: S-блок (обернення в GF(2⁸) + афінне перетворення), розширення ключа, `sub_bytes`/`inv_sub_bytes`, `shift_rows`/`inv_shift_rows`, `mix_columns`/`inv_mix_columns`, `add_round_key`; покроковий шифр/дешифр блока (`*_reference`) і швидкий через T-таблиці, побудовані з тих самих кроків |
| `descrypto/gcm.py` | GCM на власному AES: лічильник (inc32), GHASH у GF(2¹²⁸) з таблицями множення, nonce 96 біт, tag 128 біт; `GCMDecryptor` не видає даних до `verify()` |
| `descrypto/ciphers.py` | вибір алгоритму, допустимі режими й padding для кожного, перевірка довжини ключа |
| `descrypto/padding.py` | PKCS#7, PKCS#5, ANSI X9.23 (проміжні байти — **криптографічно випадкові**) з перевіркою під час зняття |
| `descrypto/modes.py` | ECB, CBC для будь-якого блокового шифру; потокові `StreamEncryptor`/`StreamDecryptor`; паралельні ECB-шифр/дешифр і CBC-дешифр |
| `descrypto/keys.py` | генерація (CSPRNG, `os.urandom`) ключів DES (8 Б) і AES (16/24/32 Б), збереження/завантаження у двійковий файл з перевіркою довжини, парність і відхилення слабких/напівслабких ключів DES, **сховище ключа під паролем** (scrypt + HMAC) |
| `descrypto/container.py` | формат `.enc`: сигнатура+версія, тип, алгоритм, довжина ключа, режим, padding, IV або nonce, довжина, ciphertext, tag для GCM; атомарний запис — за помилки частковий файл не лишається |
| `descrypto/image_demo.py` | декодування зображення до пікселів, шифрування лише піксельного масиву, збереження коректного BMP/PNG того самого розміру + `.meta.json` |
| `descrypto/compare.py` | після кожного шифрування/розшифрування AES (GUI і CLI) — та сама операція в PyCryptodome: час, МБ/с, пам'ять, побайтовий збіг результату |
| `descrypto/benchmark.py` | ≥5 запусків, медіана/min/max, МБ/с, пікова пам'ять, середовище; порівняння з PyCryptodome |
| `descli.py` | консольний інтерфейс із валідацією параметрів (`--algorithm des|aes`, `--mode ecb|cbc|gcm`) |
| `desgui.py`, `gui/index.html` | графічний інтерфейс у браузері (локальний сервер на `127.0.0.1`, без додаткових залежностей) |
| `tests/` | юніт- та інтеграційні тести (див. нижче) |

Криптографічне ядро (`descrypto/`) не залежить від CLI чи формату зображення.

## Встановлення

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

## Графічний інтерфейс

```bash
.venv/bin/python desgui.py
```

Програма запускає локальний сервер і відкриває сторінку в браузері. Достатньо
вибрати алгоритм (AES-128/192/256 або DES), режим, перетягнути зображення і
натиснути «Запустити»: генерується (або зчитується з двійкового файла) ключ,
файл шифрується у контейнер `.enc`, розшифровується і порівнюється з оригіналом
байт у байт, перевіряється відмова за неправильного ключа і за зміни одного біта
шифротексту (GCM відмовляє завжди, CBC/ECB цілісності не контролюють), після чого
пікселі шифруються в режимах ECB і CBC для візуального порівняння. Сторінка не
дає вибрати GCM для DES і PKCS#5 для AES. Для кожної операції показано час виконання і пік пам'яті. Режим,
схему padding і джерело ключа можна вибрати; ключ, контейнер і результати
зберігаються кнопками на сторінці. Окрема форма розшифровує готовий контейнер
`.enc` за файлом ключа.

Для показу пікселів зображення, більші за 640 пікселів по довшій стороні,
зменшуються (чистий Python: DES ≈0.17 МБ/с, AES ≈0.9 МБ/с); файлове шифрування завжди
обробляє файл повністю. Робочі файли лежать у тимчасовій папці й видаляються
після зупинки програми (`Ctrl+C`).

## Використання (CLI)

```bash
# перевірити таблиці DES
.venv/bin/python descli.py checktables

# ключ у двійковий файл (8 байтів, біти парності встановлено)
.venv/bin/python descli.py genkey --out key.bin
# ключ AES (16/24/32 байти)
.venv/bin/python descli.py genkey --algorithm aes-256 --out aes.bin
# ключ у сховище під паролем (додаткові бали)
.venv/bin/python descli.py genkey --out key.enc --password "s3cret"

# AES-GCM: nonce генерується випадково, tag перевіряється до запису даних
.venv/bin/python descli.py encrypt --algorithm aes --mode gcm --in photo.png --out photo.enc --key aes.bin
.venv/bin/python descli.py decrypt --in photo.enc --out photo.dec.png --key aes.bin
.venv/bin/python descli.py verify --algorithm aes --mode cbc --padding pkcs7 --in photo.png --key aes.bin
.venv/bin/python descli.py demo-encrypt --algorithm aes --in photo.png --out aes_ecb.png --key aes.bin --mode ecb
.venv/bin/python descli.py benchmark --algorithm aes-128 --mode gcm --size-mb 1 --runs 5

# файлове шифрування у контейнер .enc
.venv/bin/python descli.py encrypt --in photo.png --out photo.enc --key key.bin --mode cbc --padding pkcs7
.venv/bin/python descli.py decrypt --in photo.enc --out photo.dec.png --key key.bin

# перевірка коректності дешифрування (roundtrip, байт у байт)
.venv/bin/python descli.py verify --in photo.png --key key.bin --mode cbc --padding x923

# демонстраційне шифрування пікселів (візуальне порівняння ECB vs CBC)
.venv/bin/python descli.py demo-encrypt --in photo.png --out ecb.png --key key.bin --mode ecb
.venv/bin/python descli.py demo-encrypt --in photo.png --out cbc.png --key key.bin --mode cbc
.venv/bin/python descli.py demo-decrypt --in ecb.png --out ecb.restored.png --key key.bin

# бенчмарк власного DES vs PyCryptodome (чистий крипто-час); --algorithm aes-128 для AES
.venv/bin/python descli.py benchmark --size-mb 0.5 --runs 5 --mode cbc

# повне дослідження продуктивності (розділ 9): кілька розмірів, крипто- + повний час
.venv/bin/python descli.py study --sizes-mb 1,10,105 --runs 5 --mode cbc
```

> Власний DES у чистому Python дає ≈0.15 МБ/с (SP-блоки + бітово-паралельне
> розширення E), власний AES ≈0.9 МБ/с (T-таблиці), GCM ≈0.85 МБ/с. Бібліотечні
> реалізації дають десятки–сотні МБ/с. Для великих значень `--size-mb`
> дослідження триває довго.

Усі підкоманди перевіряють параметри (наявність файлів, довжину ключа, режим,
padding, цілість контейнера) і виводять зрозумілі повідомлення про помилки.

## Формат контейнера `.enc`

```
"IMGENC" (6 Б) | версія 2 (1 Б) | довжина заголовка (2 Б, BE) | JSON-заголовок | ciphertext | tag (16 Б, лише GCM)
```
Заголовок: `algorithm (DES|AES), key_bits, mode, padding (none для GCM), orig_type,
orig_length, iv|null, nonce|null, tag_length`. Для GCM tag дописується в кінець
файла (його неможливо знати до кінця шифрування), а **весь заголовок разом із
сигнатурою є AAD** — зміна nonce, режиму, типу чи довжини виявляється так само,
як зміна шифротексту чи tag. `container.read_header` повертає заголовок разом
із tag. Ключ у контейнері **не зберігається**. Дешифрування відновлює файл байт
у байт; за помилки padding/ciphertext/ключа/tag вихідний файл не створюється.

Розшифрування GCM двопрохідне: спершу GHASH по всьому шифротексту й порівняння
tag (`hmac.compare_digest`), і лише після успіху — розшифрування в тимчасовий
файл та його перейменування.

## Схеми padding

- **PKCS#7** — DES і AES; кожен доданий байт = кількість доданих байтів.
- **PKCS#5** — те саме, лише для 8-байтового блока (DES); для AES відхиляється.
- **ANSI X9.23** — останній байт = довжина padding; **решта байтів —
  криптографічно випадкові** (`os.urandom`). Задокументований вибір.

Якщо дані вже кратні блоку — додається повний блок padding. Пошкоджений padding
→ `PaddingError`, без повернення частково розшифрованих даних. GCM padding не
використовує.

## Ключі, IV, nonce

- Ключі лише з `os.urandom`; DES — 8 байтів з бітами парності, AES — 16/24/32.
- Завантажений ключ перевіряється на довжину; ключ іншої довжини, ніж у
  контейнері (`key_bits`), відхиляється з поясненням.
- IV для CBC (довжиною блока: 8 або 16 байтів) і nonce для GCM (12 байтів)
  генеруються заново для кожного шифрування й зберігаються в заголовку.
- Раундові ключі обнуляються (`wipe()`) після кожної файлової операції.
- Ключ не виводиться в консоль без `--show` / «Показати ключ».

## Потокова обробка

`container.encrypt_file` / `decrypt_file` читають і пишуть фрагментами
(`--buffer`, типово 1 МБ), тримаючи в пам'яті лише буфер + один блок. Файли
понад 100 МБ обробляються без завантаження в ОЗП.

## Тести

```bash
.venv/bin/python -m pytest -q            # усі, окрім великого файла (>100 МБ)
BIG_TEST=1 .venv/bin/python -m pytest tests/test_large_file.py   # файл 105 МБ (DES-CBC, AES-CBC, AES-GCM)
```

Покриття обов'язкового переліку завдання:

| № | Тест | Файл |
|---|---|---|
| 1 | відомі вектори DES, AES (FIPS-197), GCM (NIST) | `test_des_vectors.py`, `test_aes_vectors.py`, `test_gcm.py` |
| 2 | кожен режим (ECB, CBC, GCM) | `test_modes.py`, `test_aes_modes.py`, `test_gcm.py` |
| 3 | кожна схема padding | `test_padding.py` |
| 4 | дані нульової довжини | `test_modes.py::test_roundtrip_all_lengths[0]` |
| 5 | дані коротші за блок | `test_modes.py` (length=1,7) |
| 6 | довжина кратна блоку | `test_modes.py` (length=8,16) |
| 7 | довжина не кратна блоку | `test_modes.py` (length=9,17,100) |
| 8 | пошкоджений padding | `test_padding.py`, `test_modes.py` |
| 9 | некоректна довжина ключа | `test_keys.py`, `test_aes_vectors.py` |
| 10 | пошкоджений ciphertext | `test_modes.py`, `test_container.py`, `test_gcm.py` |
| 11 | змінені nonce, tag, AAD для GCM | `test_gcm.py`, `test_container.py` |
| 12 | неправильний ключ при дешифруванні | `test_container.py`, `test_gcm.py` |
| 13 | відновлення BMP/PNG/JPEG байт у байт | `test_container.py` |
| 14 | файл понад 100 МБ | `test_large_file.py` (DES_BIG_TEST=1) |
| 15 | порівняння з бібліотечною реалізацією | `test_des_vectors.py`, `test_aes_vectors.py`, `test_aes_modes.py`, `test_gcm.py` |
| 16 | відсутність часткового файла за помилки | `test_container.py` |
| — | валідація таблиць DES із файла | `test_tables.py` |
| — | інтерфейси: CLI і GUI, валідація параметрів | `test_cli.py`, `test_gui.py` |

## Вимірювання швидкодії

`.venv/bin/python descli.py benchmark` виводить середовище виконання (Python, платформа,
CPU, розмір буфера, кількість потоків) і для кожного експерименту — медіанний,
мінімальний і максимальний час, пропускну здатність (МБ/с) та пікову пам'ять,
окремо для власної реалізації і PyCryptodome (шифрування і дешифрування, для
DES і AES у кожному режимі). Час криптооперації вимірюється окремо
від файлового вводу/виводу.

---

# Лабораторна робота №2 — гібридне шифрування (RSA-OAEP-3072)

Файл шифрується DES/AES з Лаб1 **новим випадковим FEK**, а FEK захищається
**RSAES-OAEP** (RFC 8017) відкритим ключем адресата. Профіль: **RSA 3072 біт,
e = 65537, SHA-256, MGF1-SHA-256** (варіант 1, базовий).

| Модуль | Призначення |
|---|---|
| `descrypto/rsa.py` | **власне ядро**: решето + Міллер–Рабін (40 раундів), генерація простих (два старші біти = 1), ключ за FIPS 186-5 (\|p−q\| > 2^(n/2−100), d > 2^(n/2)), I2OSP/OS2IP, RSAEP, RSADP через CRT з маскуванням і перевіркою результату, MGF1, OAEP encode/decode з єдиною помилкою дешифрування |
| `descrypto/asn1.py` | власний строгий DER-кодер/декодер (INTEGER, BIT/OCTET STRING, NULL, OID, SEQUENCE) |
| `descrypto/rsakeys.py` | SPKI DER/PEM, PKCS#8 PEM, **закритий ключ під паролем** — PBES2 (PBKDF2-HMAC-SHA256, 600 000 ітерацій + AES-256-CBC на власному AES з Лаб1); перевірка типу, модуля 3072 біт, e = 65537, узгодженості p, q, d, CRT; відбиток SHA-256(SPKI DER) |
| `descrypto/hybrid.py` | контейнер **версії 2**, потокове шифрування/дешифрування, атомарна публікація результату |
| `descrypto/hybrid_bench.py` | вимірювання (розділ 6.3) |

Бібліотеки: цілі числа Python, `hashlib`, `secrets`/`os.urandom`. PyCryptodome —
**лише в тестах як еталон**.

## Команди

```bash
# пара ключів (закритий — PKCS#8 під паролем, права 0600)
.venv/bin/python descli.py rsa-genkey --out-public bob.enc.pub.pem --out-private bob.enc.key.pem --password "..."
.venv/bin/python descli.py fingerprint --key bob.enc.pub.pem        # звірити з колегою окремим каналом

# А шифрує для Б (можна --algorithm DES|AES-128|AES-192|AES-256, --mode ecb|cbc|gcm, --padding ...)
.venv/bin/python descli.py hybrid-encrypt --in photo.png --out photo.hyb --recipient bob.enc.pub.pem
.venv/bin/python descli.py hybrid-inspect --in photo.hyb
# Б розшифровує своїм закритим ключем
.venv/bin/python descli.py hybrid-decrypt --in photo.hyb --out photo.png --private bob.enc.key.pem --password "..."
# дослідження швидкодії
.venv/bin/python descli.py hybrid-study --sizes-mb 1,10,105 --runs 5
```

## Формат контейнера v2 (big-endian)

```
magic "HYBENC" (6) | version u8 = 2 | header_len u32 (профіль 1: ≤ 898, профіль 2: ≤ 147 972)
header:
  profile u16 = 1 (RSA-OAEP-3072/SHA-256/MGF1-SHA-256) | 2 (Goldwasser–Micali-3072)
  algorithm u8 (1 DES, 2 AES) | key_bits u16 | mode u8 (1 ECB, 2 CBC, 3 GCM)
  padding u8 (0 none, 1 pkcs7, 2 pkcs5, 3 x923) | orig_length u64
  orig_type_len u8 + orig_type (0–32 ASCII) | iv_len u8 + iv (0/8/16)
  nonce_len u8 + nonce (0/12) | tag_len u8 (0/16)
  recipient_id_len u16 + recipient_id (32 = SHA-256(SPKI DER адресата))
  wrapped_fek_len u16 + wrapped_fek (384)
ciphertext | tag (16, лише GCM)
```

* **OAEP-мітка** = `magic ‖ version ‖ header до wrapped_fek_len` — автентифікує всі
  метадані, відомі до захисту FEK (без циклічної залежності).
* **AAD GCM** = увесь завершений заголовок, разом із `wrapped_fek`.
* Розмір файла однозначно визначається заголовком і звіряється **до** RSA та
  виділення пам'яті; невідома версія/профіль/код — відмова без переходу на іншу схему.
* Порядок дешифрування: заголовок → розмір → `recipient_id` = мій ключ → OAEP →
  довжина FEK → (GCM: перевірка tag) → дешифрування в приватний тимчасовий файл
  (`mkstemp`, 0600) → `os.replace`. За помилки файл видаляється, наявний файл
  призначення не змінюється. ECB/CBC не мають MAC — пошкодження шифротексту
  виявляється лише частково (padding/довжина).

## Тести Лаб2

`tests/test_rsa.py`, `tests/test_rsakeys.py`, `tests/test_hybrid.py`, `tests/test_hybrid_cli.py`:
прості/складені (зокрема числа Кармайкла), профіль ключа, OAEP із фіксованим seed
**байт у байт збігається з PyCryptodome**, взаємне шифрування/дешифрування з бібліотекою,
FEK усіх довжин і з початковими нулями, нова випадковість, неправильний ключ/мітка,
пошкоджений `wrapped_fek`, некоректне OAEP-кодування; імпорт/експорт ключів в обидва
боки з PyCryptodome (включно із зашифрованим PKCS#8 трьох варіантів), неправильний
тип/модуль/експонента, пошкоджений DER; контейнер — усі алгоритми/режими/padding ×
довжини 0, 1, 15, 16, 17, 1000, обмін А→Б і Б→А з BMP/PNG/JPEG, **зміна кожного байта
заголовка**, ciphertext і tag, підміна `recipient_id`, обрізання, зайві байти, невідомі
версія/профіль, надмірні довжини, відсутність часткового файла; файл 105 МБ
(`BIG_TEST=1`).

## Профіль 2 — Goldwasser–Micali-3072

Ймовірнісна криптосистема Goldwasser–Micali (1984), безпека — припущення про
складність задачі квадратичної лишковості (QR) за складеним модулем.

| Модуль | Призначення |
|---|---|
| `descrypto/gm.py` | **власне ядро**: символ Якобі, символ Лежандра (критерій Ейлера), прості Блюма p ≡ q ≡ 3 (mod 4), ключ n = p·q (рівно 3072 біт, \|p−q\| > 2^(1536−100)), псевдоквадрат y = n − 1, шифрування біта c = y^b·x² mod n, дешифрування за (c/p) з перевіркою (c/p) = (c/q) ≠ 0 |
| `descrypto/gmkeys.py` | власний DER/PEM-формат ключів, закритий ключ під паролем (PBES2 з `rsakeys.py`), перевірка профілю, відбиток SHA-256 |

**Формат ключів** (DER, цілі — ASN.1 INTEGER):

```
GMPublicKey  ::= SEQUENCE { modulus n, pseudosquare y }                    PEM "GM PUBLIC KEY"
GMPrivateKey ::= SEQUENCE { version 0, modulus n, pseudosquare y, p, q }   PEM "GM PRIVATE KEY"
під паролем: EncryptedPrivateKeyInfo(PBES2) над DER GMPrivateKey           PEM "ENCRYPTED GM PRIVATE KEY"
recipient_id = SHA-256(DER GMPublicKey)
```

Імпорт перевіряє: модуль рівно 3072 біт, n непарне й не квадрат, n ≡ 1 (mod 4),
1 < y < n, (y/n) = +1; для закритого — p·q = n, p, q прості, (y/p) = (y/q) = −1.

**Захист FEK.** M = FEK ‖ check, де check = HMAC-SHA-256(FEK, "GM-FEK-CHECK" ‖ мітка)[:16],
мітка — та сама, що OAEP-мітка профілю 1. Кожен біт M (від старшого біта першого байта)
шифрується окремо в число з 384 байтів, тож `wrapped_fek` = (len(FEK) + 16) · 8 · 384 Б:
DES — 73 728 Б, AES-128 — 98 304 Б, AES-192 — 122 880 Б, AES-256 — 147 456 Б.
Для профілю 2 поле `wrapped_fek_len` має ширину **u32**, а межа `header_len` визначається
профілем (читається перед рештою заголовка). check потрібен тому, що GM гомоморфний
(c₁·c₂ ↦ b₁ ⊕ b₂, c·y ↦ ¬b): без нього можна непомітно інвертувати біти FEK і підмінити метадані.

```bash
.venv/bin/python descli.py gm-genkey --out-public bob.gm.pub.pem --out-private bob.gm.key.pem --password "..."
.venv/bin/python descli.py fingerprint --key bob.gm.pub.pem
.venv/bin/python descli.py hybrid-encrypt --in photo.png --out photo.hyb --recipient bob.gm.pub.pem
.venv/bin/python descli.py hybrid-decrypt --in photo.hyb --out photo.png --private bob.gm.key.pem --password "..."
.venv/bin/python descli.py hybrid-study --profile gm --sizes-mb 1,10,105 --runs 5
```

Тип ключа (RSA чи GM) визначається за PEM-міткою; контейнер профілю 2 не відкривається
ключем RSA і навпаки. Тести: `tests/test_gm.py`, `tests/test_hybrid_gm.py`, `test_cli_gm_flow`
у `tests/test_hybrid_cli.py`.

---

# Лабораторна робота №3А — цифровий підпис гібридного контейнера

Поверх контейнера Лаб2 (C2) додано підписану оболонку `.senc`: отримувач
перевіряє, що C2 підписав **заздалегідь довірений** ключ відправника і що C2 не
змінено, — і лише тоді розшифровує.

| Модуль | Призначення |
|---|---|
| `descrypto/sigkeys.py` | ключі підпису: **Ed25519** (профіль 1) і RSA-PSS-3072/SHA-256/salt 32 (профіль 2, додаткове); SPKI DER/PEM, PKCS#8 PEM лише під паролем; `sender_key_id` = SHA-256(SPKI DER) |
| `descrypto/trust.py` | `TrustStore` — локальний список «учасник → перевірений ключ»; `ReplayLog` — журнал прийнятих повідомлень (додаткове) |
| `descrypto/envelope.py` | формат `.senc`, потокове хешування, підпис, перевірки, дешифрування перевіреної копії |
| `descrypto/envelope_bench.py` | вимірювання (розділ 8) |
| `senccli.py` | консольний інтерфейс Лаб3 |

Ed25519/RSA-PSS, SHA-256 і формати ключів — з PyCryptodome (дозволено умовою).
Ключі підпису **окремі** від ключів RSA для FEK.

## Як користуватися

```bash
# 1. Кожен створює ключ підпису (і ключ RSA для FEK з Лаб2)
.venv/bin/python senccli.py genkey --out-public alice.sig.pub.pem --out-private alice.sig.key.pem
#    → друкує відбиток (sender_key_id)

# 2. Обмін відкритими ключами; відбиток звіряють УСНО / іншим каналом, потім:
.venv/bin/python senccli.py trust-add --store bob.trust.json --name Alice \
    --key alice.sig.pub.pem --fingerprint "9BD4 6C37 …"     # без збігу відбитка ключ не додається
.venv/bin/python senccli.py trust-list --store bob.trust.json

# 3. Аліса шифрує для Боба і підписує (або `sign` для готового C2)
.venv/bin/python senccli.py encrypt-sign --in photo.png --out photo.senc \
    --recipient bob.enc.pub.pem --sig-key alice.sig.key.pem

# 4. Боб перевіряє і розшифровує
.venv/bin/python senccli.py verify  --in photo.senc --store bob.trust.json
.venv/bin/python senccli.py decrypt --in photo.senc --out photo.png --store bob.trust.json \
    --private bob.enc.key.pem --replay-log bob.replay.log
.venv/bin/python senccli.py inspect --in photo.senc        # структура без перевірок
.venv/bin/python senccli.py study --sizes-mb 1,10,105 --runs 5
```

Пароль можна не передавати в `--password` — тоді програма запитає його.
Приклад із відкритими тестовими ключами, контейнером і очікуваним виводом —
`examples/lab3/` (закриті ключі прикладу лежать у `examples/lab3/private/`, яку
виключено з git).

## Формат `.senc` (точно за розділом 7)

```
magic "L3SIGN01" (8) | manifest_length u32 (103–230) | M | C2 (container_length байтів)
| signature_length u16 (64 Ed25519 / 384 RSA-PSS) | signature

M: version u16 = 1 | signature_profile u16 (1 Ed25519, 2 RSA-PSS) | sender_key_id (32)
   | recipient_id_length u16 | recipient_id (1–128, точний recipient_id з C2 — 32 байти)
   | message_id (16 випадкових) | created_at u64 (Unix, UTC) | container_length u64
   | container_hash (32) = SHA-256(усі байти C2)

Підписується T = "LAB3-SIGNED-CONTAINER\0" ‖ M — звичайним Ed25519 (не Ed25519ph).
```

Новий профіль 2 (додаткове завдання): RSA-PSS, RSA 3072, SHA-256, MGF1-SHA-256,
salt 32 байти; формат той самий, `signature_length` = 384.

**Відправник** пише `.senc` одним проходом: заглушка M → потокове копіювання C2 з
хешуванням → підпис → запис M на місце заглушки → атомарне перейменування.

**Отримувач** (`open_envelope`):
1. сигнатура; `manifest_length` у межах 103–230 **до** читання; строгий розбір M;
2. точний розмір файла = 12 + M + `container_length` + 2 + підпис (обрізання,
   завеликі/суперечливі довжини, зайві байти — відмова без виділення пам'яті);
3. `signature_length` відповідає профілю; пошук ключа за `sender_key_id` у
   `TrustStore` (невідомий — відмова; ключ із повідомлення не додається);
4. перевірка підпису T; потокове копіювання C2 у **приватну тимчасову копію** (0600)
   з хешуванням і звірянням `container_hash`;
5. адресат: M = заголовок C2 = мій ключ дешифрування;
6. (журнал повторів) → дешифрування **саме перевіреної копії** засобами Лаб2 з
   перевіркою GCM-tag → атомарна публікація; тимчасові дані видаляються завжди.

**Захист від повторів** (`--replay-log`): перед дешифруванням пишеться `pending
sender_key_id message_id`, після успіху — `accepted …`. Пара з `accepted` —
повтор, відмова (також після перезапуску). Пара лише з `pending` — повторна
спроба після збою, дозволена.

## Тести Лаб3

`tests/test_sigkeys.py`, `tests/test_envelope.py`, `tests/test_senccli.py`:

| Вимога (розділ 8) | Тест |
|---|---|
| ключі, експорт, повторне читання, правильний/неправильний пароль; підпис і перевірка після перезапуску (окремий процес) | `test_export_reimport_and_password`, `test_sign_and_verify_after_restart` |
| вектори RFC 8032 (TEST 1–3) | `test_rfc8032_vectors` |
| обмін А→Б і Б→А, BMP/PNG/JPEG байт у байт; порожній файл; > 100 МБ | `test_exchange_a_to_b_and_b_to_a_images`, `test_empty_file`, `test_large_file_over_100mb` (`BIG_TEST=1`) |
| зміна байта C2 (4 місця), підпису, кожної групи полів маніфесту | `test_c2_byte_change`, `test_signature_change`, `test_manifest_field_change` (9 полів) |
| неправильний довірений ключ; невідомий `sender_key_id`; ключ зловмисника за ключ А | `test_wrong_trusted_key_for_name`, `test_unknown_signer`, `test_attacker_claims_alice_key_id`, `test_trust_refuses_replacing_alice_with_attacker_key`, `test_trust_requires_matching_fingerprint` |
| підміна `recipient_id`; коректний підпис, але адресат ≠ C2; неправильний ключ дешифрування | `test_recipient_id_substituted_without_resign`, `test_recipient_id_substituted_and_resigned`, `test_wrong_decryption_key` |
| обрізаний файл, завеликі/суперечливі довжини, невідомий профіль, зайві байти | `test_truncated`, `test_manifest_length_bounds_checked_before_read`, `test_huge_container_length_no_allocation`, `test_signature_length_field`, `test_trailing_bytes`, `test_manifest_field_change[profile]` |
| C2 з неправильним GCM-tag: підпис проходить, GCM — ні | `test_bad_gcm_tag_signed_by_sender` |
| після кожної помилки немає вихідного файла, наявний не пошкоджено, немає `.part` | спільний помічник `_fails` у всіх негативних тестах |
| повтори, RSA-PSS (додаткове) | `test_replay_detected_after_restart`, `test_retry_after_failure_allowed`, `test_failed_processing_does_not_mark_accepted`, `test_rsa_pss_profile_envelope` |

```bash
.venv/bin/python -m pytest -q                       # усе, окрім файлів > 100 МБ
BIG_TEST=1 .venv/bin/python -m pytest -q tests/test_hybrid.py tests/test_envelope.py -k large
```

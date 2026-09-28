# Лабораторна робота №1 — частина DES

Власна навчальна реалізація блокового шифру **DES** із режимами **ECB** і **CBC**,
схемами доповнення, контейнером зашифрованого файла, демонстраційним шифруванням
пікселів, потоковою обробкою великих файлів, вимірюванням швидкодії та
автоматизованими тестами.

> ⚠️ DES тут — **лише навчальний**. Ефективна довжина ключа 56 біт; не
> використовувати для захисту реальних даних.

## Структура

| Модуль | Призначення |
|---|---|
| `config/des_tables.json` | усі стандартні таблиці DES (IP, FP, E, P, PC1, PC2, зсуви, S-блоки) |
| `descrypto/des_tables.py` | завантаження й **валідація** таблиць: повнота, діапазони, повторення, взаємна оберненість IP/FP, сумарний зсув = 28 |
| `descrypto/des.py` | сам шифр: IP/FP, розширення E, S-блоки, P, розклад 16 раундових ключів, функція Фейстеля, 16 раундів, шифр/дешифр одного блока, біти парності ключа |
| `descrypto/padding.py` | PKCS#7, PKCS#5, ANSI X9.23 (проміжні байти — **криптографічно випадкові**) з перевіркою під час зняття |
| `descrypto/modes.py` | ECB, CBC; потокові `StreamEncryptor`/`StreamDecryptor`; паралельні ECB-шифр/дешифр і CBC-дешифр |
| `descrypto/keys.py` | генерація (CSPRNG), збереження/завантаження ключа у двійковий файл, перевірка довжини й парності, **сховище ключа під паролем** (scrypt + HMAC) |
| `descrypto/container.py` | формат `.enc`: сигнатура+версія, тип, алгоритм, режим, padding, IV, довжина, ciphertext, tag(=null); атомарний запис — за помилки частковий файл не лишається |
| `descrypto/image_demo.py` | декодування зображення до пікселів, шифрування лише піксельного масиву, збереження коректного BMP/PNG того самого розміру + `.meta.json` |
| `descrypto/benchmark.py` | ≥5 запусків, медіана/min/max, МБ/с, пікова пам'ять, середовище; порівняння з PyCryptodome |
| `descli.py` | консольний інтерфейс із валідацією параметрів |
| `tests/` | юніт- та інтеграційні тести (див. нижче) |

Криптографічне ядро (`descrypto/`) не залежить від CLI чи формату зображення.

## Встановлення

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

## Використання (CLI)

```bash
# перевірити таблиці DES
python descli.py checktables

# ключ у двійковий файл (8 байтів, біти парності встановлено)
python descli.py genkey --out key.bin
# ключ у сховище під паролем (додаткові бали)
python descli.py genkey --out key.enc --password "s3cret"

# файлове шифрування у контейнер .enc
python descli.py encrypt --in photo.png --out photo.enc --key key.bin --mode cbc --padding pkcs7
python descli.py decrypt --in photo.enc --out photo.dec.png --key key.bin

# перевірка коректності дешифрування (roundtrip, байт у байт)
python descli.py verify --in photo.png --key key.bin --mode cbc --padding x923

# демонстраційне шифрування пікселів (візуальне порівняння ECB vs CBC)
python descli.py demo-encrypt --in photo.png --out ecb.png --key key.bin --mode ecb
python descli.py demo-encrypt --in photo.png --out cbc.png --key key.bin --mode cbc
python descli.py demo-decrypt --in ecb.png --out ecb.restored.png --key key.bin

# бенчмарк власного DES vs PyCryptodome (чистий крипто-час)
python descli.py benchmark --size-mb 0.5 --runs 5 --mode cbc

# повне дослідження продуктивності (розділ 9): кілька розмірів, крипто- + повний час
python descli.py study --sizes-mb 1,10,105 --runs 5 --mode cbc
```

> Власний DES у чистому Python дає ≈0.15 МБ/с (SP-блоки + бітово-паралельне
> розширення E). Це очікувано: сенс завдання — показати різницю з бібліотечним
> DES (десятки МБ/с). Для великих значень `--size-mb` дослідження триває довго.

Усі підкоманди перевіряють параметри (наявність файлів, довжину ключа, режим,
padding, цілість контейнера) і виводять зрозумілі повідомлення про помилки.

## Формат контейнера `.enc`

```
"DESENC" (6 Б) | версія (1 Б) | довжина заголовка (2 Б, BE) | JSON-заголовок | ciphertext
```
Заголовок: `algorithm, mode, padding, orig_type, orig_length, iv|null, tag|null`.
Ключ у контейнері **не зберігається**. Дешифрування відновлює файл байт у байт;
за помилки padding/ciphertext/ключа вихідний файл не створюється.

## Схеми padding

- **PKCS#7** — DES і AES; кожен доданий байт = кількість доданих байтів.
- **PKCS#5** — те саме, лише для 8-байтового блока (DES).
- **ANSI X9.23** — останній байт = довжина padding; **решта байтів —
  криптографічно випадкові** (`os.urandom`). Задокументований вибір.

Якщо дані вже кратні блоку — додається повний блок padding. Пошкоджений padding
→ `PaddingError`, без повернення частково розшифрованих даних.

## Потокова обробка

`container.encrypt_file` / `decrypt_file` читають і пишуть фрагментами
(`--buffer`, типово 1 МБ), тримаючи в пам'яті лише буфер + один блок. Файли
понад 100 МБ обробляються без завантаження в ОЗП.

## Тести

```bash
.venv/bin/python -m pytest -q            # усі, окрім великого файла (>100 МБ)
DES_BIG_TEST=1 .venv/bin/python -m pytest tests/test_large_file.py   # файл 105 МБ
```

Покриття обов'язкового переліку завдання:

| № | Тест | Файл |
|---|---|---|
| 1 | відомі вектори DES | `test_des_vectors.py` |
| 2 | кожен режим (ECB, CBC) | `test_modes.py` |
| 3 | кожна схема padding | `test_padding.py` |
| 4 | дані нульової довжини | `test_modes.py::test_roundtrip_all_lengths[0]` |
| 5 | дані коротші за блок | `test_modes.py` (length=1,7) |
| 6 | довжина кратна блоку | `test_modes.py` (length=8,16) |
| 7 | довжина не кратна блоку | `test_modes.py` (length=9,17,100) |
| 8 | пошкоджений padding | `test_padding.py`, `test_modes.py` |
| 9 | некоректна довжина ключа | `test_keys.py` |
| 10 | пошкоджений ciphertext | `test_modes.py`, `test_container.py` |
| 12 | неправильний ключ при дешифруванні | `test_container.py` |
| 13 | відновлення BMP/PNG/JPEG байт у байт | `test_container.py` |
| 14 | файл понад 100 МБ | `test_large_file.py` (DES_BIG_TEST=1) |
| 15 | порівняння з бібліотечною реалізацією | `test_des_vectors.py` |
| 16 | відсутність часткового файла за помилки | `test_container.py` |
| — | валідація таблиць DES із файла | `test_tables.py` |

(Пункт 11 — GCM — стосується лише AES і в частині DES не реалізується.)

## Вимірювання швидкодії

`python descli.py benchmark` виводить середовище виконання (Python, платформа,
CPU, розмір буфера, кількість потоків) і для кожного експерименту — медіанний,
мінімальний і максимальний час, пропускну здатність (МБ/с) та пікову пам'ять,
окремо для власного DES і PyCryptodome. Час криптооперації вимірюється окремо
від файлового вводу/виводу.

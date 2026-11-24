# EKI-TK: шпаргалка оператора — заведение ключей и абонентов

> Практическая выжимка: полный сквозной пример «от транспортного ключа до
> абонента в сети» с готовыми командами. Формальная процедура —
> `PROFILE-LOADING-INSTRUCTIONS.md`; архитектура и ограничения —
> `EKI-TK-ENCRYPTION.md`; спецификация формата файла и утилит —
> `.deploy/profiles/README.md`.
>
> Все команды выполняются на стенде из корня репозитория
> (`cd ~/open5gs-compose`). Значения ключей (TK, Ki, OPc, OP, root-token,
> unseal-key) **никогда не печатаются**: утилиты не выводят их сами;
> проверяются длины/метаданные/`cmp`.

## Термины и сокращения

| Термин | Расшифровка |
|---|---|
| **КХПД** — Ключевой центр хранения и персонализации данных (в документах репозитория встречается написание «КПХД», в коде — KPXD) | Сторона, которая персонализирует UICC/SIM, формирует индивидуальные ключи абонента (Ki, OPc) и передаёт их в сеть в зашифрованном транспортным ключом виде. |
| **TK** (Transport Key) | Транспортный ключ AES-128 (16 байт / 32 hex), которым КХПД шифрует Ki и OPc при передаче в сеть. Хранится только в KMS; в файлах и логах не присутствует. |
| **EKI** | Индекс (номер) транспортного ключа — целое > 0. Передаётся в файле; по нему сеть берёт TK из KMS. Самим ключом не является. |
| **Ki** | Индивидуальный ключ аутентификации абонента (128 бит), разделяемый UE и AUC (MILENAGE). |
| **OPc** | Operator Variant Key (128 бит) — операторский ключ MILENAGE; авторитетно задаётся КХПД (записывается на UICC при персонализации). |
| **OP** | Сетевой операторский ключ MILENAGE (128 бит). Fallback: если файл без `E_OPC`, сеть выводит `OPc = AES128(OP, Ki)` (TS 35.208 Annex C). |
| **E_KI / E_OPC** | Ki и OPc, зашифрованные TK: `AES-128-ECB(TK, значение)` — 32 hex. |
| **AMF** | Authentication Management Field — 5G-поле (1–4 hex, по умолчанию `8000`). |
| **HMAC** (Hash-based Message Authentication Code) | Код аутентификации сообщений на основе криптографической хеш-функции: подтверждает целостность и авторство данных при наличии общего секретного ключа. Здесь — HMAC-SHA256 (64 hex) над строкой профиля с ключом HK, производным от TK (§10.2); опциональная последняя колонка файла. ECB сам не аутентифицирует — контроль целостности строки закрывает HMAC. |
| **HK** | Ключ HMAC: `SHA256(TK_hex + "pLTE-inBOX-EKI-MAC")` — точная формула в §10.2. |
| **AUC** | Центр аутентификации; в open5gs — коллекция `subscribers` MongoDB (обслуживают HSS/UDM/UDR). |
| **KMS** | Key Management System — система управления ключами; в этом стенде OpenBao (хранилище KV v2). |
| **IMSI** | Международный идентификатор абонента (14–15 цифр). |
| **MILENAGE** | Набор алгоритмов аутентификации/генерации ключей 3GPP (TS 35.205–35.209). |
| **fail-closed** | Принцип загрузки: любая ошибка (неизвестный EKI, недоступный KMS, HMAC mismatch, битый формат) прерывает импорт целиком — в БД не пишется ничего. |
| **GSMA FS.28** | Отраслевой документ GSMA, по которому оценивается защита учётных данных абонентов; уровень соответствия прототипа — «Acceptable» (см. `FS28-ARCHITECTURE-ANALYSIS.md`). |

## 1. Утилиты (`.deploy/scripts/`)

| Утилита | Назначение |
|---|---|
| `tk-mgmt.sh` | Жизненный цикл транспортного ключа (TK) в OpenBao: `create <EKI>`, `import <EKI> <файл>`, `meta <EKI>`, `revoke <EKI>`. Значение не печатается; существующий EKI не перегенерируется. |
| `sim-kpdh.sh` | Симулятор «КХПД»: `--gen <EKI> <IMSI>` (новый случайный Ki) или `--rekey <EKI> <IMSI> --ki <32hex>` (перешифровать известный); флаги `--opc <32hex>` / `--opc-derive`, `--amf`, `--hmac`, `--out <file>`. |
| `import-profiles.sh` | Импорт загрузочного CSV в AUC (MongoDB `subscribers`): fail-closed, идемпотентный, сам подхватывает TLS до mongod и DB_URI работающего стека. |
| `network-op-set.sh` | Регистрация сетевого OP (MILENAGE) в KMS. Нужен только для `--opc-derive` и legacy-файлов без `E_OPC`. Аргумент: файл с 32 hex (предпочтительно) либо само значение. |
| `profile-mgmt.py` | Операции над абонентами после загрузки: `show/list/add/update/edit/del/revoke/purge/delete-all/restore`; массовое редактирование KV/CSV/JSON. |
| `verify-encrypted-stack.sh` | Комплексная проверка стека: шифрование, TLS, KEK, TK, plaintext-IMSI, WebUI. |
| `inspect-stand.sh` | Инспекция: контейнеры, монтирования, где живут данные, config-hash проекта. |
| `gen-tk-file.sh` | Тестовый файл ключа (32 hex) для отработки потока `tk-mgmt.sh import`. |
| `lib-bao.sh` | Общая библиотека доступа к OpenBao (`BAO_ADDR`, `BAO_CA_FILE`, `BAO_TOKEN_FILE`). |

Формат загрузочного файла (v1): `IMSI,EKI,E_KI,E_OPC,AMF[,HMAC]` —
`E_KI = AES-128-ECB(TK_EKI, Ki)`, `E_OPC` шифруется тем же TK (связка
«EKI ↔ OPc»), `HMAC` (64 hex) опционален. Plaintext-ключей в файле нет.
Старый формат без `E_OPC` принимается автоматически (разбор по числу колонок
и длине 4-й).

## 2. Предусловия (проверка за минуту)

```bash
# 2.1. Стек поднят и здоров (секции без FAIL; 0/4/6/7/9 осмысленны)
bash .deploy/scripts/verify-encrypted-stack.sh

# 2.2. Операторский токен OpenBao актуален (иначе EKI-скрипты получат 403)
sudo cmp -s .deploy/secrets/bao-root-token \
  .deploy/docker/local-data/openbao/secrets/root-token && echo TOKEN_OK
```

Если OpenBao переинициализировался (например, после чистого деплоя) — обновить
операторскую копию токена:

```bash
sudo cp .deploy/docker/local-data/openbao/secrets/root-token .deploy/secrets/bao-root-token
sudo chown "$(id -u):$(id -g)" .deploy/secrets/bao-root-token
chmod 600 .deploy/secrets/bao-root-token
```

## 3. Сквозной пример: ключ → абонент в AUC

### Шаг 1. Завести транспортный ключ (EKI)

```bash
bash .deploy/scripts/tk-mgmt.sh create 1
# EKI 1: TK created and stored at secret/transport-keys/eki-1 (value never printed).

bash .deploy/scripts/tk-mgmt.sh meta 1
# EKI: 1
# current_version: 1        <- ключ зарегистрирован (значение не печатается)
```

Ключ от поставщика (КХПД) вместо генерации в сети:

```bash
bash .deploy/scripts/gen-tk-file.sh /tmp/tk1.hex          # тестовый ключ (для отработки)
bash .deploy/scripts/tk-mgmt.sh import 1 /tmp/tk1.hex     # существующий EKI не перезапишется
shred -u /tmp/tk1.hex
```

### Шаг 2. Сгенерировать загрузочный файл («со стороны КХПД»)

Вариант A — сетевой OP зарегистрирован в KMS (OPc выводится из него):

```bash
bash .deploy/scripts/sim-kpdh.sh --gen 1 999990000000101 --opc-derive \
     --out .deploy/profiles/load-eki-1.csv
```

Вариант B — OPc формирует «КХПД» (сетевой OP сети не нужен):

```bash
OPC=$(openssl rand -hex 16)
bash .deploy/scripts/sim-kpdh.sh --gen 1 999990000000101 --opc "$OPC" \
     --out .deploy/profiles/load-eki-1.csv
unset OPC
```

С контролем целостности (HMAC; сам ECB не аутентифицирован — без HMAC порча
`E_KI` не детектируется):

```bash
OPC=$(openssl rand -hex 16)
bash .deploy/scripts/sim-kpdh.sh --gen 1 999990000000102 --opc "$OPC" --hmac \
     --out .deploy/profiles/load-eki-1-hmac.csv
unset OPC
```

Массовая загрузка (несколько IMSI в одном файле): скрипт **дописывает** строки
в указанный `--out`-файл (заголовок создаётся при первом вызове), поэтому
партия генерируется последовательными вызовами — по одному на абонента,
у каждого свой случайный Ki и свой OPc:

```bash
for IMSI in 999990000000101 999990000000102 999990000000103; do
  OPC=$(openssl rand -hex 16)
  bash .deploy/scripts/sim-kpdh.sh --gen 1 "$IMSI" --opc "$OPC" --hmac \
       --out .deploy/profiles/load-eki-1.csv
  unset OPC
done

bash .deploy/scripts/import-profiles.sh .deploy/profiles/load-eki-1.csv
# [row 1] imsi=999990000000101 eki=1: subscriber created
# [row 2] imsi=999990000000102 eki=1: subscriber created
# [row 3] imsi=999990000000103 eki=1: subscriber created
# Import complete: ... rows=3 created=3 ...
```

Замечания:
- вся партия шифруется одним TK (один EKI на файл; технически строки с
  разными EKI в одном файле допустимы — TK выбирается построчно, — но
  обычная практика — один EKI на партию);
- `--hmac` опционален (уберите, если партия без HMAC); имя `--out`-файла
  произвольное;
- повторная генерация тех же IMSI создаёт НОВЫЕ случайные Ki — для
  повторного импорта используйте тот же файл, а не новый цикл;
- готовый CSV от КХПД загружается так же (формат — §10) — по строке на
  абонента, файл обрабатывается целиком.

### Шаг 3. Проверить файл (структура, без значений)

```bash
awk -F, '!/^#/ {print "imsi="$1" eki="$2" cols="NF \
  " len_EKI="length($3) " len_EOPC="length($4) " len_HMAC="length($6)}' \
  .deploy/profiles/load-eki-1.csv
# cols=5 (без HMAC) или 6 (с HMAC); len_EKI=len_EOPC=32; len_HMAC=64
```

### Шаг 4. Импорт в AUC

```bash
bash .deploy/scripts/import-profiles.sh .deploy/profiles/load-eki-1.csv
# [row 1] imsi=999990000000101 eki=1: subscriber created
# Import complete: file=... rows=1 created=1 updated=0 unchanged=0
```

- Повторный импорт того же файла → `security keys nochange` (идемпотентно,
  дубликатов не создаётся).
- Файл с тем же IMSI, но ключами под новым EKI → `security keys updated`.
- Любая ошибка (неизвестный/отозванный EKI, KMS недоступен, HMAC mismatch,
  битый формат) → `[row N] FAIL: ... - import ABORTED (fail-closed)` —
  в БД не пишется ничего.

### Шаг 5. Проверить абонента в AUC (длины, не значения)

```bash
docker compose exec -T mongodb mongo --tls --tlsCAFile /etc/mongodb-tls-ca/ca.crt \
  open5gs --quiet --eval 'var s=db.subscribers.findOne({imsi:"999990000000101"}); \
  print("k="+s.security.k.length+" opc="+s.security.opc.length+" amf="+s.security.amf)'
# k=32 opc=32
```

### Шаг 6 (опционально). Сетевой OP

Нужен только для `--opc-derive` (вариант A) и legacy-файлов без `E_OPC` —
тогда импортёр выводит `OPc = AES128(OP, Ki)` (TS 35.208 Annex C) с
предупреждением по строке:

```bash
bash .deploy/scripts/network-op-set.sh /путь/к/op.hex    # файл с 32 hex; значение не печатается
shred -u /путь/к/op.hex
```

## 4. Ротация транспортного ключа

```bash
bash .deploy/scripts/tk-mgmt.sh create 2                                  # 1) новый TK

OPC=$(openssl rand -hex 16)                                               # 2) файл с EKI=2
bash .deploy/scripts/sim-kpdh.sh --gen 2 999990000000102 --opc "$OPC" \
     --out .deploy/profiles/load-eki-2.csv && unset OPC

bash .deploy/scripts/import-profiles.sh .deploy/profiles/load-eki-2.csv   # 3) security keys updated

bash .deploy/scripts/tk-mgmt.sh revoke 1                                  # 4) отзыв старого TK
#    last-resort бэкап: .deploy/secrets/revoked/eki-1-<ts>.hex (gitignored, 600)

bash .deploy/scripts/import-profiles.sh .deploy/profiles/load-eki-1.csv   # 5) негативный контроль
#    [row 1] FAIL: TK for EKI=1 not available ... - import ABORTED (fail-closed)
```

После `revoke` файлы со старым EKI больше не импортируются (односторонняя
операция). Ротация не меняет уже расшифрованные ключи абонентов в AUC —
работающее ядро не затрагивается (KMS в рантайме ядру не нужен).

## 5. Управление абонентами после загрузки (`profile-mgmt.py`)

```bash
python3 .deploy/scripts/profile-mgmt.py list
python3 .deploy/scripts/profile-mgmt.py show 999990000000101

# массовое редактирование: KV (строка = пакет изменений, не указанное не трогается)
python3 .deploy/scripts/profile-mgmt.py edit <file.kv> [--dry-run] [--backup]
#   imsi=999990000000101, apn=internet, qos=9, ambr_d=500M, ipv4=10.167.71.200
#   imsi=999990000000101, apn=ims, apn_type=4, sst=1, sd=201111
#   imsi=999990000000101, rename_apn=old:new | del_apn=name    # сессии, до 4/slice
#   imsi=999990000000102, msisdn=79990000000102
#   imsi=999990000000102, ipv4=                # пустое значение = ОЧИСТИТЬ поле

python3 .deploy/scripts/profile-mgmt.py revoke 999990000000101   # barring (subscriber_status=1)
python3 .deploy/scripts/profile-mgmt.py purge  999990000000101   # purge_flag=true
python3 .deploy/scripts/profile-mgmt.py del    999990000000101   # удалить абонента
python3 .deploy/scripts/profile-mgmt.py delete-all --dry-run     # стереть ВСЕХ (осторожно)
python3 .deploy/scripts/profile-mgmt.py restore <backup.json> [imsi]
```

`edit` двухфазный: весь файл валидируется до первой записи, любая ошибка
отклоняет файл целиком (в БД ничего не пишется). `--backup` пишет
`.deploy/backups/profile-mgmt-<ts>.json` (gitignored, 600) — файл содержит
**plaintext-ключи**, хранить как секрет. Поля `security_k`/`security_opc` в
add/update/edit — plaintext-пути (скрипт печатает громкое предупреждение);
для зашифрованной загрузки ключей — только `import-profiles.sh`. Полный
справочник полей: `python3 .deploy/scripts/profile-mgmt.py --help` и
`.deploy/profiles/README.md`.

## 6. E2E-проверка абонента (5G-attach, одноразовые gNB/UE)

Параметры из `.deploy/docker/amf.yaml`: `tac: 15099`, `sd: ffffff`,
`sst: 1`, MCC/MNC 999/99. IMSI UE = MCC+MNC+MSISDN (MSISDN — 10 цифр):
`999990000000101` → `MSISDN=0000000101`.

```bash
# 1) одноразовый gNB
COMPOSE_PROFILES=4g-core,5g-core,monitoring,5g-ran docker compose run -d \
  --name gnb-test -e TAC=15099 -e SD=0xffffff -e AMF_HOSTNAME=amf gnb
docker logs gnb-test 2>&1 | grep -m1 "NG Setup procedure is successful"

# 2) ключи из AUC -> временный env-файл (600; значения не выводить)
docker compose exec -T mongodb mongo --tls --tlsCAFile /etc/mongodb-tls-ca/ca.crt \
  open5gs --quiet --eval 'var s=db.subscribers.findOne({imsi:"999990000000101"}); \
  print("UE1_IMSI="+s.imsi); print("UE1_KI="+s.security.k); print("UE1_OP="+s.security.opc)' \
  > /tmp/ue-test.env && chmod 600 /tmp/ue-test.env

# 3) одноразовый UE (шаблон ueransim ждёт KEY/OP — не UE1_KI/UE1_OP!)
set -a; . /tmp/ue-test.env; set +a
export KEY="$UE1_KI" OP="$UE1_OP"
COMPOSE_PROFILES=4g-core,5g-core,monitoring,5g-ran timeout 120 docker compose run \
  --rm --no-deps --name ue-test -e KEY -e OP -e MSISDN=0000000101 \
  -e GNB_HOSTNAME=gnb-test -e SD=0xffffff ue
unset KEY OP UE1_KI UE1_OP

# Критерии успеха: "Initial Registration is successful" и
# "PDU Session establishment is successful" в логе UE. SQN-resync на первом
# attach — штатно. Успешный UE получает IP из пула SMF.

# 4) уборка
docker rm -f gnb-test ue-test; shred -u /tmp/ue-test.env
```

Нюансы: одиночный `docker compose --profile 5g-ran ...` ломает проект
(`--profile` переопределяет профили из `.env`, `blackbox_exporter` теряет
`nat`) — всегда задавайте `COMPOSE_PROFILES` целиком. Ключи передаются через
окружение (`-e KEY`), а не в командной строке.

## 7. Типовые ошибки

| Симптом | Причина | Действие |
|---|---|---|
| EKI-скрипты: 403 / permission denied | Устарел `.deploy/secrets/bao-root-token` (OpenBao переинициализирован) | Обновить копию (§2) |
| `TK for EKI=N not available ... ABORTED` | EKI не создан/отозван либо KMS недоступен | `tk-mgmt.sh meta N`; `docker compose ps openbao` |
| `decrypted Ki is invalid` на «старом» файле | `E_KI` зашифрован прежним TK (чистый деплой/ротация) | Сгенерировать файл заново с текущим EKI |
| `HMAC mismatch ... ABORTED` | Файл повреждён/изменён, EKI не соответствует TK | Передать файл заново из исходника |
| mongo: `network error ... isMaster` | `requireTLS`, клиент без TLS | Добавить `--tls --tlsCAFile /etc/mongodb-tls-ca/ca.crt` |
| compose run: `depends on undefined service "nat"` | `--profile` переопределил профили `.env` | `COMPOSE_PROFILES=4g-core,5g-core,monitoring,5g-ran` |
| UE: `Field 'key' is too small` | В контейнер не дошли `KEY`/`OP` (шаблон `${KEY}`) | Проверить экспорт и `-e KEY -e OP` |

## 8. Правила безопасности (коротко)

1. Не печатать значения TK/Ki/OPc/OP/root-token/unseal-key — только длины,
   метаданные, `cmp`. Утилиты репозитория сами ничего не выводят.
2. Потеря unseal-key OpenBao = потеря данных PSMDB. Бэкап
   `local-data/openbao/secrets` — вне стенда, сразу после инициализации.
3. `.deploy/secrets/` и `.deploy/backups/` — gitignored, не коммитить.
   Загрузочные CSV (только `E_KI`/`E_OPC`/`HMAC`, без plaintext) коммитить
   можно.
4. Удаление ключей из KMS — только `tk-mgmt.sh revoke` (бэкап уходит в
   `.deploy/secrets/revoked/`, gitignored).
5. Временные файлы с ключами (`/tmp/ue-test.env` и т.п.) — `shred -u` сразу
   после проверки.

## 9. Требования к транспортному ключу (для передачи в КХПД)

Раздел передаётся КХПД вместе с §10 как техническое требование.

| Параметр | Требование |
|---|---|
| Алгоритм | AES-128, режим ECB, без паддинга (шифруемые значения — ровно 16 байт) |
| Длина | Ровно 16 байт; представление — 32 hex-символа `[0-9a-fA-F]` |
| Идентификация | EKI — целое > 0; номер согласовывается между КХПД и сетью заранее |
| Область действия | Один TK шифрует и Ki, и OPc (связка «EKI ↔ OPc»); один EKI обслуживает партию абонентов |
| Генерация | Сетью (`tk-mgmt.sh create <EKI>`) либо КХПД с передачей ключа в сеть по защищённому каналу |
| Хранение | Только в KMS сети (`secret/transport-keys/eki-<EKI>`, KV v2); в файлах/git/логах не присутствует |
| Отзыв / ротация | `tk-mgmt.sh revoke <EKI>`; после отзыва файлы с этим EKI сетью не принимаются |

**Передача TK от КХПД в сеть** (церемония обмена ключами): ключ доставляется
по защищённому каналу в виде текстового файла, содержащего ровно 32
hex-символа; оператор регистрирует его в KMS:

```bash
bash .deploy/scripts/tk-mgmt.sh import <EKI> <файл-ключа>   # значение не печатается
shred -u <файл-ключа>                                       # ключ-файл уничтожается после регистрации
```

Существующий EKI не перезаписывается: перегенерация TK под занятым EKI
запрещена — все ранее выданные под него файлы перестанут расшифровываться.
Ротация — это новый номер (`create <EKI+1>`), а не замена ключа под старым.

## 10. Загрузочный профиль: формат и пример (для КХПД)

### 10.1. Формат файла

CSV, по одной строке на абонента; строки, начинающиеся с `#`, — комментарии.
Файл обрабатывается целиком: ошибка в любой строке отклоняет весь файл
(fail-closed). Колонки:

| Колонка | Требование |
|---|---|
| `IMSI` | 14–15 десятичных цифр |
| `EKI` | целое > 0 — индекс TK, которым зашифрованы значения строки |
| `E_KI` | 32 hex — `AES-128-ECB(TK_EKI, Ki)` |
| `E_OPC` | 32 hex — `AES-128-ECB(TK_EKI, OPc)`, **тем же TK**, что и `E_KI` (передача OPc от КХПД) |
| `AMF` | 1–4 hex; конвенция стека — `8000` |
| `HMAC` | 64 hex, опционально (всегда последняя колонка) — контроль целостности строки |

Legacy-формат без `E_OPC` (`IMSI,EKI,E_KI,AMF[,HMAC]`) принимается, но
требует зарегистрированного в сети сетевого OP (OPc выводится на стороне
сети с предупреждением по строке). Передача `E_OPC` предпочтительна: OPc
авторитетно задаёт КХПД — он же записывает его на UICC при персонализации.

### 10.2. Криптографические формулы (точные)

```
E_KI  = AES-128-ECB-Encrypt(key = TK, data = Ki)     # без паддинга; Ki  = 16 байт
E_OPC = AES-128-ECB-Encrypt(key = TK, data = OPc)    # без паддинга; OPc = 16 байт; TK тот же

HK    = SHA256( ASCII(TK_hex) || ASCII("pLTE-inBOX-EKI-MAC") )
        # TK_hex — 32-символьное hex-ПРЕДСТАВЛЕНИЕ ключа (ASCII-строка), не байты ключа

HMAC  = HMAC-SHA256( key = HK (32 байта),
                     message = ASCII("<IMSI>|<EKI>|<E_KI>[|<E_OPC>]|<AMF>") )
        # значения подставляются в том виде, в каком записаны в файле;
        # разделитель — символ "|"; регистр hex в сообщении должен совпадать с файлом
```

### 10.3. Самопроверка КХПД (openssl)

```bash
# E_KI из Ki и TK (результат должен совпасть со значением в файле):
printf '%s' "<KI-hex-32>" | python3 -c 'import sys,binascii; sys.stdout.buffer.write(binascii.unhexlify(sys.stdin.read().strip()))' \
  | openssl enc -nopad -aes-128-ecb -K "<TK-hex-32>" \
  | python3 -c 'import sys,binascii; print(binascii.hexlify(sys.stdin.buffer.read()).decode())'

# HK и HMAC:
HK=$(printf '%s' "<TK-hex-32>pLTE-inBOX-EKI-MAC" | openssl dgst -sha256 -hex | awk '{print $NF}')
printf '%s' "<IMSI>|<EKI>|<E_KI>|<E_OPC>|<AMF>" | openssl dgst -sha256 -mac HMAC -macopt hexkey:"$HK"
```

### 10.4. Пример файла (шаблон; несколько абонентов в одном файле)

```
# pLTE-in-BOX UICC profile load file (TK per KPXD practice, GSMA FS.28 "Acceptable").
# Columns: IMSI,EKI,E_KI,E_OPC,AMF[,HMAC]  (E_OPC present when --opc/--opc-derive is used;
# HMAC is optional - under review, pass --hmac to add it)
# E_KI/E_OPC = AES-128-ECB(TK_EKI, Ki/OPc), 32 hex, same TK ("EKI <-> OPc" binding).
# Without E_OPC the network derives OPc at import (with a per-row warning).
# See .deploy/profiles/README.md.
999990000000101,1,0123456789abcdef0123456789abcdef,fedcba9876543210fedcba9876543210,8000,aaaabbbbccccddddaaaabbbbccccddddaaaabbbbccccddddaaaabbbbccccdddd
999990000000102,1,0123456789abcdef0123456789abcdef,fedcba9876543210fedcba9876543210,8000,bbbbccccddddeeeebbbbccccddddeeeebbbbccccddddeeeebbbbccccddddeeee
999990000000103,1,0123456789abcdef0123456789abcdef,fedcba9876543210fedcba9876543210,8000,ccccddddeeeeffffccccddddeeeeffffccccddddeeeeffffccccddddeeeeffff
```

По одной строке на абонента (IMSI), вся партия — один EKI; форма строк в
пределах файла одинаковая (в примере все — с HMAC). Значения — заполнители
(не действующие ключи): `E_KI`/`E_OPC` — 32 hex, `HMAC` — 64 hex. Файл
plaintext-ключей не содержит и может передаваться стандартными средствами
(scp/SFTP); при включённом на стороне сети режиме `IMPORT_REQUIRE_HMAC=1`
колонка HMAC обязательна.

Загрузка на стороне сети — `import-profiles.sh` (§3, шаг 4): проверка HMAC
(при наличии), расшифровка `E_KI`/`E_OPC` и запись ключей в AUC.
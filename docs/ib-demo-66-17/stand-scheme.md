# Стенд pLTE/p5G in BOX (open5gs-compose) для ИБ — схема и замечания

- Редактируемая схема: `Стенд-ИБ-схема.drawio` (2 страницы)
- Этот файл: те же две страницы в Mermaid + таблица утилит + «Замечания для ИБ»
- Стенд: `192.168.66.17` (minisforum-box3), деплой `/home/test/open5gs-compose`, ветка `feature/eki-tk-profile-mgmt`
- IMSI — маскированно; секреты (Ki/OP/OPc, TK, KEK, unseal/root-token) не приводятся
- **Страница 1 — схематично** (состав и связи); **страница 2 — детально про ключи (EKI/TK, KMS, импорт)**

## Страница 1. Стенд: компоненты и сети (схематично)

```mermaid
flowchart TB
  subgraph RAN["Доступ (RAN)"]
    E4["eNB / srsRAN (S1)"]
    G5["gNB / ueransim (N2, N3)"]
    UE["UE (SIM абонента)"]
  end

  subgraph EPC["4G EPC"]
    MME["MME"]
    SGW["SGW-C / SGW-U"]
    PCRF["PCRF"]
    HSS["HSS"]
  end

  subgraph CORE5["5G SA"]
    AMF["AMF"]
    SMF["SMF"]
    PCF["PCF"]
    AUSF["AUSF"]
    UDM["UDM"]
    NRF["NRF"]
    NSSF["NSSF"]
    BSF["BSF"]
  end

  subgraph DATA["Данные и ключи"]
    UDR["UDR"]
    DB[("MongoDB (PSMDB 5.0, шифрование)")]
    KMS["OpenBao (KMS)"]
  end

  UP["eUPF (user plane)"]

  subgraph OAM["Эксплуатация"]
    WEBUI["WebUI"]
    PROM["Prometheus / Grafana"]
  end

  INET["Интернет / сеть предприятия"]

  UE -.-> E4
  UE -.-> G5
  E4 -->|"S1"| MME
  G5 -->|"N2"| AMF
  MME -->|"S6a"| HSS
  MME -->|"S11"| SGW
  SGW -->|"S5-C"| SMF
  SMF -->|"Gx"| PCRF
  SMF -->|"N4/Sx"| UP
  G5 -->|"N3"| UP
  AMF -->|"N11"| SMF
  AMF -->|"N8"| UDM
  SMF -->|"N10"| UDM
  AMF -->|"N12"| AUSF
  AUSF -->|"N13"| UDM
  UDM --> UDR
  AMF --> NRF
  SMF --> NRF
  HSS --> DB
  UDR --> DB
  UDM --> DB
  KMS -.->|"KEK / TK"| DB
  WEBUI --> DB
  UP -->|"N6"| INET
```

Только состав и связи. Адреса, порты, утилиты и порядок прописывания ключей — на странице 2.

## Страница 2. Как прописываются ключи (EKI/TK, KMS, импорт) — детально

```mermaid
flowchart LR
  subgraph KPDH["КПХД (внешняя система)"]
    FILE["Загрузочный файл<br/>IMSI, EKI, E_KI, E_OPC, AMF [, HMAC]"]
  end

  subgraph PREP["1. Подготовка на стенде"]
    SIMK["sim-kpdh.sh<br/>генерация и проверка файла"]
    TKM["tk-mgmt.sh create N<br/>TK → OpenBao"]
  end

  subgraph IMP["2. Импорт в AUC"]
    IMPP["import-profiles.sh file"]
  end

  subgraph KMS2["OpenBao (KMS, KV v2)"]
    TK[("secret/transport-keys/eki-N")]
    OP[("secret/network/milenage-op")]
    KEKK[("secret/psmdb-encryption")]
  end

  subgraph DB2["MongoDB open5gs.subscribers"]
    SUB["абонент: imsi, k, opc, slice, …"]
  end

  AUC["HSS / UDM"]
  PM["profile-mgmt.py<br/>APN, QoS, AMBR, slice, MSISDN, …"]

  FILE --> SIMK
  SIMK --> IMPP
  TKM --> TK
  IMPP -->|"по колонке EKI"| TK
  IMPP -.->|"если нет E_OPC"| OP
  IMPP -->|"E_KI → Ki, E_OPC → OPc"| SUB
  SUB --> AUC
  PM --> SUB
  KEKK -.->|"KEK при старте mongod"| DB2
```

### Утилиты (`.deploy/scripts/`)

| Утилита | Что делает |
|---|---|
| `tk-mgmt.sh create <EKI>` | сгенерировать TK (AES-128) → OpenBao `secret/transport-keys/eki-<EKI>`; идемпотентно (не перегенерирует) |
| `tk-mgmt.sh meta <EKI>` | метаданные ключа (версии), значение не печатается |
| `tk-mgmt.sh import <EKI> <file>` | загрузить внешний TK (значение не печатается) |
| `tk-mgmt.sh revoke <EKI>` | бэкап в `.deploy/secrets/revoked/` (gitignored) + удаление из KMS |
| `network-op-set.sh` | задать сетевой OP (fallback) в KMS `secret/network/milenage-op` |
| `sim-kpdh.sh` | генерация/проверка загрузочного файла `IMSI,EKI,E_KI,E_OPC,AMF[,HMAC]` (без печати значений) |
| `import-profiles.sh <file>` | импорт в AUC: TK из KMS → расшифровка `E_KI→Ki`, `E_OPC→OPc` → запись в MongoDB; идемпотентно; fail-closed |
| `profile-mgmt.py` | управление уже прописанными профилями (APN/QoS/AMBR/slice/MSISDN/barring/удаление/restore) |
| `verify-encrypted-stack.sh` | штатная проверка стенда (read-only): шифрование БД, TLS, KMS, нет plaintext IMSI, WebUI, EKI/TK, файлы |
| `inspect-stand.sh`, `deploy-encrypted.sh`, `generate-*.sh`, `redump-from-backup.sh` | инспекция/развёртывание/сертификаты/восстановление |

### Ключевые параметры стенда

- PLMN 999/99, TAC 15099; пул UE в SMF `10.167.172.0/22` (шлюз `.1`); DNS 8.8.8.8/1.1.1.1; MTU 1400.
- Сеть core-network `10.103.0.0/16`; eUPF `10.103.255.249`; N3 — `10.10.30.20/24` (SR-IOV PF `enp3s0f0np0` в контейнере upf).
- Порты хоста: 9999 WebUI, 3000 Grafana, 9091 Prometheus, 9092 smf, 9093 upf, 9094 mme, 27017 MongoDB, 8200 OpenBao, 2123/udp, 2152/udp, 36412/sctp (MME). NGAP 38412 — только внутри docker-сети.
- Данные: 104 абонента в `open5gs.subscribers`; OpenBao: `eki-2` (v1), `network/milenage-op` — ABSENT; KEK PSMDB — `secret/psmdb-encryption`.

## Замечания для ИБ

1. **Ki/OPc в MongoDB — plaintext.** Шифруется диск (PSMDB WiredTiger AES256-CBC) и канал до БД (`requireTLS`), но сами ключи в документах `open5gs.subscribers` лежат открытым текстом — record protection требует форка ядра (roadmap, `EKI-TK-ENCRYPTION.md` §9).
2. **WebUI: пароль по умолчанию.** `init.js` создаёт `admin` / `1423`; на стенде этот аккаунт и используется. Сменить до пилота.
3. **Порты опубликованы на `0.0.0.0`.** MongoDB 27017, OpenBao 8200, WebUI 9999, Grafana 3000, метрики 9091–9094, 2123/udp, 2152/udp, 36412/sctp — доступны из хостовой сети. Для лабы приемлемо, для продукта — ограничить (bind на нужный интерфейс / firewall).
4. **Шифрование только там, где предусмотрено стандартом.** S1AP (SCTP 36412) и NGAP идут без TLS (штатно 3GPP), GTP-U (2152/udp) — без шифрования; Diameter (S6a/Gx) — с TLS (сертификаты mme/hss/pcrf/smf), Diameter-транспорт проверен при приёмке.
5. **Пул UE и NAT не совпадают.** SMF выдаёт `10.167.172.0/22` (gw `.1`), а контейнер `nat` до сих пор маскирует старый пул `10.167.71.192/26` (`iptables -t nat -A POSTROUTING -s 10.167.71.192/26`). Требует проверки E2E (выход UE в интернет) — вероятный дефект.
6. **NGAP 38412 не опубликован** на хост (AMF слушает `10.103.0.6:38412` только внутри core-network `10.103.0.0/16`) — внешний gNB не подключится (если так не задумано).
7. **N3-линк поднят не всегда.** На момент проверки PF `enp3s0f0np0` в `upf` (10.10.30.20/24) был `DOWN/linkdown` — на момент демо проверить, что линк есть.
8. **Логи без ротации и шум.** SMF/SGWC каждые 5 с пишут `WARNING: Unknown TLV type [53]` (PFCP heartbeat eUPF) — 480 418 строк с 23.11; eUPF пишет debug без `logging.max-size`. Рекомендация: ограничить размер/уровень логов.
9. **Секреты на диске и в контейнере.** Root-token OpenBao лежит в `.deploy/secrets/bao-root-token` (0600, test:test) и монтируется в контейнер; им пользуются EKI-скрипты. Для продукта — AppRole/ограниченный токен и отдельное хранение.
10. **AES-128-ECB не аутентифицирован.** Целостность загрузочного файла закрывает опциональный HMAC (64 hex) — проверен позитивно и негативно (№22/№23 отчёта).
11. **Ki кратковременно виден в argv `open5gs-dbctl`** при записи абонента (известное ограничение прототипа, п.3 отчёта).
12. **Сертификация СКЗИ отсутствует.** AES-128-ECB (EKI/TK), PSMDB/OpenBao — не сертифицированное СКЗИ; HSM/СКЗИ — R2.
13. **Автозапуск стека на хосте** — через Docker restart policy; systemd-юнит `4g5gcorebox` не установлен.



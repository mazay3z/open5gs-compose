# Спикер-нотс — демо для ИБ 23.12.2026 11:00 (стенд 192.168.66.17)

Стенд: `192.168.66.17`, `/home/test/open5gs-compose`. Секреты не показывать: Ki/OP/OPc, TK, unseal-key, root-token, приватные ключи. IMSI — `99999*****01`.

Подробно — `Демо-ИБ-23.12.2026-выступление.md`; замечания ИБ — `Заметки-ИБ-2026-12-14-бэклог.md`.

**Принцип:** рассказываем «как сейчас»; рекомендации ИБ (KIND, KCV, формат КПХД, HSM) — отдельный блок «на будущее».

## Тайминг

| Мин | Блок | На экране | Фраза-опора |
|---|---|---|---|
| 1 | Открытие | — | «Цель — показать прописывание ключей и получить обратную связь; показываю как реализовано сейчас» |
| 3 | О продукте | `docker compose ps` | «open5gs-compose: 4G+5G в одном compose, PSMDB+OpenBao, TLS до БД, EKI/TK» |
| 2 | Область применения | — | «выделенные сети pLTE/p5G; сеть МТС — после сертификации, HSM» |
| 3 | Загрузка OP | `verify` разд. 9 | «OP: в файле E_OPC или сетевой OP в KMS (сейчас не задан); без него fail-closed» |
| 4 | Загрузка TK | `tk-mgmt.sh meta 2` | «TK только в OpenBao, secret/transport-keys/eki-<EKI>; значение не печатается» |
| 5 | Прописка по EKI/TK | `verify` разд. 10, `profile-mgmt.py --help` | «файл IMSI,EKI,E_KI,E_OPC,AMF[,HMAC]; import-profiles: идемпотентно, fail-closed» |
| 3 | Ключи в БД | `verify` разд. 4/5/7 | «на диске PSMDB шифрует, KEK из OpenBao, requireTLS; в БД Ki/OPc plaintext — roadmap» |
| 2 | Логи/гигиена | — | «скрипты значения не печатают; секреты вне git; Ki в argv dbctl — ограничение» |
| 2 | Живая сеть | (если успеем) | «5g-ran: NG Setup → Registration → PDU Session → IP 10.167.172.x» |
| 3 | Вопросы | таблица | — |
| 1 | Закрытие | — | «что не сделано — в бэклоге; пришлю анкету» |

## Четыре факта, которые обязательно произнести

1. **TK только в KMS** — OpenBao `secret/transport-keys/eki-<EKI>`, в файлах/логах/git его нет; `tk-mgmt.sh create|meta|import|revoke`.
2. **`E_KI = AES-128-ECB(TK, Ki)`** — загрузочный файл `IMSI,EKI,E_KI,E_OPC,AMF[,HMAC]`; импорт: неизвестный EKI / битый HMAC / KMS недоступен → `ABORTED` (fail-closed).
3. **БД защищена на диске**: PSMDB 5.0 (AES256-CBC), KEK читается из OpenBao при старте mongod; транспорт до БД — `requireTLS`; в `/data/db` нет plaintext IMSI.
4. **Границы честно**: `Ki/OPc` в MongoDB — plaintext (record protection = roadmap/форк ядра); крипто не сертифицировано; Ki в argv dbctl — ограничение.

## Если спросят (короткий ответ)

| Вопрос | Ответ |
|---|---|
| Где OP? | `E_OPC` в файле; fallback — `secret/network/milenage-op` в KMS (сейчас ABSENT) |
| Где TK? | `secret/transport-keys/eki-<EKI>` в OpenBao (KV v2); значение не печатается |
| Чем идентифицируется TK? | Номер EKI (в терминологии ИБ — KIND); переименование — в плане |
| KCV | Пока нет; KCVNEW (CMAC-AES-128 по нулевому блоку) — в плане |
| Коды алгоритмов 0/1/2 | Сейчас AES-128-ECB (TK) + PSMDB AES256-CBC; шкалу КПХД согласуем |
| Формат файла HLR | `IMSI,EKI,E_KI,E_OPC,AMF[,HMAC]`; формат КПХД — согласуем |
| history / syslog | Значения ключей не печатаются; TK/OP только в KMS; `argv dbctl` — ограничение |
| Сертификация | Нет; HSM/СКЗИ — следующий этап |
| Ротация | `tk-mgmt.sh create <новый>` → `revoke <старый>`; старый EKI перестаёт приниматься |
| E2E | Стенд «в покое»; поднимем `5g-ran` в конце (по согласованию) |

## Чего НЕ говорить

- что `Ki/OPc` в БД зашифрованы (они plaintext, шифруется диск);
- что KCV считается, что есть формат КПХД;
- что СКЗИ сертифицировано;
- что это уже работает в сети ПАО МТС.

## Команды (на экране)

```bash
cd /home/test/open5gs-compose
bash .deploy/scripts/verify-encrypted-stack.sh
bash .deploy/scripts/tk-mgmt.sh meta 2
bash .deploy/scripts/tk-mgmt.sh meta 1
python3 .deploy/scripts/profile-mgmt.py --help
ls .deploy/profiles/
docker compose ps
curl -s -o /dev/null -w '%{http_code}\n' http://localhost:9999/
```

## Перед выходом — чек-лист

- [ ] пароль WebUI сменён (сейчас стандартный `admin/1423`);
- [ ] `verify-encrypted-stack.sh` — FAIL нет;
- [ ] терминал/браузер без секретов;
- [ ] решено, показываем ли импорт файла «вживую» (запись в KMS/БД);
- [ ] решено, поднимаем ли `5g-ran` в конце.

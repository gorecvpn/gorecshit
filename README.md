# gorecshit

Однокомандное hardening-окружение для **нод Remnawave** (Debian 11+ / Ubuntu 20.04+).

**Версия: 2.11.0**

📍 **[Карта: как вычисляют VPN-ноду и что закрывает gorecshit](docs/detection-vectors.md)** — активное зондирование, DPI, Shodan/Censys, порты, IPv6, PTR, abuse и т.д.

Скрипт идемпотентен: его можно запускать повторно. IP панели **не зашит** в репозиторий — его нужно передать параметром `--panel-ip` (или выбрать в интерактивном меню).

Точка входа: `install.sh` и `gorecshit.sh` — **идентичные полные файлы** (не symlink в репозитории).

## Что делает

1. **Preflight** — root, определение ОС, бэкап всех затрагиваемых файлов в `/root/hardening-backups/<timestamp>/` + `rollback.sh`.
2. **Автодетект remnanode** — `/opt/remnanode/.env` (`NODE_PORT` / `APP_PORT`), docker compose; клиентские **TCP и UDP** порты из xray **inbounds** (fallback: `ss` LISTEN вне ephemeral; UDP без эфемерного диапазона). Явно: `--client-ports`, `--client-udp-ports`.
3. **Интерактивное меню (RU)** — при запуске в TTY без `--yes`: статус-строка + простые пункты с emoji (plain `read` + ANSI, whiptail не обязателен).
4. **Обновление системы** — перед пакетами: пауза `apt-daily*` / `unattended-upgrades` (без kill dpkg), `dpkg --configure -a`, `apt-get update` + `full-upgrade` (сохранение локальных конфигов); сообщение если нужен reboot (**без** авто-reboot); в конце таймеры возвращаются. Пропуск: `--no-upgrade` / `GORECSHIT_NO_UPGRADE=1`.
5. **Пакеты** — `ufw`, `fail2ban`, `ipset`, `chrony`, `curl`; при отключении IPv6 — `Acquire::ForceIPv4`.
6. **UFW** — deny incoming (**DROP**), logging low; `limit 22/tcp`; клиентские TCP/UDP порты; `NODE_PORT` **только с IP панели**; deny публичного `4443/tcp`; whitelist HAProxy-релеев; анти-lockout (`$SSH_CLIENT`, `--allow-ssh-from`, `--relay-ips`).
7. **Скрытие портов и ping** — ICMP echo-request → DROP; закрытые порты без RST/REJECT (DROP); не светить unreachable.
8. **Anti-probing** — на клиентских портах только для **NEW**; `ESTABLISHED,RELATED` всегда в обход (без hashlimit/connlimit на датаплейне). Потолки NAT-friendly; **без** xt_recent soft-ban. Не ломает REALITY.
9. **DOCKER-USER** — ограничение `NODE_PORT` на bridge-publish; Docker **не перезапускается**, пока живы remnanode/xray.
10. **sysctl / скорость** — BBR + `fq`, буферы **64MB**, `tcp_fastopen=3`, `tcp_slow_start_after_idle=0`, `tcp_mtu_probing=1`, `tcp_notsent_lowat=16384`, `somaxconn`/`netdev_max_backlog`, `conntrack_max`, `txqueuelen=10000`, `irqbalance`; `nf_conntrack_tcp_be_liberal=1`; IPv6 **включён по умолчанию** (`--ipv6-off` опционально); `nofile` 1048576; `--tcp-timestamps-off` с v2.9.0 устарел и игнорируется (timestamps=0 сам выделяет сервер).
11. **SSH** — Banner none, MaxAuthTries 3, опция `--ssh-port N` (сначала UFW, `sshd -t`, **22 сохраняется**). Парольный и root-логин **не** отключаются. fail2ban sshd + **recidive**; сканеры из ipset режутся до SSH.
12. **Блоклист сканеров** — ipset + weekly timer; **зеркала** raw.githubusercontent.com → cdn.jsdelivr.net / fastly.jsdelivr.net; `--blocklist-from`; never-block для панели/релеев/`$SSH_CLIENT`/private/bogons.
13. **Стелс** — нейтральный hostname `web-<hex>`, без баннеров, предупреждение о лишних слушателях, отключение nginx default site; NODE_PORT только с панели.
14. **Egress guard** (v2.6.0, по умолчанию вкл., `--no-egress-guard`) — исходящий **TCP 25** (SMTP) → REJECT с хоста и из Docker (IPv4+IPv6), чтобы через ноду нельзя было слать спам и хостер не получал abuse-жалобы. Порты: `--egress-block-ports 25,465,587`. Также режутся исходящие ICMP port/proto-unreachable и time-exceeded (PMTU frag-needed/packet-too-big **не** трогаются). Рекомендация (в панели): routing `bittorrent → blackhole`.
15. **IPv6 = IPv4** (v2.6.0) — UFW `IPV6=yes`, ping6 DROP, DOCKER-USER для NODE_PORT и по v6; публичные `ALLOW Anywhere` для NODE_PORT удаляются (кроме семейства, где есть живое соединение не с панели).
16. **Декой :80** (опционально, `--decoy-web` / вопрос y/N) — только если уже есть nginx, 80 свободен и REALITY на 443: `301 → https` как у обычного сайта; иначе только рекомендация.
17. **`--check` / `--rollback` / `--status` / `--version` / `--refresh-lists` / `--dpi-check` / `--audit` / `--speedtest` / `--xhttp-nginx` / `--stealth` / `--update` / `--fix-boot` / `--site-fix-443` / `--no-upgrade`**.

## Меню (TTY)

```
✅ Защита: активна · ufw on · fail2ban on · ipset N подсетей · порты: 8443
────────────────────────────────────────
📋 Меню:
  1) 🚀 Установить защиту (всё)
  2) 🧩 Выборочная установка
  3) 🔄 Обновить списки сканеров
  4) 📊 Показать статус
  5) 🔍 Проверка DPI/блокировок
  6) ↩️  Откат
  7) ⬆️  Обновить gorecshit (GitHub)
  8) 🛡️  Проверка на блокировку и палевность ноды
  9) 🕵️  Скрыть отпечатки сервера
  10) 🌐 Сайт-маскировка (поддомен + сертификат + сайт, 12 шаблонов)
  11) 🧭 Защита от обнаружения: SNI-соседи, новости сайта, «обычный сайт», xhttp/Hysteria2, тест 16 КБ, …
  12) ⚡ Тест скорости интернета на сервере
  13) 🚄 VLESS XHTTP через nginx + TLS (без CDN, как «🇹🇷 Turkey»)
────────────────────────────────────────
  0) 🚪 Выход
CLI: gorecshit [--status|--update|--audit|--speedtest|--speed-tune|--xhttp-nginx|--stealth|--site-domain D|--yes|--modules …]
Выберите пункт [0-13]:
```

## Проверка DPI/блокировок

Облегчённый bash-порт идей из [dpi-detector](https://github.com/Runnin4ik/dpi-detector) для **egress с VPN-ноды** (без Python/rich/httpx, без установок с GitHub):

1. **DNS** — сравнение system resolver vs Cloudflare DoH; эвристика stub/fake (RFC 5737, 198.18/15, private).
2. **TLS reachability** — `openssl s_client` / curl HEAD к известным доменам (в т.ч. часто блокируемым в РФ и «белым»).
3. **SNI-фильтр** — один IP Cloudflare, разные SNI (детект TLS DROP / RST на ClientHello).
4. **TCP 16–20KB-стиль** — keep-alive HEAD с `X-Pad` ~4KB × 8 (~32KB), как у dpi-detector fat-probe.
5. **Локальные слушатели** — список TCP listen + факт жизни remnanode (без рестарта Docker).

```bash
sudo bash install.sh --dpi-check
# или
sudo bash gorecshit.sh --dpi-check
```

На зарубежной VPS обычно всё OK — это нормально (российский DPI на пути ноды нет). Модуль полезен как диагностика egress/DNS ноды.

## Тест скорости интернета на сервере

Меню «12» / `--speedtest`. Смотрит канал **самой ноды** (не скорость клиента через VPN). Ничего не меняет и Xray не перезапускает.

1. Пинг: ICMP (если разрешён) и TCP connect к Cloudflare, Hetzner, OVH, Selectel.
2. Если есть официальный Ookla CLI — полный замер ↓ / ↑ / пинг / джиттер. Если нет — предложение установить бинарник (нужны согласие или `--yes`); иначе только curl.
3. Curl download по направлениям CF / EU / RU и upload на `speed.cloudflare.com/__up`. Скорость в Мбит/с, с лимитом времени на каждый запрос.

```bash
sudo gorecshit --speedtest          # быстрый
sudo gorecshit --speedtest full     # полный
```

## VLESS XHTTP через nginx + TLS (без CDN)

Меню «13» / `--xhttp-nginx`. Прямое подключение без CDN: копия рабочей ноды «🇹🇷 Turkey».
Схема: клиент → TLS 443 → nginx (сертификат Let's Encrypt) → `location /xh` → Xray `127.0.0.1:10000` (xhttp, `security none`, mode `packet-up`).

> ⚠️ **Cloudflare — только серое облако (DNS only).** С оранжевым облаком (прокси) ping и подключение ломаются.
> ⚠️ **Path должен совпадать** в трёх местах: `location` в nginx, профиль (inbound) и хост в панели. По умолчанию `/xh`.
> ⚠️ Параметры «OBHOD BS1» (`/api/cart/sync`, tokenish padding, cookie session) **не используйте**: с ними ломался ping.

Что делает скрипт:
1. Спрашивает домен (IP не принимает) и проверяет, что A-запись указывает на IP этого сервера. Затем спрашивает path (`/xh`) и локальный порт Xray (`10000`). Текущий `NODE_PORT` только показывает и не меняет.
2. Если nginx нет, ставит его из официального репозитория nginx.org (stable, проверяет официальные отпечатки ключей `573BFD6B…`, `8540A6F1…`, `9E9BE90E…`; если ключ или репозиторий недоступны, берёт пакет дистрибутива). Ставит certbot. Уже стоящий nginx не заменяет.
3. Получает сертификат Let's Encrypt (HTTP-01, webroot `/var/www/certbot`) с deploy-hook `systemctl reload nginx` (дополнительно `/etc/letsencrypt/renewal-hooks/deploy/50-gorecshit-xhttp.sh` с проверкой `nginx -t`).
4. Пишет `/etc/nginx/conf.d/ДОМЕН.conf` как у «Turkey»: на :80 ACME и 301; на :443 `ssl` + `http2 on` (для nginx < 1.25.1 `listen 443 ssl http2`), буферы заголовков 64k, `location /xh` → `proxy_pass http://127.0.0.1:10000` без буферизации, на `/` по умолчанию `return 404`.
5. Перед каждым reload делает бэкап конфига (`/var/lib/gorecshit/xhttp-backups/`) и запускает `nginx -t`; если проверка не прошла, возвращает прежний конфиг.
6. UFW: открывает 80/443 только при необходимости (`ufw allow`, порядок правил scanner-block не трогает). Пароль root, порт 22 и ssh не трогает.
7. Выводит готовый JSON для панели Remnawave и сохраняет его в `/var/lib/gorecshit/xhttp-ДОМЕН-profile.json` (inbound для профиля) и `xhttp-ДОМЕН-host.json` (хост: address/sni/host = домен, 443, TLS, ALPN `h2,http/1.1`, fingerprint `firefox`, `xhttpExtraParams`). **Хост нужно привязать к ноде** (Hosts → хост → Nodes).

Сайт на `/` (маскировка): можно выбрать один из 12 офлайн-шаблонов (нейтральные, без слова «vpn»), случайный или «без сайта / 404». Файлы лежат в `/var/www/ДОМЕН`, отдаются через `root` + `try_files`. Сайт можно поставить сразу или позже: путь, сертификат и Xray при этом не меняются.

```bash
sudo gorecshit --xhttp-nginx                                     # интерактивно
sudo gorecshit --xhttp-nginx --xhttp-domain xh.example.com --yes  # без вопросов: /xh, 10000, без сайта (404)
sudo gorecshit --xhttp-nginx --xhttp-domain xh.example.com --xhttp-path /xh --xhttp-port 10000 --xhttp-theme coffee --yes
sudo gorecshit --xhttp-site                 # сменить только сайт (выбор из списка)
sudo gorecshit --xhttp-site random --yes    # случайный шаблон; none — убрать сайт (404)
sudo gorecshit --xhttp-json                 # снова показать JSON для панели
sudo gorecshit --xhttp-nginx --xhttp-domain xh.example.com --dry-run   # план без изменений
```

Меню 13 → `1` установить · `2` сменить сайт на «/» · `3` показать JSON для панели.

Если 443 уже занят не nginx (например, REALITY-Xray), режим откажет с объяснением: XHTTP-через-nginx и REALITY на одном 443 не совмещаются. Аудит (`--audit`) считает nginx режима XHTTP на 443 нормой.

## Проверка на блокировку и палевность ноды

Read-only аудит (меню «8» / `--audit`): **ничего не меняет**, firewall/скорость не трогает.

1. **Доступность из России** — публичный IPv4 ноды + клиентские TCP-порты (тот же детект, что из xray inbounds). Через API [check-host.net](https://check-host.net) (`check-tcp` / `check-ping`, узлы `country=RU` + несколько зарубежных для сравнения). По каждому порту: «из России: доступен N/M», «из-за рубежа: …»; если зарубежье OK, а РФ нет → «IP, вероятно, заблокирован в РФ (ТСПУ)». Таймаут/ошибки API обрабатываются мягко (~60с общий лимит). Нужен `curl` (jq необязателен; есть fallback на python3 / grep).
2. **Палевность** — чтение конфига xray из контейнера `remnawave/node` / remnanode (файлы, `/proc` `-config`, xray API); если конфиг только в runtime/stdin — пассивный TLS/REALITY-зонд локальных портов (CN/SAN маскировки). Для VLESS/REALITY: порт ≠443, flow ≠ vision, «плохой» dest/SNI, dest без TLS1.3+h2, пустые shortIds, нет block bittorrent, plain TLS/WS без CDN. Сервер: отвечает ли ICMP echo, лишние публичные порты, SSH на 22, UFW выключен. Строки ✅/⚠️ с короткой рекомендацией на русском.

3. **Shodan InternetDB** (v2.6.0, без ключа) — какие порты/теги (`vpn`, `proxy`, `self-signed`…)/CPE/CVE/hostnames интернет уже видит по IPv4 и IPv6; NODE_PORT и «палевные» порты (2222, 62050, 2053, 54321, 10085…) подсвечиваются.
4. **Внешняя поверхность** (v2.6.0) — все слушатели TCP/UDP v4+v6 с учётом UFW и Docker publish; паритет UFW IPv6; NODE_PORT проверяется **снаружи** через check-host (должен быть 0/N).
5. **Активный зонд REALITY** (v2.6.0) — как ТСПУ/сканер: без ключа REALITY шлём TLS с настоящим SNI, HTTPS GET, plain HTTP на TLS-порт, случайный SNI и TLS 1.2-only, сравниваем сертификат/ALPN/HTTP-код/Server с настоящим `dest`. Совпадает = маскировка хорошая. Плюс версия xray (≥ 25.6.8 — защита от детекта по NewSessionTicket).
6. **Мелкие признаки** (v2.6.0) — SSH-баннер как видит интернет, PTR (обратный DNS), VPN-слова в motd/issue, `Server`-заголовки, MTU/MSS (JA4T), egress SMTP / ICMP-утечки.

```bash
sudo bash install.sh --audit
# или
gorecshit --audit
```

## Сайт-маскировка (поддомен + сертификат + сайт)

Модуль v2.7.0 (меню **10** / `--site-domain`). Ставит на поддомен ноды настоящий сертификат Let's Encrypt и правдоподобный многостраничный сайт. Затем REALITY отдаёт этот сайт всем, кто подключается без ключа (схема **self-steal**): зонд ТСПУ или сканер видит обычный сайт-визитку с валидным сертификатом на том же IP, а не чужой `dest`.

**Что нужно заранее:** A-запись `поддомен → IP ноды`. В Cloudflare — серое облако («DNS only»), оранжевое не подойдёт. AAAA либо не создавать, либо указать IPv6 ноды. В имени поддомена лучше избегать слов vpn/proxy/xray и т.п.: SNI виден DPI. Скрипт предупредит, но установку не остановит.

```bash
sudo gorecshit --update
sudo gorecshit --site-domain cdn.example.ru --site-email you@example.ru
# или меню: gorecshit → 10
```

Что делает:

1. Проверяет DNS через DoH: A/AAAA должны указывать на IP этой ноды. Отдельно ловит оранжевое облако Cloudflare.
2. Выбирает режим сам и спрашивает подтверждение:
   - **selfsteal** — на хосте есть remnanode (compose/`.env` в `/opt/remnanode`, контейнер — даже остановленный — или процесс xray) **или** 443 занят xray. nginx отдаёт сайт только на `127.0.0.1:9443` (+80 для сертификата), публичный 443 остаётся Xray. На нодах это режим **всегда** (v2.8.3).
   - **public** — только если remnanode на хосте нет и 443 свободен. nginx слушает и публичный 443, и `127.0.0.1:9443`. Явный `--site-mode public` на ноде печатает крупное предупреждение и требует подтверждения (или `--yes`): любой профиль с 443 после этого не запустится.
3. Ставит `nginx` и `certbot` (apt). Выпускает сертификат по HTTP-01 через webroot на :80. В UFW открывает `80/tcp`: у обычного сайта 80 открыт и отвечает 301 на https. С `--site-close-80` порт закрывается после выпуска, а при продлении certbot открывает его примерно на минуту и закрывает обратно.
4. Генерирует статический сайт:
   - страницы: главная, «О нас», «Услуги» (у каждой темы свои названия разделов), блог с 3–5 статьями, «Контакты», 404, `robots.txt`, `sitemap.xml`, `favicon.svg`/`.ico`, CSS;
   - **12 шаблонов** (v2.8.0). По умолчанию шаблон выбирается **случайно** (`/dev/urandom`, не от домена), конкретный — флагом `--site-theme` или в меню 10;
   - внутри шаблона тоже случайны: название, город, палитра, шрифты, вариант вёрстки, порядок блоков на главной, подписи меню, кнопка, часы работы, набор и порядок услуг и статей, стиль списков, имя CSS-файла, даты и `Last-Modified`. Две установки одного шаблона выглядят по-разному;
   - выбранные шаблон и сид сохраняются в `/var/lib/gorecshit/site.env`. Повторный запуск оставляет тот же сайт (обновляет сертификат и настройки). Новый случайный сайт: `--site-regen` или `--site-theme random`, или меню 10 → 0;
   - `--site-seed S` делает результат воспроизводимым: тот же домен + сид (+ тема) дают тот же сайт;
   - нет форм, нет сбора данных, нет упоминаний VPN/прокси. Генератор сам проверяет страницы на «палевные» слова и не публикует сайт, если что-то нашёл.
5. Пишет `/etc/nginx/conf.d/gorecshit-site.conf`:
   - TLS 1.2/1.3, X25519, h2, HSTS, `server_tokens off`, без access-логов;
   - `:80` → ACME + 301 на `https://домен`.

   Декой :80 из v2.6.0 и стандартный «Welcome to nginx» заменяются (с бэкапом).
6. Автопродление: `certbot.timer` (или cron) плюс deploy-hook `reload nginx`.
7. Печатает **точные значения для панели**. Сам скрипт панель и инбаунды **не меняет**.

**Значения для панели Remnawave** (Config Profiles → inbound VLESS REALITY на 443 → `realitySettings`):

```json
"target": "127.0.0.1:9443",
"serverNames": ["cdn.example.ru"],
"xver": 0
```

- В старых xray поле называется `dest`.
- С `--site-proxy-protocol` нужно `"xver": 1`.
- `privateKey` и `shortIds` не меняются.
- В **Hosts** поле SNI = `cdn.example.ru`.
- Плавный переход: добавьте новый домен в `serverNames` рядом со старыми, смените SNI в Hosts, через сутки уберите старые.
- remnanode по умолчанию работает в `network_mode: host`, поэтому `127.0.0.1` в контейнере — это хост. Если compose не в host-сети, скрипт слушает на IP `docker0` и открывает UFW для `172.16.0.0/12` → порт.

Шаблоны (`--site-theme <имя>`):

| Имя | Тематика | Вёрстка |
|---|---|---|
| `it` | IT-студия | классика: шапка, герой, карточки |
| `photo` | фотостудия | классика |
| `translate` | бюро переводов | классика |
| `coffee` | кофейня | классика |
| `architect` | архитектурное бюро | журнальная: верхняя строка, крупный логотип-шапка, нумерованные услуги, главная статья |
| `bakery` | пекарня | мягкая: круглый логотип по центру, меню-«таблетки», плитки, курсивные заголовки |
| `bike` | веломастерская | тёмная тема, моноширинные заголовки, прайс строками или таблицей |
| `accounting` | бухгалтерская компания | боковое меню слева/справа, таблица цен |
| `lingua` | языковая школа | лендинг: цветной первый экран с крупной типографикой, полосы-секции |
| `florist` | цветочная мастерская | две колонки с декоративным блоком, большой логотип в подвале |
| `furniture` | столярная мастерская | сетка с колонкой дат и меток, прайс-строки, подвал-таблица |
| `travel` | блог о путешествиях | минимализм: одна колонка, шрифт с засечками, список заметок |

Флаги:
- `--site-theme random|<имя>` — по умолчанию `random` (`auto` = `random`)
- `--site-regen` — при повторном запуске сгенерировать новый случайный сайт
- `--site-mode auto|selfsteal|public`
- `--site-fix-443` — перевести уже установленный сайт из public в selfsteal (nginx уходит с 443; бэкап, `nginx -t`, reload, при ошибке — возврат)
- `--site-port 9443`
- `--site-listen IP`
- `--site-proxy-protocol`
- `--site-close-80`
- `--site-seed S` — фиксированный сид, воспроизводимый сайт
- `--site-skip-dns-check`

С `--panel-ip` модуль входит в полную установку (`--modules …,site` / меню 2 → 13).

Аудит (меню 8) проверяет:
- сертификат (ошибка, если истёк; предупреждение, если до конца < 14 дней);
- автопродление;
- DNS → IP;
- сайт через локальный порт (HTTP 200 и заголовки);
- **все страницы из sitemap + robots + sitemap + 404**: ищет слова vpn/proxy/прокси/впн/xray/v2ray/vless/reality/remnawave/gorec/обход/tunnel в тексте, title, meta и HTML-комментариях;
- что снаружи `IP:443` с SNI домена отдаёт **ваш** сертификат, то есть панель уже переключена.

Откат: `gorecshit --rollback`. Удаляет конфиг, сайт и выпущенный этим запуском сертификат, правила UFW 80/443, хуки. Декой и дефолтный сайт nginx возвращаются.

## Скрытие отпечатков сервера

Опциональный модуль (меню «9» / `--stealth`), также вызывается из stealth при полной установке. **Не снижает скорость**, не трогает IPv6, клиентские порты firewall, Docker compose и настройки панели. Рискованные шаги (hostname, stop сервисов) спрашивают через `/dev/tty` (по умолчанию нет). Бэкап + откат через `--rollback`.

- SSH: `Banner none`, `DebianBanner no`, очистка issue.net/motd, отключение update-motd news/ads
- Hostname: если похож на vpn/node/xray/… или vm-/vps-/ubuntu-/ip-* — предложение `web-<random>` (спросит)
- TCP/IP: `ip_default_ttl=64`, ICMP timestamp/address-mask DROP, ignore broadcasts, `send_redirects=0` (**без** `tcp_timestamps=0`)
- Закрытые TCP: DROP без RST при активном UFW (не меняет allow клиентских портов)
- Сервисы rpcbind/avahi/cups/snmpd/exim/postfix — stop+mask только после подтверждения
- Docker 2375/2376 и publish — только отчёт
- nginx `server_tokens off` / Apache `ServerTokens Prod`
- `--audit` показывает эти маркеры

```bash
sudo gorecshit --stealth
```

## Changelog

### v2.11.0 — ускорение ноды: BBR/sysctl и nginx для xhttp (меню 11 → 21, `--speed-tune`)

- **Порт REALITY для клиентов (меню 10):** при установке сайта-маскировки скрипт спрашивает «Порт REALITY для клиентов (Enter = 443)» (или сохранённое значение); флаг `--reality-port N` для запуска без вопросов. Порт 1–65535, кроме 80 и локального `--site-port`; если порт занят не Xray (в том числе только на 127.0.0.1, например XHTTP из меню 13) — предупреждение. Порт открывается в UFW (`gorecshit-reality`, при смене порта прежнее правило убирается, откат учтён), сохраняется в `site.env` как `SITE_REALITY_PORT` и подставляется в подсказку для панели: порт inbound REALITY, готовый JSON inbound и порт хоста. Аудит (меню 8) проверяет сертификат снаружи на этом порту. Домен из `serverNames` должен указывать напрямую на IP ноды (Cloudflare — серое облако).
- **Меню 10 — проверка DNS через публичные резолверы:** в дополнение к обычной проверке A/AAAA домен проверяется через DoH `https://cloudflare-dns.com/dns-query` и `https://dns.google/resolve` (JSON). На обоих домен должен указывать на IP ноды. Если адрес принадлежит прокси Cloudflare, выводится ошибка с советом переключить запись на «DNS only» (серое облако). Если DoH недоступен — предупреждение, остаётся обычная проверка (установка не прерывается).
- **Меню 10 — сертификат:** новые сертификаты выпускаются с ключом ECDSA (`certbot --key-type ecdsa`); у уже выпущенных сертификатов тип ключа не меняется. Если Let's Encrypt отказал из-за лимита или недоступности CA (но не из-за ошибки проверки домена), сертификат выпускает ZeroSSL через acme.sh 3.1.7 (закреплённая версия, проверка sha256, `/var/lib/gorecshit/acme`). Аккаунт ZeroSSL не нужен: acme.sh сам получает EAB по почте, а certbot для ZeroSSL требует EAB из аккаунта. Продление — `gorecshit-acme-renew.timer`, после продления reload nginx. Флаг `--site-ca auto|letsencrypt|zerossl`.
- **Меню 10 — строгая самопроверка:** в конце установки локальный сайт проверяется на TLS 1.3 (`openssl s_client -tls1_3` с SNI; при proxy_protocol — curl с `--haproxy-protocol`) и HTTP/2 с валидным сертификатом (`curl --http2 --resolve`). При ошибке выводится ERR с подсказками, код выхода 1 (сайт остаётся установленным). Та же проверка TLS 1.3/HTTP/2 добавлена в аудит раздела «Сайт-маскировка».

Новый пункт **21** в меню 11 («Защита от обнаружения») и флаг `--speed-tune [all|sysctl|nginx]`. В меню есть «показать план» (ничего не меняет, то же, что `--speed-tune --dry-run`), «применить всё», «только sysctl», «только nginx».

**sysctl** (`/etc/sysctl.d/99-zz-bbr.conf`; имя `99-zz-*` применяется последним и перекрывает прежние файлы, в том числе созданные gorecshit):
- `net.core.default_qdisc = fq`, `net.ipv4.tcp_congestion_control = bbr`; `tcp_bbr` добавляется в `/etc/modules-load.d/gorecshit-bbr.conf`.
- Буферы как в `speed-tune.sh`: `rmem_max`/`wmem_max` = 67108864, `rmem_default`/`wmem_default` = 1048576, `tcp_rmem`/`tcp_wmem` = `4096 131072 67108864`, `somaxconn` = 4096, `netdev_max_backlog` = 16384, `tcp_slow_start_after_idle` = 0, `tcp_notsent_lowat` = 16384, `fs.file-max` = 2097152, `nf_conntrack_max` = 1048576.
- Добавлено: `tcp_mtu_probing = 1`, `tcp_fastopen = 3`.
- Если в ядре нет `tcp_bbr` — предупреждение, BBR не включается, остальное применяется. Если нет `sch_fq` — `fq_codel` с предупреждением.
- Перед изменением: бэкап старого файла и текущих значений в `/var/lib/gorecshit/speed-tune-<дата>/` (`sysctl.before`). Повторный запуск идемпотентен (файл не переписывается, если уже совпадает). В конце печатаются фактические значения (`sysctl -n`); если что-то не совпало — подсказка, какие файлы задают те же ключи.
- `tc qdisc` на живом интерфейсе меняется на `fq` только если там одиночный `pfifo_fast`/`fq_codel`/`pfifo`; `mq` (многоочередные сетевые карты) не трогается — скорость не режется.

**nginx для xhttp** (только если nginx установлен и в `conf.d`, `sites-enabled` или `nginx.conf` есть `location` с `proxy_pass` на `127.0.0.1:10000` — в том числе созданный вручную; иначе пропуск с сообщением):
- В `location`: `proxy_http_version 1.1`, `proxy_buffering off`, `proxy_request_buffering off`, `proxy_set_header Connection ""`, `proxy_read_timeout 300s`, `proxy_send_timeout 300s`. Прежние значения заменяются, дублей нет.
- Прямой `proxy_pass http://127.0.0.1:10000` переводится на `upstream gorecshit_xray { server 127.0.0.1:10000; keepalive 64; }`; если upstream уже есть — ему добавляется или обновляется `keepalive 64`.
- HTTP/2 на 443: `http2 on;` для nginx ≥ 1.25.1, иначе `listen 443 ssl http2`.
- `location` с `proxy_set_header Upgrade` (WebSocket) пропускается: `Connection ""` его сломал бы.
- Бэкап в `/var/lib/gorecshit/xhttp-backups/`, `nginx -t`, при ошибке откат и повторный `nginx -t`, при успехе reload. Если `nginx -t` не проходит ещё до правок — nginx не трогается.
- Шаблон режима 13 (`--xhttp-nginx`) теперь сразу содержит те же директивы, поэтому новые установки уже ускорены (таймауты 300s вместо 3600s).
- Xray и параметры xhttp (`packet-up`, `GET`, `X-Data`, `8000`, `xmux` и т. д.) не меняются. Панель Remnawave не трогается.

Откат: бэкапы в `/var/lib/gorecshit/` и `gorecshit --rollback` (удаляет созданные файлы sysctl, возвращает nginx).

### v2.10.5 — установка Ookla Speedtest CLI ложно падала на «нет бинарника»

Официальный tgz с `install.speedtest.net` содержит файл `speedtest`, но проверка была `tar -tzf … | grep -qx speedtest` при `set -o pipefail`. `grep -q` закрывал трубу после первого совпадения, `tar` получал SIGPIPE (код 141), и скрипт писал «В архиве нет бинарника speedtest», хотя архив был в порядке, затем продолжал замер через curl.

Теперь список файлов архива читается целиком. Если скачивание или архив плохие, в ошибке есть HTTP-код, размер и содержимое. Распаковка идёт во временный каталог не на noexec `/tmp` (`/var/tmp` или `/root`, с очисткой). Бинарник ставится в `/usr/local/bin/speedtest` с правами 755; проверка версии — с `--accept-license --accept-gdpr`.

### v2.10.4 — в интерактиве XHTTP всегда спрашивает домен

В меню 13 → «Установить / перенастроить» после отказа (например, REALITY держит 443) или если домен уже был в памяти, скрипт **больше не спрашивал домен** и сразу переходил к пути. Изменить его было нельзя.

- В интерактиве домен **всегда** спрашивается: `Домен (Enter = прежний):` — Enter оставляет сохранённый, любой ввод заменяет его. Проверки IP, DNS и серого облака Cloudflare идут уже для выбранного домена. То же для пути, локального порта Xray и сайта на `/`.
- `--xhttp-domain` и неинтерактивный `--yes` ведут себя как раньше (с `--yes` домен по-прежнему обязателен).
- Отказ или ошибка установки **не пишут** `xhttp-*.env`. Состояние и JSON — только после успешной установки.
- Если при перенастройке домен меняется: выпускается новый сертификат, пишется новый конфиг, старый конфиг сохраняется в `/var/lib/gorecshit/xhttp-backups/` и снимается (чтобы не было двух `server`), старый сертификат не удаляется; в конце напоминание сменить address, sni и host у хоста в панели.
- Если публичный 443 держит REALITY: в отказе явно сказано, что на этом же IP другой поддомен не поможет. Можно сразу ответить на «Убрали REALITY с 443 в панели? Проверить снова [y/N]» — если 443 освободился, скрипт переходит к предупреждению о перезаписи сайта-маскировки (как в v2.10.3, случай B).

### v2.10.3 — XHTTP и сайт-маскировка REALITY на одном домене

`--xhttp-nginx` больше не отказывается сразу, если домен уже стоит как сайт-маскировка REALITY (`/etc/nginx/conf.d/gorecshit-site.conf` / `site.env`).

- Если публичный 443 держит Xray/REALITY (типичный selfsteal: nginx только на `127.0.0.1:9443`), режим **по-прежнему отказывается**: nginx не может занять 443, не сломав REALITY. В ошибке написано, что делать (другая нода/IP или сначала убрать inbound REALITY с 443).
- Если 443 свободен или его уже слушает nginx (режим public), скрипт **предупреждает**, что перезапишет, и спрашивает `[y/N]`. Без терминала нужно `--yes` или `--xhttp-force`. Конфиг и `site.env` сохраняются в `/var/lib/gorecshit/xhttp-backups/` и в бэкап запуска; `nginx -t` с откатом при ошибке; `--rollback` возвращает сайт-маскировку. В `site.env` отмечается `SITE_REPLACED_BY=xhttp`.
- NODE_PORT не меняется. Аудит, `--site-fix-443` и обновление новостей сайта-маскировки учитывают перевод домена в XHTTP.

### v2.10.2 — проверка ключа nginx.org принимала не весь nginx_signing.key

Файл https://nginx.org/keys/nginx_signing.key сейчас содержит **три** официальных ключа (документация: [docs.nginx.com](https://docs.nginx.com/nginx/admin-guide/installing-nginx/installing-nginx-open-source/), [linux_packages.html](https://nginx.org/en/linux_packages.html)):
- `8540A6F18833A80E9C1653A42FD21310B49F6B46` (signing-key-2, 2024, сейчас подписывает репозиторий) — **первый в файле**;
- `573BFD6B3D8FBC641079A6ABABF5BD827BD9BF62` (signing-key, 2011, до 2027-05-24);
- `9E9BE90EACBCDE69FE9B204CBCDCD8A38D88A2B3` (signing-key-3, 2024).

Проверка смотрела только на старый отпечаток `573BFD6B…`. На части систем в разборе оказывался первый ключ 2024 года, проверка не проходила, скрипт писал `[ERR]` и ставил nginx из дистрибутива. Теперь достаточно любого официального отпечатка; посторонний ключ в файле по-прежнему отвергается. Отказ — `[WARN]` со списком найденных отпечатков, затем пакет дистрибутива.

### v2.10.1 — ложное «запрещённое слово» у сайта XHTTP

Генератор сайта при `--xhttp-nginx` / `--xhttp-site` вызывал проверку на слова вроде «vpn» и «gorec», но **не передавал домен**. Из-за этого подстрока `gorec` в адресе вроде `turk2.gorecmaster.top` или в почте `studio@gorecmaster.top` считалась запрещённой, сайт не публиковался, на `/` оставался 404. Шаблоны тут ни при чём.

- Сканер вычитает FQDN и базовый домен (из `-d`, `SITE_GEN_DOMAIN` после генерации и `SITE_DOMAIN`). Тот же код у `--site-domain` и у новостей сайта.
- Если слово всё-таки найдено, в ошибке теперь есть конкретное слово и файл, например: «vpn» в about/index.html.
- Защита от «vpn» / «gorecshit» и других служебных слов в содержимом сохранена.

Уже установленный XHTTP (сертификат и nginx на месте, сайт не встал): `sudo gorecshit --update && sudo gorecshit --xhttp-site random`.

### v2.10.0 — VLESS XHTTP через nginx + TLS (без CDN)

**Новый режим (меню 13, `--xhttp-nginx`)**: прямой VLESS XHTTP (packet-up) за nginx + Let's Encrypt, как у рабочей ноды «🇹🇷 Turkey».
- Домен: IP не принимается, A-запись должна указывать на этот сервер. Предупреждение: Cloudflare только серое облако, оранжевое ломает ping.
- Path (по умолчанию `/xh`) и локальный порт Xray (по умолчанию `10000`, слушает только 127.0.0.1). `NODE_PORT` не меняется.
- nginx ставится из nginx.org (stable), если его нет; certbot ставится, если его нет. Сертификат через webroot `/var/www/certbot` + deploy-hook `systemctl reload nginx`.
- `/etc/nginx/conf.d/ДОМЕН.conf` повторяет эталон: `http2 on`, буферы 64k, `location /xh` → `127.0.0.1:10000`, на `/` 404 или сайт.
- Сайт на `/`: 12 офлайн-шаблонов, случайный или без сайта (404). Ставится сразу или позже через `--xhttp-site` / меню 13 → 2.
- Бэкап конфига и `nginx -t` перед каждым reload, при ошибке откат. Порядок UFW/scanner-block не трогается, 80/443 открываются только при необходимости, root/22 не трогаются.
- JSON для панели (inbound профиля и хост с `xhttpExtraParams`) выводится и сохраняется в `/var/lib/gorecshit/xhttp-ДОМЕН-{profile,host}.json`. Хост нужно привязать к ноде.
- Path в nginx, профиле и хосте должен совпадать. Параметры «OBHOD BS1» не используются.
- `--audit`: nginx режима XHTTP на 443 больше не считается ошибкой.

Флаги: `--xhttp-nginx`, `--xhttp-domain`, `--xhttp-path`, `--xhttp-port`, `--xhttp-email`, `--xhttp-theme`, `--xhttp-site [T]`, `--xhttp-json`, `--xhttp-skip-dns-check`.

### v2.9.1 — тест скорости сервера

**Тест скорости (`--speedtest`, меню 12)**
- Замер входящей и исходящей скорости и задержки **на самой ноде**. Ничего не ставит само (кроме официального Ookla CLI, и то только с подтверждением или `--yes`) и не трогает Xray, firewall и конфиги. Трафик пишется в `/dev/null`, каждый запрос с лимитом времени, процесс с `nice 10`.
- Если установлен официальный **Speedtest CLI (Ookla)** — используется он (`--accept-license --accept-gdpr`). Иначе скрипт предлагает поставить официальный бинарник в `/usr/local/bin/speedtest` (~1 МБ, tgz с `install.speedtest.net` для **x86_64 / aarch64**). Без согласия — замер через `curl`.
- Режим `quick` (по умолчанию, меню 12 → Enter): короткие замеры. `full` (меню 12 → `f`, или `--speedtest full`) — больший объём и все направления. `--speedtest-server ID` — выбрать сервер Ookla.
- Curl-замер сразу по нескольким направлениям, чтобы было видно EU и RU: Cloudflare, Hetzner (Нюрнберг), OVH (`proof.ovh.net`), Selectel (`speedtest.selectel.ru`). Результат — таблица в Мбит/с, пинг ICMP и TCP.

```bash
sudo gorecshit --speedtest
sudo gorecshit --speedtest quick
sudo gorecshit --speedtest full
sudo gorecshit --speedtest full --speedtest-server 12345
```

**Сайт-маскировка**
- В `--site-domain` и в меню 10: если вместо поддомена введён IPv4/IPv6, сразу отказ с подсказкой (нужна A-запись «домен → IP», в Cloudflare — серое облако) и повторный вопрос в интерактиве.

### v2.9.0 — защита от обнаружения ноды

Цель: по активному зондированию, SNI, сертификату и поведению нода не отличается от обычного маленького сайта. Всё, что меняет поведение живой ноды, — **только по флагу или из меню 11**. `--update` ничего нового не включает.

**Аудит (`--audit`, read-only; работает сразу после `--update`)**
- Убран вредный совет «dest/serverNames с крупного сайта». Теперь чужой бренд (google/microsoft/apple/…) на IP хостера — ошибка: с февраля 2026 это «SNI ≠ сеть», за ним идут активный зонд и блок IP/подсети. Рекомендация — self-steal на своём домене (меню 10). «Белые» РФ-SNI считаются нормой только на РФ-входе. Учитываются страна ноды, unix-socket target, xhttp (flow не нужен).
- Новые поля REALITY: число shortIds, maxTimeDiff, limitFallbackUpload/Download, xver, «говорящий» path у xhttp.
- Зонды «как ТСПУ» на публичный IP:443: SNI домена, без SNI, случайный SNI, google SNI, только TLS 1.2, HTTP на 443, ответ > 16 КБ. Все должны получить один и тот же сертификат вашего сайта.
- Сертификат: одно имя, без vpn-слов. Отклонения TCP-отпечатка (TTL, timestamps, SACK, window scaling, ECN, MSS). Anti-probe против зондов. Слова vpn/proxy на публичных страницах.
- nginx в Docker (CDN/xhttp-цепочка): имена, DNS, срок и SAN сертификата, «говорящие» пути, что отдаёт «/».
- Объём трафика и **нагрузка на IP**: соединения и уникальные клиенты на портах Xray, порог `--conn-warn IPS[:CONNS]` (по умолчанию 150:3000, env `GORECSHIT_CONN_WARN`), советы, как разгрузить IP.
- Реестр ноды `/var/lib/gorecshit/node.env` (0600): IP, страна, домен, SNI, target, порты.
- `--sub-check URL` (или env `GORECSHIT_SUB_URL`; с `--audit` — внутри аудита): скачивает подписку, разбирает base64/ссылки/JSON и предупреждает, если вместо домена стоит «голый» IP ноды. Ссылка не печатается и не попадает в argv.
- `--dpi-check`: честно помечено, что разделы 1–5 — исходящие проверки с ноды. Добавлена доступность из РФ и тест заморозки «16 КБ» (`--freeze-test`).

**Сайт-маскировка**
- nginx: gzip_vary/уровень/типы, ETag, кэш-заголовки, `error_page 497` (HTTP на TLS-порт → 301, как у обычного nginx). `--site-http-page` — сайт и на :80 вместо 301. Применяется при следующем `--site-domain`.
- Тяжёлая SVG-обложка (120–260 КБ) — настоящий большой ресурс для теста 16 КБ.
- Домены с vpn/proxy/xray/… для новых сайтов **блокируются** (обход: `--site-allow-vpn-word`); уже установленный сайт не ломается.
- `--site-refresh` / `--site-alive [on|off]`: новости `/news/`, `lastmod` в sitemap.xml, `rss.xml`; шаг `--site-news-days N` (таймер по умолчанию — 3 дня). Ежедневный таймер в случайное время, nginx не трогается.
- `--suggest-domains`: нейтральные имена + случайные тема и сид, чтобы сайты нод не повторяли один шаблон.
- `--speed-tune [all|sysctl|nginx]` (меню 11 → 21): ускорение ноды — BBR/fq/буферы в `/etc/sysctl.d/99-zz-bbr.conf` и nginx для xhttp (upstream keepalive, без буферизации, http2). `--dry-run` показывает план. Подробности — в changelog v2.11.0.

**Опционально (по умолчанию выключено)**
- `--web-profile on|off` — «обычный сайт»: ping отвечает (≤5/с), закрытые TCP-порты → RST (≤50/с). Через before/after.rules UFW, только IPv4, с бэкапом.
- `--helper-xhttp [PORT]`, `--helper-hy2 [PORT]` — печатают JSON для панели (запасной вход xhttp+REALITY, Hysteria2+Salamander). Порт открывается только по согласию (`--open-ports`).
- `--find-sni [IP]` — поиск соседей по /24 с TLS1.3+h2+валидным сертификатом (read-only).
- `--selfcheck` / `--selfcheck-install` — ежедневная самопроверка, Telegram по желанию (токен в `/etc/gorecshit/selfcheck.env`, 0600, не попадает в argv).
- `--probe-alert on|off` — ловушка сканеров: nginx сайта пишет короткий лог (ответы не меняются), раз в 10 минут разбор (сканерные UA, «говорящие» пути, подсети из блок-листа). В Telegram уходит /24 источника, не чаще раза в сутки на подсеть. `--probe-scan` — разобрать сейчас.
- `--canary on|off`, `--canary-add "HOST[:PORT] [SNI] [имя]"`, `--canary-run` — ставится на **VPS в РФ**: раз в час TCP + TLS с SNI до каждой ноды, алерт после 2 неудач подряд и при восстановлении.
- `--bg-traffic on|off` — редкие HTTPS-запросы к обычным сайтам (зеркала, CDN), < 10 МБ/сутки. Проверьте ToS хостера.
- `--spare-export [FILE]` / `--spare-import FILE` — запасной комплект для замены ноды: шаблон настроек, варианты нового домена, новая тема/сид, `bringup.sh`. Без ключей, сертификатов и токенов.
- `--tcp-timestamps-off` устарел и игнорируется. Меню 9 предлагает вернуть timestamps=1.
- `--rollback` убирает профиль «обычный сайт», лог ловушки и все таймеры v2.9.0.

**На нодах:** `sudo gorecshit --update && sudo gorecshit --audit`, дальше по желанию — меню 11.

### v2.8.4
- В подтверждении сайта-маскировки `n` больше не отменяет установку, а предлагает **изменить домен**. Текст вопроса: `Домен X, режим selfsteal, сайт на 127.0.0.1:9443. [Y] продолжить / [n] изменить домен / [0] отмена:`. Enter или Y — продолжить, 0 — отмена (как раньше по n).
- После n скрипт спрашивает новый поддомен, проверяет его той же валидацией, что и `--site-domain`, снова предупреждает, если в имени есть «vpn»/«proxy»/…, и делает ту же проверку DNS (A/AAAA указывает на IP этой ноды). Можно заново выбрать шаблон (Enter оставляет текущий, то же меню, что в пункте 10). Затем вопрос подтверждения показывается снова.
- Предупреждение про слово «vpn» в домене на терминале тоже ведёт к смене домена через n, а не к отмене.
- Без терминала и с `--yes` поведение не меняется. Смена домена не перезаписывает `site.env` до успешной установки; сертификат выпускается уже на новое имя. Режим selfsteal/public заново не выбирается — он от домена не зависит.

### v2.8.3
- **Исправлено: после меню 10 Xray на ноде падал с `failed to listen TCP on 443 ... bind: address already in use`.** Режим `auto` выбирал `public`, если в момент установки 443 никто не слушал. На нодах Remnawave так бывает часто: профиль на 8443, контейнер в перезапуске, а позже панель переводит ноду на профиль с 443. nginx уже держал `0.0.0.0:443` / `[::]:443`, и Xray не мог занять порт.
- Теперь `auto` на хосте с remnanode (compose/`.env` в `/opt/remnanode*`, контейнер remnanode в любом состоянии или процесс xray/rw-core) **всегда** выбирает `selfsteal`: nginx слушает только `127.0.0.1:9443` и 80 (выпуск сертификата и 301 на https — как раньше). `public` в `auto` — только когда remnanode на хосте нет.
- Явный `--site-mode public` на ноде: крупное предупреждение, что профили с 443 сломаются, и вопрос y/N; без терминала — только с `--yes`.
- Миграция уже установленных сайтов: если в `/var/lib/gorecshit/site.env` режим `public` (или конфиг nginx слушает 443) и на хосте есть remnanode, конфиг пересобирается в `selfsteal`: бэкап в `/var/lib/gorecshit/backups/site-fix-443-<время>/`, `nginx -t`, reload; при ошибке прежний конфиг возвращается. Шаблон, сид и сертификат не меняются. В конце печатается, что вписать в REALITY: `target 127.0.0.1:9443`, `serverNames` — домен ноды.
- Миграция запускается сама: из `--fix-boot` (его вызывает `--update` в версиях 2.8.1 и 2.8.2), при любом запуске от root (кроме `--audit`, `--status`, `--dpi-check`, `--rollback`, `--check`) и при повторном запуске меню 10. Отдельный флаг: `sudo gorecshit --site-fix-443`.
- `--audit`: новый раздел «Порт 443: Xray против сайта / веб-сервера». Ошибка, если на ноде публичный 443 держит nginx, caddy или любой другой процесс, кроме Xray, или если порт из профиля ноды занят не Xray. Предупреждение, если сайт стоит в режиме public на ноде или профиль содержит 443, а 443 никто не слушает. Рядом печатается команда для исправления.
- Меню 10 сразу пишет, что на ноде сайт ставится на `127.0.0.1:9443`, а 443 остаётся Xray.
- Обновление: `sudo gorecshit --update`. На 2.8.1/2.8.2 миграция пройдёт сама. С 2.8.0 и старше после обновления выполните `sudo gorecshit --site-fix-443`.

### v2.8.2
- **Исправлено: на Ubuntu 22.10+/24.04 с `ssh.socket` раздел «SSH hardening drop-in» падал** с `Missing privilege separation directory: /run/sshd` и `sshd -t failed`, после чего скрипт останавливался. При сокет-активации каталог `/run/sshd` создаётся только когда sshd запущен, поэтому `sshd -t` падал при любом конфиге. По той же причине проверка `DebianBanner` ошибочно писала «not supported».
- Новые хелперы `sshd_prepare_test` (`install -d -m 0755 -o root /run/sshd`, при необходимости `/var/run/sshd`) и `sshd_run`/`sshd_test`: через них идут все вызовы `sshd -t` / `sshd -T` — hardening, скрытие отпечатков (меню 9), откат (`--rollback` и `rollback.sh`).
- Проверка опций (`DebianBanner`) различает «опция не поддерживается» (`Bad configuration option` / `Unsupported option`) и прочие ошибки; в последнем случае опция пропускается и печатается вывод sshd.
- Если `sshd -t` не прошёл: печатается полный вывод `sshd -t`, прежний конфиг восстанавливается и перепроверяется, ssh не перезапускается, установка **продолжается** (раньше `exit 1`).
- Применение конфига с учётом `ssh.socket`: при смене `Port`/`ListenAddress` — `systemctl daemon-reload && systemctl restart ssh.socket`, иначе `reload ssh.service` только если он запущен; без сокета — как раньше `reload`/`restart ssh`. После применения проверяется, что sshd слушает порт, иначе ssh поднимается снова. Текущие SSH-сессии не рвутся.
- Откат перезапускает ssh только если восстановленный конфиг проходит `sshd -t`.

### v2.8.1
- **Исправлено: после перезагрузки нода могла стать недоступной.** У `scanner-block.service` было `Before=ufw.service` и одновременно `After=network-pre.target`, а сам `ufw.service` стоит `Before=network-pre.target` — получался цикл. systemd выкидывал `scanner-block` из загрузки, ipset `scanner-block` не создавался, `/etc/ufw/before.rules` падал на `Set scanner-block doesn't exist`, UFW оставался загруженным наполовину (нет правила RELATED,ESTABLISHED при политике INPUT DROP): панель, SSH и Xray не отвечали, а `gorecshit-anti-probe` падал с `Index of insertion too big`.
- `scanner-block.service`: `DefaultDependencies=no`, `After=systemd-modules-load.service local-fs.target`, `Before=ufw.service network-pre.target`, `WantedBy=multi-user.target ufw.service`. `--local-only` работает без сети, всегда завершается успешно и оставляет хотя бы пустой ipset.
- Новый drop-in `/etc/systemd/system/ufw.service.d/gorecshit-ipset.conf`: ufw сам создаёт пустой ipset (`hash:net family inet maxelem 500000`, как в refresh-скрипте) перед загрузкой before.rules — UFW не упадёт, даже если список ещё не загружен.
- `gorecshit-anti-probe`: запускается после `ufw.service` и `scanner-block.service`; цепочка вставляется сразу после правила RELATED,ESTABLISHED, а не по фиксированному номеру 4; на короткой цепочке или без ufw — безопасная позиция или INPUT, без ошибок. То же для правила scanner-block в refresh-скрипте (раньше — позиция 3).
- Остальные юниты gorecshit (fingerprint, egress-guard, nic-tune, docker-user) проверены `systemd-analyze verify` — других циклов нет.
- Новый флаг `--fix-boot`: переписывает юниты и скрипты на уже установленной ноде, делает daemon-reload и, если UFW упал или загружен наполовину, чинит его: снимок `iptables-save` в `/root/hardening-backups/iptables-<время>-before-ufw-repair.v4`, создаёт ipset, `ufw reload` (без disable/enable — SSH не рвётся), перезапускает anti-probe и остальные цепочки gorecshit. Повторный запуск ничего не ломает.
- Миграция запускается сама: после `gorecshit --update` (начиная со следующих обновлений), при установке защиты (пункт 1) и один раз при первом запуске новой версии под root (кроме `--audit`, `--status`, `--dpi-check`, `--rollback`, `--check`).
- `--audit`: новый раздел «Порядок запуска firewall»: циклы порядка (`systemd-analyze verify` и журнал текущей загрузки), UFW активен и загружен полностью, scanner-block и ipset на месте, drop-in есть, anti-probe активен и подключён.
- Обновление существующей ноды (2.8.0 сам миграцию не запустит): `sudo gorecshit --update && sudo gorecshit --fix-boot`.

### v2.8.0
- Сайт-маскировка: **8 новых шаблонов** со своей разметкой и CSS, а не перекраской: `architect` (журнальная вёрстка), `bakery` (мягкий стиль), `bike` (тёмная тема), `accounting` (боковое меню), `lingua` (лендинг), `florist` (две колонки), `furniture` (сетка с колонкой дат), `travel` (минималистичный блог). Всего 12.
- Шаблон по умолчанию выбирается случайно через `/dev/urandom`, а не от домена. При `--site-regen` прежний шаблон не повторяется.
- Внутри шаблона случайны палитра, шрифты, вариант вёрстки (3 на скин), порядок блоков, подписи меню, кнопка, стиль списков услуг и статей, набор услуг и статей, имя CSS. У статей есть «Ещё по теме» и время чтения.
- Новые флаги: `--site-theme random` (явно), `--site-regen`. `--site-seed S` теперь задаёт полностью воспроизводимый сайт. Меню 10 спрашивает: оставить текущий, новый случайный или выбрать шаблон из списка.
- В `site.env` сохраняются шаблон, скин, сид, название и город. `--audit` и `--status` их показывают.
- Старые 4 темы при том же сиде генерируются байт-в-байт как раньше, поэтому повторный запуск не меняет уже установленный сайт.

### v2.7.2
- Сайт-маскировка: проверка сгенерированного сайта перед публикацией тоже не учитывает домен ноды (e-mail на «О нас»/«Контактах», robots.txt) — установка на домен со словами gorec/vpn больше не обрывается.

### v2.7.1
- Сайт-маскировка: слова в домене ноды (vpn, gorec и т.п.) больше не блокируют установку — только предупреждение. Домен выбирает владелец (например, отдельный домен для нод).
- Аудит: проверка слов на страницах сайта не учитывает сам домен ноды (e-mail, ссылки, sitemap), иначе срабатывала бы ложно.

### v2.7.0

- Новый модуль **«Сайт-маскировка»** (меню 10, `--site-domain D [--site-email E]`, `--modules …,site`, меню 2 → 13):
  - поддомен ноды + Let's Encrypt (certbot webroot, HTTP-01 через :80, автопродление + reload nginx, опционально `--site-close-80` с временным открытием 80 при продлении);
  - многостраничный сайт из 4 тем с рандомизацией от домена;
  - nginx для REALITY **self-steal** (`target 127.0.0.1:9443`, `serverNames=[домен]`, опционально PROXY protocol / `xver 1`) или public 443, если он свободен.
- Проверки перед установкой:
  - DNS A/AAAA → IP ноды через DoH, детект оранжевого облака Cloudflare;
  - запрет «палевных» слов в домене;
  - порты 80 и 9443 не заняты чужими процессами;
  - remnanode в host-сети (иначе слушаем на docker0).
- Скрипт печатает точные значения для инбаунда в панели; панель не трогает.
- Бэкап и откат через `--rollback`. Декой :80 v2.6.0 при установке сайта заменяется, а без сайта работает как раньше.
- `--audit` / меню 8, новый раздел «Сайт-маскировка»:
  - сертификат (< 14 дней) и автопродление;
  - DNS;
  - отдача через локальный порт;
  - фильтр слов (vpn, proxy, прокси, впн, xray, v2ray, vless, reality, remnawave, gorec, обход, tunnel) по всем страницам, sitemap, robots, 404, title, meta и комментариям;
  - внешний `IP:443` с SNI домена отдаёт наш сертификат;
  - напоминание сверить `serverNames`.
- `--status` показывает домен, режим и порт сайта.

### v2.6.0

- Цель: снаружи не должно быть видно, что на сервере нода. Добавлена карта способов детекта: [docs/detection-vectors.md](docs/detection-vectors.md)
- `--audit` / меню 8: **Shodan InternetDB** (v4+v6), **внешняя поверхность** (все слушатели TCP/UDP v4+v6 с учётом UFW/Docker, паритет IPv6, NODE_PORT снаружи через check-host), **активный зонд REALITY** без ключа против настоящего `dest` (5 проб), версия xray (≥ 25.6.8), мелкие признаки (SSH-баннер, PTR, motd/issue, Server-заголовки, MTU/TCPMSS, egress)
- Новый модуль **egress_guard** (по умолчанию вкл.; `--no-egress-guard`, `--egress-block-ports`): исходящий SMTP 25 → REJECT (хост + Docker, v4+v6); при hide_ports — DROP исходящих ICMP port/proto-unreachable и time-exceeded (PMTU не трогаем); systemd-unit + откат
- UFW: `IPV6=yes` принудительно при включённом IPv6; ping6 (echo-request) DROP в before6.rules; удаление публичных `ALLOW Anywhere` для NODE_PORT (не трогает семейство, где есть живое не-панельное соединение); DOCKER-USER закрывает NODE_PORT и по IPv6
- Опциональный модуль **decoy_web** (`--decoy-web` или вопрос y/N, по умолчанию нет): `:80 → 301 https` через уже установленный nginx, только если безопасно
- `--stealth`: /etc/motd очищается и при VPN-словах (xray/remna/vless/…)
- Меню 3 без установленной защиты: вместо ошибки предлагает запустить полную установку (y/N)
- `--modules`: `egress_guard`, `decoy_web`; меню 2: пункты 11/12

### v2.5.0

- Перед установкой пакетов: фаза **«Обновление системы»** — пауза `apt-daily.timer` / `apt-daily-upgrade.timer` (+ сервисы), `systemctl stop unattended-upgrades` (ждёт окончания текущей установки, без kill `dpkg`), затем `dpkg --configure -a`, `apt-get update`, `full-upgrade` с `--force-confdef/--force-confold`; опционально `autoremove`; если есть `/var/run/reboot-required` — предупреждение, **без** авто-reboot
- Таймеры apt и `unattended-upgrades` возвращаются в конце прогона и через `trap EXIT`
- Исправлен ложный busy-wait до 600с: `pgrep -x unattended-upgr` совпадал с постоянно висящим `unattended-upgrade-shutdown` (оба truncates до 15 символов); ожидание смотрит на держателей lock-файлов (`fuser`/`lsof`/`flock`) и реальный job `/usr/bin/unattended-upgrade`
- Флаг `--no-upgrade` и env `GORECSHIT_NO_UPGRADE=1` — пропустить full-upgrade (таймеры всё равно ставятся на паузу на время установки пакетов)

### v2.4.0


- Меню «9» / `--stealth`: скрытие отпечатков сервера (SSH/MOTD, TTL/ICMP FP, UFW DROP для закрытых портов, опциональный hostname и mask сервисов с подтверждением, отчёт Docker, server_tokens); бэкап+rollback; без потери скорости и без правок панели/IPv6/клиентских портов
- `--audit` дополнен проверками fingerprint-маркеров

### v2.3.1

- `--audit`: устойчивый поиск конфига xray (docker image `remnawave/node`, имя контейнера, `/proc/.../cmdline -config`, xray API, find json); если файла нет (stdin/runtime от панели) — пассивный REALITY/TLS-зонд по клиентским портам (CN/SAN, TLS1.3, h2)
- ICMP: приоритет у результата check-host ping (0/N → ✅ скрыт); локальные iptables/nft/ufw/sysctl — только fallback
- UFW inactive: явное «защита gorecshit не установлена/выключена»

### v2.3.0

- Меню «8» / `--audit`: проверка доступности IP:PORT из РФ через check-host.net (RU + зарубежные узлы, ping) и self-audit палевности xray/REALITY + серверных маркеров (ICMP, лишние порты, SSH/22, UFW)
- Только чтение: без правок firewall/sysctl/docker; общий лимит внешней проверки ~60с; `curl` обязателен, jq/python3 опциональны
- Версия **2.3.0**; `install.sh` и `gorecshit.sh` — идентичные полные файлы

### v2.2.9

- `--update` / меню «7»: SHA tip `main` через `api.github.com/.../commits/main` (без jq) → `raw/<sha>/install.sh`, затем jsDelivr `@<sha>`, затем `raw/main?t=…` cache-buster; сравнение версий `Уже последняя версия` / `X → Y`; после обновления re-exec меню
- Статус-строка меню: порты через тот же фильтр, что install (без `ip_local_port_range` / служебных) — не показывает эфемерные TCP вроде 33934…
- Флаг `--version` / `-V`

### v2.2.8


- Перед `apt-get`: ожидание dpkg/apt lock до 600с (сообщение каждые 15с), `DPkg::Lock::Timeout=600`, до 3 попыток — фикс падений на свежей Ubuntu 24.04 из‑за `unattended-upgrades`
- Подсказка отката: `gorecshit --rollback` (не `/dev/fd/63 --rollback` при `bash <(curl)`)

### v2.2.7

- Вопрос «Перезапустить Docker?» всегда через `/dev/tty` после установки из меню (п.1/2), даже если меню выставило `ASSUME_YES`; пропуск только при CLI `--yes` без TTY или `--no-docker-restart`

### v2.2.6

- Auto-detect клиентских портов: сначала xray **inbounds** (docker exec / config.json); ss-fallback **исключает** `ip_local_port_range` (эфемерные UDP UNCONN rw-core); не берёт 2222/3000/53
- Интерактив через `/dev/tty`: меню и вопросы (в т.ч. перезапуск Docker) работают при `bash <(curl …)` и `curl | bash`

### v2.2.5

- После изменения `daemon.json`: валидация JSON (`python3 -m json.tool` / `jq`, опционально `dockerd --validate`), откат из бэкапа при ошибке
- Применение: интерактивный вопрос «Перезапустить Docker сейчас? Нода отключится на ~10-30 сек [y/N]»; с `--yes` без TTY — **не** рестартит, пока нет `--docker-restart`; флаг `--no-docker-restart` всегда пропускает
- После restart: ожидание до ~60с remnanode + xray listen, переприменение UFW / anti-probe / DOCKER-USER

### v2.2.4

- Установка команды `gorecshit` работает при `bash <(curl …)` и `curl | bash`: если `BASH_SOURCE` не обычный файл на диске (`/dev/fd/*`/pipe) — скачиваем полный `install.sh` (GitHub → jsDelivr), `bash -n`, ставим `/usr/local/sbin/gorecshit` + symlink (seekable fd копируем, pipe не читаем повторно)

### v2.2.3

- `gorecshit.sh` больше **не symlink**, а полный скрипт (как `install.sh`) — `curl …/gorecshit.sh` больше не скачивает строку `install.sh`
- Установка команды `gorecshit` на каждый root-запуск: `/usr/local/sbin/gorecshit` (полное содержимое) + `/usr/local/bin/gorecshit`; сообщение `[ OK ] Команда gorecshit установлена`
- `--update` качает полный скрипт (`install.sh` / `gorecshit.sh`, GitHub + jsDelivr)

### v2.2.2

- Команда **`gorecshit`**: при любом запуске ставится `/usr/local/sbin/gorecshit` + symlink `/usr/local/bin/gorecshit`
- Без аргументов открывается меню; аргументы (`--status`, `--yes`, …) пробрасываются как раньше
- `--update` / пункт меню «Обновить gorecshit» — самообновление с GitHub (fallback jsDelivr/fastly)

### v2.2.1

- **IPv6 по умолчанию включён** (отключение только через `--ipv6-off`): под живым dual-stack xray `disable_ipv6=1` ломало сессии
- Всегда `net.netfilter.nf_conntrack_tcp_be_liberal=1` — меньше ложных INVALID при UFW `ctstate INVALID DROP` / NAT
- Anti-probe: **сначала** `ESTABLISHED,RELATED`; лимиты только на **NEW**; UDP тоже NEW-only; убран xt_recent 10‑минутный soft-ban; потолки подняты (TCP ~600/min burst 1200, connlimit 2000)
- На INPUT — ранний `ACCEPT` для ESTABLISHED/RELATED (горячий путь до fail2ban/antiprobe)
- ipset `scanner-block` в UFW before.rules только для **NEW**
- **Тюнинг скорости (safe defaults):** BBR + `fq` на default iface; буферы 64MB (`rmem`/`wmem`/`tcp_rmem`/`tcp_wmem`); `tcp_fastopen=3`; `tcp_slow_start_after_idle=0`; `tcp_mtu_probing=1`; `tcp_notsent_lowat=16384`; `somaxconn=4096`; `netdev_max_backlog=16384`; `nf_conntrack_max=1048576`; `nofile=1048576` (limits + systemd + docker remnanode); `txqueuelen=10000`; `irqbalance` (best-effort). `tcp_timestamps` по умолчанию не трогаем; без MSS clamp

### v2.2.0

- Простое интерактивное меню на русском (статус-строка + emoji), без обязательного whiptail
- Модуль `--dpi-check` / пункт меню «Проверка DPI/блокировок» (DNS / TLS / SNI / TCP16-стиль)
- Симлинк `gorecshit.sh` → `install.sh`
- Все прежние CLI-флаги сохранены (обратная совместимость)

### v2.1.0

- Зеркала блоклистов (jsDelivr CDN + fastly), короткие таймауты, параллельные загрузки; `--blocklist-from`
- Доп. источники (проверены curl 200): FireHOL level1/level2, Spamhaus DROP/EDROP, blocklist.de ssh/all, CINS army, stamparm ipsum/3, C24Be blacklist-v4 (RU AS), CyberOK Skipa (ГРЧЦ/НКЦКИ) + прежние OpenFilters/Xorlent/wdes/traffic-guard
- Скрытие ping и закрытых портов (DROP, logging low)
- Anti-probing на всех автодетектнутых клиентских TCP/UDP портах (не только 443/8443)
- `--ssh-port N`, fail2ban recidive
- Стелс-модуль (баннеры, default pages, лишние порты, опционально tcp_timestamps=0)
- Интерактивное русское меню (whiptail/read) + `--modules`
- `--client-udp-ports`, `--status`, `--refresh-lists`

### v2.0.0

- DOCKER-USER REPLY/ESTABLISHED fix для `NODE_PORT` на bridge-publish
- Docker не перезапускается на живой ноде (remnanode/xray)
- Whitelist HAProxy-релеев (`--relay-ips`, по умолчанию `188.225.24.250,188.225.27.46`)
- Явный deny публичного `4443/tcp`
- `nofile` 1048576
- IPv4 `resolv.conf` при отключённом IPv6
- Хукы certbot renew (caddy/nginx)
- Режим `--check` (alias `--dry-run`)

## Одной командой

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/gorecvpn/gorecshit/main/install.sh) --panel-ip X.X.X.X --yes
# или то же через gorecshit.sh (полный файл, не symlink):
# bash <(curl -fsSL https://raw.githubusercontent.com/gorecvpn/gorecshit/main/gorecshit.sh) --panel-ip X.X.X.X --yes
```

После первого запуска (или просто `bash install.sh --status`) на сервере доступна команда:

```bash
gorecshit              # меню
gorecshit --status
gorecshit --update     # обновить скрипт с GitHub / jsDelivr
```

Интерактивно (меню на русском, спросит IP панели):

```bash
curl -fsSL https://raw.githubusercontent.com/gorecvpn/gorecshit/main/gorecshit.sh -o /root/gorecshit.sh
bash /root/gorecshit.sh
# дальше на сервере: gorecshit
```

Проверка без изменений:

```bash
sudo bash install.sh --check --panel-ip X.X.X.X
```

Только выбранные модули:

```bash
sudo bash install.sh --panel-ip X.X.X.X --modules ufw,blocklist,hide_ports,anti_probe,ssh,fail2ban,sysctl --yes
```

## Флаги

| Флаг | Описание |
|------|----------|
| `--panel-ip IP` | **Обязателен** в non-interactive (или `GORECSHIT_PANEL_IP`). |
| `--node-port PORT\|auto` | Порт remnanode API (по умолчанию `auto`). |
| `--client-ports LIST\|auto` | Клиентские TCP-порты (автодетект xray/rw-core/…; **без хардкода**). |
| `--client-udp-ports LIST\|auto` | Клиентские UDP-порты (hysteria2 и т.п.). |
| `--mode direct\|cdn` | `direct` — открыть порты xray; `cdn` — 80/443. |
| `--allow-ssh-from IP,...` | Доп. IP в whitelist SSH / never-block. |
| `--relay-ips IP,...` | Extra never-block / ACCEPT (по умолчанию HAProxy-релеи). |
| `--ssh-port N` | Добавить SSH-порт N (22 сохраняется). |
| `--blocklist-from SRC` | URL / ssh-host / путь — запасной источник blocklist. |
| `--modules LIST` | `ufw,blocklist,hide_ports,anti_probe,ssh,stealth,fail2ban,sysctl,hostname,docker,egress_guard,decoy_web,site` или `all`/`minimum` (`decoy_web` и `site` не входят в `all`). |
| `--no-hide-ports` / `--no-anti-probe` / `--no-stealth` | Отключить соответствующие модули. |
| `--no-egress-guard` | Не блокировать исходящий SMTP (по умолчанию блокируется TCP 25). |
| `--egress-block-ports LIST` | Какие исходящие TCP-порты блокировать (по умолчанию `25`; например `25,465,587`). |
| `--decoy-web` | Декой `:80 → 301 https` через существующий nginx (только если безопасно). |
| `--site-domain D` | Сайт-маскировка: поддомен + Let's Encrypt + сайт для REALITY self-steal. Без `--panel-ip` запускает только этот модуль. |
| `--site-email E` / `--site-theme T` / `--site-mode M` / `--site-port N` / `--site-listen IP` | Почта для LE; шаблон `random` (по умолчанию) или имя из 12 (`it`, `architect`, `bakery`, `bike`, `accounting`, `lingua`, `florist`, `furniture`, `travel`…); режим `auto\|selfsteal\|public`; локальный порт (9443); адрес (127.0.0.1). |
| `--reality-port N` | Публичный порт inbound REALITY для клиентов (меню 10; по умолчанию 443 или сохранённый в `site.env`). Открывается в UFW, попадает в подсказку для панели и в аудит. |
| `--site-ca C` | Меню 10: `auto` (по умолчанию: Let's Encrypt, при лимите/недоступности — ZeroSSL через acme.sh), `letsencrypt` (без запасного варианта), `zerossl`. |
| `--site-proxy-protocol` / `--site-close-80` / `--site-seed S` / `--site-regen` / `--site-skip-dns-check` | PROXY protocol (`xver 1`); закрыть 80 после выпуска; воспроизводимый сайт по сиду; новый случайный сайт при повторном запуске; без проверки DNS. |
| `--tcp-timestamps-off` | **Устарел (v2.9.0)**: игнорируется с предупреждением. Вернуть timestamps=1 — меню 9 / `--stealth`. |
| `--ipv6-off` | Опционально отключить IPv6 (по умолчанию IPv6 **остаётся**). |
| `--no-ipv6-off` / `--no-blocklist` / `--no-hostname` / … | Как в v2.0 (`--no-ipv6-off` = поведение по умолчанию). |
| `--yes` | Без подтверждения / без меню. |
| `--dry-run` / `--check` | Только план. |
| `--refresh-lists` | Только обновить ipset-списки. |
| `--status` | Показать статус. |
| `--dpi-check` | DNS/TLS/SNI/TCP16 egress-проверка с ноды. |
| `--audit` | Доступность из РФ (check-host) + Shodan InternetDB + порты v4/v6 + активный зонд REALITY + мелкие признаки (read-only). |
| `--speedtest [quick\|full]` | Тест скорости интернета на сервере (↓/↑/пинг). Ookla CLI, если есть; иначе предложение установить официальный бинарник (нужны согласие или `--yes`) либо curl к Cloudflare/Hetzner/OVH/Selectel. Xray не трогает. |
| `--speedtest-server ID` | Числовой ID сервера Ookla (вместе с `--speedtest`). |
| `--speed-tune [all\|sysctl\|nginx]` | Ускорение ноды (меню 11 → пункт 21): sysctl (`/etc/sysctl.d/99-zz-bbr.conf`: BBR, fq, буферы 64 МБ, `tcp_mtu_probing=1`, `tcp_fastopen=3`) и nginx для xhttp (upstream `keepalive 64`, без буферизации, `Connection ""`, таймауты 300s, http2). С `--dry-run` — только план. Нужен root и `--yes` (или TTY). Бэкапы: `/var/lib/gorecshit/`. Xray, Remnawave и параметры xhttp не меняются. |
| `--xhttp-nginx` | VLESS XHTTP через nginx + TLS без CDN (меню 13): в интерактиве всегда спрашивает домен (Enter = сохранённый) → проверка A-записи → nginx (nginx.org) + certbot → Let's Encrypt → `/etc/nginx/conf.d/ДОМЕН.conf` → JSON для панели. Cloudflare только серое облако. |
| `--xhttp-domain D` | Домен для XHTTP (IP не принимается). Обязателен с `--yes`. |
| `--xhttp-path P` | Path XHTTP (по умолчанию `/xh`), должен совпадать в nginx, профиле и хосте. |
| `--xhttp-port N` | Локальный порт Xray на 127.0.0.1 (по умолчанию `10000`). `NODE_PORT` не меняется. |
| `--xhttp-email E` | E-mail для Let's Encrypt (необязательно). |
| `--xhttp-theme T` | Сайт на `/`: `none` (404, по умолчанию с `--yes`), `random` или имя шаблона. |
| `--xhttp-site [T]` | Позже: сменить только сайт на `/` (`none`/`random`/шаблон), без аргумента предлагает выбрать. |
| `--xhttp-json` | Снова показать JSON для панели (файлы в `/var/lib/gorecshit/`). |
| `--xhttp-skip-dns-check` | Не проверять A-запись. |
| `--xhttp-force` | Перезаписать сайт-маскировку REALITY на этом домене после предупреждения (как `--yes`). Если 443 держит Xray/REALITY — в неинтерактиве отказ; в интерактиве можно перепроверить 443. |
| `--stealth` | Скрыть отпечатки сервера (баннеры/MOTD/ICMP FP/…); спросит перед рискованным. |
| `--update` | Самообновление `install.sh` → `/usr/local/sbin/gorecshit` (GitHub, fallback jsDelivr). |
| `--rollback` / `--uninstall` | Откат из бэкапа. |

## Откат

```bash
sudo bash install.sh --rollback
# или
sudo /root/hardening-backups/<timestamp>/rollback.sh
```

## Предупреждения

- Скрипт **не трогает** панель Remnawave, ключи REALITY, конфиг-профили, DNS и маскировку inbound.
- Работает на **ноде** (VPS с remnanode), не на сервере панели.
- На живой ноде Docker **не перезапускается**.
- Never-block всегда включает панель (когда передана), релеи и текущий `$SSH_CLIENT` — SSH не отрежется.
- FireHOL/крупные списки фильтруются: private/bogons, prefixlen&lt;12, пересечение с never-block.
- `--dpi-check` только диагностирует egress; ничего не меняет и не рестартит сервисы.
- `--speedtest` только меряет канал ноды; ничего не меняет и не рестартит сервисы, но на время замера занимает полосу (есть лимит по времени).
- `--xhttp-nginx` ставит nginx/certbot и занимает 80/443 (REALITY на 443 на этой же ноде с ним не совмещается). Cloudflare только серое облако. Path в nginx, профиле и хосте должен совпадать.

## Требования

- root
- Debian 11+ или Ubuntu 20.04+
- Сеть для `apt` и (опционально) загрузки блоклистов; при недоступности GitHub работают jsDelivr-зеркала и `--blocklist-from`
- Для `--dpi-check`: `curl`, `openssl`, `timeout` (обычно уже есть)
- Для `--audit`: `curl` (+ желательно `python3`/`openssl`); check-host.net должен быть доступен с ноды
- Для `--speedtest`: `curl` (обязательно); `ping` желателен; официальный Speedtest CLI Ookla — опционально (ставится только с подтверждением или `--yes`)
- Для `--xhttp-nginx`: домен с A-записью на ноду (серое облако), свободные 80/443 (или уже стоящий nginx), доступ к nginx.org и Let's Encrypt

## Лицензия

MIT — см. [LICENSE](LICENSE).

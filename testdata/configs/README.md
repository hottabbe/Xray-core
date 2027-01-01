# Корпус совместимости конфигов M0/M1/M11

В `manifest.json` перечислены **137 сценариев**. Go Xray+Hray принимает
74, отвергает 63. У 53 отказов ошибка возникает при сборке или инициализации,
у 10 — уже при декодировании. Поэтому успешных `-dump` **127**. Формат определяется
по расширению. Оракул сравнивает JSON успешного `-dump`, диагностические
строки и коды возврата обоих режимов. `expected` относится к `-test`.

| Категория | Что проверяется |
|---|---|
| Протоколы | VLESS plain/Vision/REALITY, VLESS Encryption с XDrive, VMess, Trojan, Shadowsocks AEAD и SS2022 single/multi/relay, WireGuard, Hysteria 2, MASQUE, TUN, SOCKS, HTTP, dokodemo-door, loopback, DNS outbound и Freedom (firewall, FinalMask fragment/noise). |
| Транспорты | RAW/TCP, mKCP, WS, настройки HTTPUpgrade, gRPC, XHTTP/SplitHTTP в режимах auto, packet-up, stream-up и stream-one, включая отдельный downlink; XDrive local/S3, TLS с PEM inline/из файлов, ALPN, ECH discovery и sockopt. |
| Hray | Chimera/Route12 resume-only, full-or-resume и tls13-full; `tls13Tunnel`, `chimera-16kb`, тайминги и pipeline, `standard`/`max-chat`/`max-feed`, статические страницы и редирект, URL probe, `hrayNoUdpMux`, `xray.hray.*`, ограничения TLS 1.2-only. |
| Приложения | log, DNS/FakeDNS, routing с GeoIP/GeoSite/ext/attrs и balancers, policy, stats, API, metrics, observatory/burstObservatory, geodata и version. |
| Синтаксис и ошибки | JSON/JSONC (три формы комментариев, оба вида хвостовой запятой запрещены), YAML (включая alias и запрет нескольких документов), TOML; неверные типы, протоколы, сеть, security, отсутствующие PEM, конфликты настроек Hray/XHTTP. |

M13 проверяет `version.min/max`, повторный тег обработчика при создании ядра,
игнорируемые поля прокси и транспорта, методы HEAD и CONNECT в XHTTP, а также
слияние YAML, дубликаты ключей и типы скаляров.

M11 добавляет 60 сценариев (27 pass, 33 fail), в частности:

- REALITY gRPC/Yandex и XHTTP, поля клиента и сервера, TLS 1.3 ECH с
  парой ключей и явным CA, ограничения ALPN и pins. При `security: reality`
  присутствие `tlsSettings` допустимо: второй слой TLS не создаётся.
- VLESS Vision + Encryption/Mux/XUDP и Reverse, legacy reverse/vnext,
  VMess/WS, Trojan/HTTPUpgrade, SS/SS2022, Hysteria как прокси и транспорт,
  BBR/Brutal, ChromeParrot, mKCP и FinalMask.
- DoH/DoQ, Hosts, FakeDNS, TUN system routing/DNS, TProxy/REDIRECT,
  WireGuard PSK/peers, MASQUE WARP и XMUX, маршрутизация к API.
- XHTTP H3 с H2 downlink, `extra`, padding, ограничения session ID и
  placement, XDrive template/Drive и ошибки local/S3, Route12 ticket limits,
  Breaker и probe URL, дублирующийся скаляр JSON и переполнение `uint16`.

Корпус использует синтетические данные, локальные и зарезервированные адреса,
домены `.test`. В `fixtures/` лежат:

- `oracle.dat` — пустой protobuf для проверки нахождения геоданных;
  `geoip.dat` / `corpus-ip.dat` — `TEST` с `192.0.2.0/24`;
  `geosite.dat` / `corpus-site.dat` — `TEST` с `geo.corpus.test` и атрибутом
  `fixture=true`. Пары содержат одинаковые тестовые записи для стандартных
  имён и `ext:`; внешние базы не требуются.
- `corpus-cert.pem` и `corpus-key.pem` — самоподписанная пара `corpus.test`,
  созданная специально для тестов. Ключ опубликован как фикстура и не
  предназначен для развёртывания. Файловые сценарии задают
  `xray.location.cert` в своём `env`; Go Build читает файлы.
- `chimera-site/` — две синтетические HTML-страницы для настроек статики.

`tls-ech-static.json` использует общедоступный тестовый вектор X25519
RFC 7748 из `vless-reality.json`; WARP в `masque-warp-xmux.json` —
та же синтетическая пара P-256, что в `xrustcore-config/tests/masque.rs`.

Запускайте команды из корня репозитория. Оракул автоматически задаёт
`XRAY_LOCATION_ASSET`. При ручном запуске используйте
`XRAY_LOCATION_ASSET="$PWD/testdata/configs/fixtures"`.

Запускайте только `run -test` или `run -dump`: корпус проверяет загрузку
и сборку конфигурации без трафика. У Chimera probe и companion проверяются
конфигурационные предпосылки, включая профиль и URL: у этих механизмов нет
отдельного блока `chimeraSettings`, а сетевые проверки требуют runtime.
Ошибка `-test` не обязательно означает ошибку `-dump`; например, конфиг
с неизвестным outbound protocol разбирается, но не собирается.

Один пункт манифеста — один файл; незарегистрированные файлы не запускаются.
Слияние YAML/TOML/JSONC проверяется отдельными интеграционными тестами CLI.
`json-duplicate-scalar.json` содержит намеренный повтор ключа: не прогоняйте
его через форматтер, удаляющий дубликаты.

Граница: принятие схемы не подтверждает работу DNS, ОС, облака или
рукопожатия. В конфиге DNS `tls://` и `quic://` переходят на обычный UDP
с исходной строкой как адресом, как в Go. DoT и `quic://` как DoQ
доступны через низкоуровневый Rust API `NameServer::parse`. REALITY поверх WS/HTTPUpgrade — расширение
Rust вне общего корпуса. `route12d -check` проверяется отдельно в
`rust/crates/xrustcore-route12d/tests/interop_go.rs`.

Генерация и сравнение: [инструкция оракула](../../tools/oracle/README.md).

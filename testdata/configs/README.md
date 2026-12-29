# Корпус совместимости конфигов M0/M1

В `manifest.json` перечислены 72 сценария: 45 приняты Go Xray+Hray,
27 отвергнуты. Формат определяется по расширению. Успешный `-dump`
сравнивается с golden как JSON; диагностические строки и коды возврата
проверяются для обоих режимов.

| Категория | Что проверяется |
|---|---|
| Протоколы | VLESS plain/Vision/REALITY, VLESS Encryption с XDrive, VMess, Trojan, Shadowsocks AEAD и SS2022 single/multi/relay, WireGuard, Hysteria 2, MASQUE, TUN, SOCKS, HTTP, dokodemo-door, loopback, DNS outbound и Freedom (firewall, FinalMask fragment/noise). |
| Транспорты | RAW/TCP, mKCP, WS, настройки HTTPUpgrade, gRPC, XHTTP/SplitHTTP в режимах auto, packet-up, stream-up и stream-one, включая отдельный downlink; XDrive local/S3, TLS с PEM inline/из файлов, ALPN, ECH discovery и sockopt. |
| Hray | Chimera/Route12 resume-only, full-or-resume и tls13-full; `tls13Tunnel`, `chimera-16kb`, тайминги и pipeline, `standard`/`max-chat`/`max-feed`, статические страницы и редирект, URL probe, `hrayNoUdpMux`, `xray.hray.*`, ограничения TLS 1.2-only. |
| Приложения | log, DNS/FakeDNS, routing с GeoIP/GeoSite/ext/attrs и balancers, policy, stats, API, metrics, observatory/burstObservatory, geodata и version. |
| Синтаксис и ошибки | JSON/JSONC (три формы комментариев, оба вида хвостовой запятой запрещены), YAML (включая alias и запрет нескольких документов), TOML; неверные типы, протоколы, сеть, security, отсутствующие PEM, конфликты настроек Hray/XHTTP. |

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

Запускайте команды из корня репозитория. Оракул автоматически задаёт
`XRAY_LOCATION_ASSET`. При ручном запуске используйте
`XRAY_LOCATION_ASSET="$PWD/testdata/configs/fixtures"`.

Запускайте только `run -test` или `run -dump`: корпус проверяет загрузку
и сборку конфигурации без трафика. У Chimera probe и companion проверяются
конфигурационные предпосылки, включая профиль и URL: у этих механизмов нет
отдельного блока `chimeraSettings`, а сетевые проверки требуют runtime.
Ошибка `-test` не обязательно означает ошибку `-dump`; например, конфиг
с неизвестным outbound protocol разбирается, но не собирается.

Один пункт манифеста — один файл. Слияние YAML/TOML/JSONC проверяется
отдельными интеграционными тестами CLI. Сборка legacy blackhole и выбор
активного HTTPUpgrade проверяются в Rust-тестах схемы: эти варианты Go
иногда дописывают асинхронное предупреждение при `run -test`.

Генерация и сравнение: [инструкция оракула](../../tools/oracle/README.md).

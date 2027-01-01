# Архитектура XRustCore

XRustCore — Rust-реализация ядра Xray с расширениями Hray. Код организован как
Cargo workspace из 26 крейтов; корневое Go-дерево используется как источник
`.proto`-схем, эталонный Xray+Hray для оракула и набор фикстур совместимости.

## Слои

```text
┌──────────────────────────────────────────────────────────────────────┐
│ Интерфейсы:  xrustcore-cli · xrustcore-api (gRPC) · libxray (C/JNI) │
└───────────────────────────────┬──────────────────────────────────────┘
                                │
┌───────────────────────────────▼──────────────────────────────────────┐
│ Управление: config · router · geodata · dns · lua · apps · session   │
└───────────────────────────────┬──────────────────────────────────────┘
                                │
┌───────────────────────────────▼──────────────────────────────────────┐
│ Исполнение: runtime · proxy (VLESS/VMess/Trojan/SS/...) · mux        │
└───────────────────────────────┬──────────────────────────────────────┘
                                │
┌───────────────────────────────▼──────────────────────────────────────┐
│ Транспорт и защита: tls · utls · transport · route12d · wireguard ·  │
│ tun                                                                  │
└───────────────────────────────┬──────────────────────────────────────┘
                                │
┌───────────────────────────────▼──────────────────────────────────────┐
│ База: net · buf · util · proto                                       │
└──────────────────────────────────────────────────────────────────────┘
```

Конфигурация проходит путь: разбор JSON/JSONC/YAML/TOML/protobuf →
слияние и валидация (`xrustcore-config`) → компиляция маршрутов
(`xrustcore-router`) и загрузка geoданных (`xrustcore-geodata`) → создание
обработчиков и запуск асинхронного runtime (`xrustcore-runtime`). Сетевые
протоколы реализуют `xrustcore-proxy`, транспортный слой и TLS/REALITY —
`xrustcore-transport`, `xrustcore-tls` и `xrustcore-utls`.

## Карта крейтов

### База и протоколы

| Крейт | Назначение |
|---|---|
| `xrustcore-proto` | Prost-сообщения Xray и Hray, сгенерированные из `.proto` в Go-дереве. |
| `xrustcore-util` | Идентификаторы Xray, кодировки, системная случайность, параметры окружения. |
| `xrustcore-buf` | Переиспользуемые байтовые буферы и ограниченные Tokio I/O-примитивы. |
| `xrustcore-net` | Сетевые адреса и destination, wire-кодеки, сокетный ввод-вывод. |
| `xrustcore-core` | Библиотечная точка входа для встраивания и CLI. |

### Конфигурация, маршрутизация и данные

| Крейт | Назначение |
|---|---|
| `xrustcore-config` | Загрузка, слияние, валидация и преобразование конфигов в protobuf-схему. |
| `xrustcore-router` | Компиляция и вычисление упорядоченных правил маршрутизации. |
| `xrustcore-geodata` | Загрузка GeoIP/GeoSite, статические и перезагружаемые матчеры. |
| `xrustcore-dns` | DNS-сообщения и резолвер UDP/TCP/DoT/DoH/DoQ, ECH/XDNS/FakeDNS. |
| `xrustcore-lua` | Песочница Lua 5.1 для DNS, routing и FinalMask-хуков. |
| `xrustcore-session` | Метаданные сессий, политики, отмена и учёт неактивности. |

### Транспорт, TLS и сеть

| Крейт | Назначение |
|---|---|
| `xrustcore-tls` | TLS 1.3 с аутентификацией REALITY; отдельный PKIX-клиент для готовых ClientHello. |
| `xrustcore-utls` | Wire-level пресеты uTLS и REALITY-аутентификация для TLS-бэкенда. |
| `xrustcore-transport` | Потоковые транспорты, Chimera/relay, XHTTP, Hysteria/H3, FinalMask, MASQUE. |
| `xrustcore-route12d` | Диспетчер Hray Route12: SNI + SID-MAC, replay-journal и TLS first-flight gate. |
| `xrustcore-wireguard` | WireGuard v1 без сокетов, фоновых задач и TCP/IP-стека. |
| `xrustcore-tun` | Пользовательский TCP/IP-стек и интеграция с TUN. |
| `xrustcore-mux` | Wire-кодеки Mux.cool и асинхронный мультиплексор. |

### Прокси, исполнение и интерфейсы

| Крейт | Назначение |
|---|---|
| `xrustcore-proxy` | Wire-кодеки и асинхронные обработчики прокси-протоколов Xray. |
| `xrustcore-runtime` | Управляемый конфигурацией TCP/UDP runtime, inbound/outbound, reload. |
| `xrustcore-apps` | Логирование, observatory, политики соединений и счётчики трафика. |
| `xrustcore-api` | Management gRPC API, независимый от runtime и транспорта. |
| `xrustcore-cli` | Исполняемый файл `xrustcore` и команды `run`, `api`, `tls`, `convert`. |
| `xrustcore-libxray` | Безопасный API, совместимый с libXray. |
| `xrustcore-libxray-ffi` | FFI/JNI-обвязка для `xrustcore-libxray` и Java-API v3. |
| `xrustcore-bench` | Детерминированные property/fuzz-хелперы и бенчмарки. |

## Принципы совместимости

- **Схемы и конфиги:** `.proto` берутся из эталонного Go-дерева; JSON/JSONC,
  YAML, TOML и protobuf-конфиги валидируются по тем же правилам, включая
  диагностику ошибок. `run -test` проверяет сборку без открытия слушателей,
  `run -dump` выводит объединённый конфиг.
- **Wire-протоколы:** проверяются golden-файлами, 39 детерминированными
  wire-векторами и двунаправленными сценариями Go↔Rust. Изменения сетевого
  поведения должны сохранять совместимость в роли как клиента, так и сервера.
- **Go-оракул:** `tools/oracle` использует Go-пакеты из этого же checkout для
  генерации и проверки 137 конфигурационных сценариев и wire-векторов; см.
  [`tools/oracle/README.md`](../tools/oracle/README.md).
- **Границы:** осознанные отличия и платформенные ограничения перечислены в
  [`COMPATIBILITY.md`](COMPATIBILITY.md). Они не должны расширяться без
  явного решения и тестов.

## Безопасность и платформы

- Криптография и TLS строятся на Rust-библиотеках (`rustls`, `ring` и др.) с
  поддержкой TLS 1.3, REALITY, ECH, mTLS и OCSP; браузерные отпечатки TLS
  задаются в `xrustcore-utls` и `xrustcore-tls`.
- Крейты используют ограничения workspace, включая запрет `unsafe` по
  умолчанию; точечные исключения и vendor-патчи должны быть изолированы и
  документированы.
- TUN и системная маршрутизация имеют платформенные реализации; Linux TUN
  требует `/dev/net/tun` и соответствующих прав, Windows использует Wintun.
  Мобильная поставка для Android — AAR libXray (`minSdk 21`, 16 KiB LOAD).
- Секреты, реальные подписки и приватные конфиги не должны попадать в
  репозиторий, тесты, отчёты и CI-логи.

## Проверки и CI

- `cargo fmt --all --check`, strict Clippy, workspace-тесты, MSRV-проверка
  (`1.100.0`), `cargo audit` и упаковка Linux-архивов выполняются в
  [`.github/workflows/rust.yml`](../.github/workflows/rust.yml).
- Ручной запуск workflow с `oracle: true` собирает Go-эталон Xray+Hray,
  сверяет golden-файлы и сравнивает release CLI с Go на корпусе `run -test`
  и `run -dump`.
- JNI-обвязка libXray проверяется `scripts/test-libxray-jni.sh`; Android AAR
  собирается `scripts/build-libxray-android.sh`.

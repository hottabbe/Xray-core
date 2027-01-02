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
| `xrustcore-transport` | Потоковые транспорты, Chimera/relay (включая zero-copy H2 staging и буферы), XHTTP, Hysteria/H3, FinalMask, MASQUE. |
| `xrustcore-route12d` | Диспетчер Hray Route12: SNI + SID-MAC, replay-journal и TLS first-flight gate. |
| `xrustcore-wireguard` | WireGuard v1 без сокетов, фоновых задач и TCP/IP-стека. |
| `xrustcore-tun` | Пользовательский TCP/IP-стек и интеграция с TUN. |
| `xrustcore-mux` | Wire-кодеки Mux.cool и асинхронный мультиплексор. |

### Прокси, исполнение и интерфейсы

| Крейт | Назначение |
|---|---|
| `xrustcore-proxy` | Wire-кодеки и асинхронные обработчики прокси-протоколов Xray; XRustCore v1 codec и VLESS negotiation. |
| `xrustcore-runtime` | Управляемый конфигурацией TCP/UDP runtime, inbound/outbound, reload; XRC v1 transport guards и mux pool. |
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

## Расширения XRustCore v1 и Chimera zero-copy

Публичный wire-контракт, допустимые транспорты и правила совместимости
описаны в [`XRUSTCORE_V1.md`](XRUSTCORE_V1.md).

Версионируемый capability-маркер XRustCore v1 кодируется в неизвестном
protobuf-поле `50001` VLESS `Addons` (тег `8a b5 18`, length-delimited):

- `crates/xrustcore-proxy/src/vless/capabilities.rs` — канонический конверт
  `XRC!`, major `1`, OFFER/ACCEPT, `offer_id`, `caps:u32be` и строгие TLV,
  а также ограниченный сканер верхнеуровневых protobuf-полей (без поиска
  magic по буферу и без выделения памяти по длинам).
- `encoding.rs` — `encode_*_with_extension`/`decode_*_with_extension`;
  старые функции и legacy-байты сохранены без изменений.
- `client.rs`, `mux.rs` — OFFER только для Mux-носителя при включённом
  `VlessClientConfig::xrc_v1`; ACCEPT проверяется по `offer_id` и подмножеству
  параметров; `MUX_LIMIT` уменьшает `StreamLimit` носителя до первого кадра.
- `server.rs` — сервер принимает OFFER только после штатной аутентификации,
  проверки Flow/команды и только для Mux; отвечает ACCEPT или `00 00`.
- `crates/xrustcore-mux` — `StreamLimit`/`MuxClient::new_with_limit` и
  уведомление о освобождении потока для пула.
- `crates/xrustcore-runtime/src/xrc.rs` — единый transport guard. Разрешены:
  `raw` + TLS/REALITY/VLESS Encryption без custom RAW header/proxy-protocol и
  `chimera` + outer TLS (stream-one/Route12/route12d, включая TLS 1.2/1.3);
  FinalMask только `filter` или `fragment` строго `tlshello` (`0..=1`).
  XHTTP, plaintext Chimera, Vision, reverse/fallback и преобразующие маски
  остаются legacy. `config.rs` включает `xrc_v1` только при реально
  настроенном Mux pool; `inbound.rs` вычисляет guard на каждое соединение;
  `mux_pool.rs` учитывает `client.max_streams()` при допуске.
- В Chimera TLS маркер размещается в VLESS-заголовке внутри существующего H2
  POST body и не изменяет HTTP-заголовки, HPACK, SETTINGS, ClientHello и
  маршрутизацию Route12/route12d. Маркер изменяет длину первого DATA/TLS-record;
  это ограничение принято для Chimera TLS. Совместимость подтверждена с TLS 1.2,
  Route12/route12d и Go Xray/Hray.
- Go-совместимость проверяется отдельным `tools/xrcprobe` и векторами
  `tests/testdata/xrc_v1_vectors.json`: Go-декодеры принимают поле `50001`,
  не меняя Flow/Seed/команду/адрес и сохраняя тело. `Flow`/`Seed` в response
  Rust по-прежнему отклоняет.

Chimera zero-copy/буферные оптимизации не меняют протокол:

- `chimera/h2/wire.rs` — `stage_frames`: целые H2-кадры разбираются прямо из
  входного среза; раздельные header/payload DATA собираются в прежний `send`
  без промежуточного `written`; полностью прочитанный `deliver` заменяется на
  `Bytes::new()` до следующего reserve; порядок кадров, границы write/flush и
  обработка служебных кадров сохранены (проверяется golden-тестами).
- `chimera/connection.rs` — `Pending::{First,Combined}`: первый частичный
  DATA-блок остаётся owned до coalescing/таймера/EOF; размеры `16375`/`4096`,
  задержка `1 ms`, ACK при dequeue и backpressure не изменены.
- Dev-only бенчмарки: `chimera/tests/relay/bench.rs` (TLS paired
  burst/bulk/lane) и `runtime/tests/vless/chimera_bench.rs` (SOCKS→VLESS→
  Chimera→echo, TTFB/throughput/RSS/CPU). Методика и ограничения описаны в
  `COMPATIBILITY.md` и `crates/xrustcore-bench/README.md`.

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

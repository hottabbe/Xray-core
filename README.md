# XRustCore

[![XRustCore CI](https://github.com/hottabbe/Xray-core/actions/workflows/rust.yml/badge.svg?branch=rust)](https://github.com/hottabbe/Xray-core/actions/workflows/rust.yml)
[![Rust MSRV 1.100+](https://img.shields.io/badge/rust-1.100%2B-orange?logo=rust)](rust/Cargo.toml)
[![License: MPL 2.0](https://img.shields.io/badge/license-MPL--2.0-blue.svg)](LICENSE)

**XRustCore** — независимая реализация ядра [Xray-core](https://github.com/XTLS/Xray-core)
с расширениями **Hray** на Rust. Проект нацелен на функциональную и сетевую
совместимость с Xray+Hray 26.12.22: конфиги, CLI, gRPC API, wire-протоколы и
соединения Go↔Rust в обе стороны. Основное внимание уделяется стабильности,
низкому потреблению CPU/RAM и быстрому запуску на мобильных и встраиваемых
устройствах.

> [!NOTE]
> Активная ветка репозитория — **`rust`** (она же ветка по умолчанию).
> Исходники Rust находятся в каталоге [`rust/`](rust/).
>
> Go-код в корне репозитория — это эталонное дерево Xray+Hray: из него берутся
> `.proto`-схемы, Go-оракул и фикстуры совместимости. Для сборки Rust-ядра
> Go и `protoc` не требуются.

## Возможности

- **Прокси-протоколы:** VLESS (Vision, Encryption, Reverse, XUDP), VMess,
  Trojan, Shadowsocks AEAD/SS2022, HTTP, SOCKS, Freedom, WireGuard, Hysteria 2,
  MASQUE/WARP, loopback.
- **Транспорты:** RAW/TCP, mKCP, WebSocket, HTTPUpgrade, gRPC, XHTTP
  (HTTP/1.1, H2, H3, split upload/download, browser dialer), Chimera/Route12,
  TLS 1.3, REALITY, ECH, браузерные TLS-профили uTLS, FinalMask.
- **Расширения XRustCore v1:** версионируемый capability-маркер в VLESS Addons
  (OFFER/ACCEPT, `MUX_LIMIT`), безопасный fallback для Go/Hray и локальные
  zero-copy оптимизации Chimera без изменения wire-формата.
- **DNS:** UDP/TCP/DoT/DoH/DoQ, ECH DoH, XDNS, FakeDNS, hosts, DNS outbound,
  geosite/geoip-маршрутизация, Lua-хуки.
- **Маршрутизация и сеть:** GeoIP/GeoSite и атрибуты, балансировщики,
  sniffing, TPROXY/original destination, TUN, firewall, observatory,
  статистика и метрики.
- **Управление:** `run`, `run -test`, `run -dump`, `convert`, `api`,
  `tls ping`, `tls ech`; gRPC management API; JSON/JSONC, YAML, TOML и
  protobuf-конфиги.
- **Android/libXray:** API v3 (C/JNI), сборка AAR для `arm64-v8a`,
  `armeabi-v7a`, `x86`, `x86_64`, `minSdk 21`, выравнивание ELF-сегментов под
  16 KiB страницы.
- **Мобильная оптимизация:** компактные матчеры, потоковая обработка
  геоданных, переиспользование индексов, минимизация аллокаций и RSS.

## Ветки и структура репозитория

| Ветка | Назначение |
|---|---|
| `rust` *(по умолчанию)* | Активная разработка XRustCore: Rust-workspace в `rust/`, скрипты, тесты и эталонное Go-дерево. |
| `main` | Эталонная Go-ветка Xray+Hray без Rust-ядра; используется как база для `.proto`, оракула и сравнения совместимости. |
| upstream | Оригинальный репозиторий [XTLS/Xray-core](https://github.com/XTLS/Xray-core). |

```text
.
├── rust/                         # Rust workspace XRustCore (26 crates)
│   ├── crates/                   # протоколы, транспорт, TLS/REALITY, DNS, runtime, CLI, libXray
│   ├── vendor/                   # локальные vendor-патчи зависимостей
│   ├── README.md                 # установка, сборка, упаковка, проверки
│   ├── ARCHITECTURE.md           # архитектура и карта крейтов
│   └── COMPATIBILITY.md          # матрица совместимости с Xray+Hray
├── tools/oracle/                 # Go-оракул конфигов и wire-векторов
├── testdata/                     # golden-конфиги, wire-фикстуры и тестовые geodata
├── scripts/                      # сборка AAR/JNI, packaging, бенчмарки, diff-compat
├── .github/workflows/rust.yml    # CI XRustCore
├── app/ common/ core/ infra/ ... # эталонное Go-дерево Xray+Hray и .proto-схемы
└── LICENSE                       # MPL-2.0
```

## Быстрый старт

Нужны полный checkout репозитория, Rust (CI использует 1.101.0, MSRV —
1.100.0) и системный C-компилятор/линкер. Go и `protoc` не требуются.

```sh
git clone --branch rust https://github.com/hottabbe/Xray-core.git
cd Xray-core

# Сборка release CLI
(cd rust && cargo build --locked --release -p xrustcore-cli --bin xrustcore)
rust/target/release/xrustcore version

# Проверка конфигурации и запуск
rust/target/release/xrustcore run -test -config /path/to/config.json
rust/target/release/xrustcore run -config /path/to/config.json
```

Если в конфигурации используются GeoIP/GeoSite, укажите каталог с
`geoip.dat` и `geosite.dat` через `XRAY_LOCATION_ASSET`. Архив релиза не
включает geodata и файлы сервисов. Подробности о совместимости и особых
случаях — в [`rust/README.md`](rust/README.md) и
[`rust/COMPATIBILITY.md`](rust/COMPATIBILITY.md).

### Упаковка релиза

```sh
scripts/package-release.sh x86_64-unknown-linux-gnu /tmp/xrustcore-gnu
scripts/package-release.sh x86_64-unknown-linux-musl /tmp/xrustcore-musl
```

Скрипт создаёт архив с `xrustcore`, `LICENSE`, `README`, `BUILD-INFO.txt`,
`THIRD_PARTY_NOTICES` и лицензиями зависимостей. Требуются Python 3, Git,
`readelf` и GNU coreutils/tar.

### Android libXray (AAR)

Нужны Android NDK, JDK (`javac`/`jar`), Python 3 и установленные Rust-таргеты
для Android. По умолчанию собираются все четыре ABI:

```sh
export ANDROID_NDK_HOME=/path/to/android-ndk
LIBXRAY_ANDROID_API=21 scripts/build-libxray-android.sh /tmp/libXray.aar

# Host JNI smoke-тест (Java API v3, callbacks, SOCKS)
scripts/test-libxray-jni.sh
```

Подробнее о сборке, переменных окружения и ограничениях платформы см.
[`scripts/build-libxray-android.sh`](scripts/build-libxray-android.sh) и
[`rust/ARCHITECTURE.md`](rust/ARCHITECTURE.md).

## Проверки и совместимость

```sh
cd rust
cargo fmt --all --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo test --locked --workspace --all-targets
cargo +1.100.0 check --locked --workspace --all-targets --all-features
cargo audit --file Cargo.lock
```

Go-оракул и сравнение с эталонным Xray+Hray:

```sh
scripts/gen-golden.sh
go -C tools/oracle test ./...
scripts/diff-compat.sh /path/to/xray-hray rust/target/release/xrustcore
```

Проверки покрывают 137 конфигурационных сценариев (`run -test` и `run -dump`),
39 детерминированных wire-векторов, golden-файлы и межъязыковые сценарии
Go↔Rust. Точный перечень поддерживаемых возможностей и известных границ
задокументирован в [`rust/COMPATIBILITY.md`](rust/COMPATIBILITY.md).

## Сборки и CI

- [XRustCore CI](https://github.com/hottabbe/Xray-core/actions/workflows/rust.yml):
  форматирование, strict Clippy, MSRV 1.100.0, `cargo-audit`, тесты workspace,
  сборка Linux-пакетов и Go-оракул.
- [Успешная сборка `dd09e64a` (XRustCore 0.2.0) с `oracle=true`](https://github.com/hottabbe/Xray-core/actions/runs/53237747537):
  в артефактах запуска лежат `xrustcore-x86_64-unknown-linux-gnu` и
  `xrustcore-x86_64-unknown-linux-musl` (внутри `tar.gz` и `SHA256SUMS`).
- В этом запуске Go-оракул прошёл **137/137** конфигов и **39/39**
  wire-векторов, `diff-compat` — **137/137**, а workspace-тесты, MSRV,
  аудит зависимостей и упаковка — успешно.
- Android libXray AAR собирается скриптом
  [`scripts/build-libxray-android.sh`](scripts/build-libxray-android.sh);
  инструкция и проверка JNI — в [разделе Android libXray](#android-libxray-aar).

## Документация

| Документ | Содержание |
|---|---|
| [`rust/README.md`](rust/README.md) | Установка, миграция, сборка, упаковка и проверки |
| [`rust/ARCHITECTURE.md`](rust/ARCHITECTURE.md) | Архитектура, карта крейтов и принципы совместимости |
| [`rust/XRUSTCORE_V1.md`](rust/XRUSTCORE_V1.md) | Публичная спецификация расширений XRustCore v1, wire-формат и transport guards |
| [`rust/COMPATIBILITY.md`](rust/COMPATIBILITY.md) | Матрица совместимости с Xray+Hray и пограничные случаи |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) | Правила внесения изменений и обязательные проверки |
| [`SECURITY.md`](SECURITY.md) | Сообщение об уязвимостях |
| [`tools/oracle/README.md`](tools/oracle/README.md) | Go-оракул, golden-файлы и wire-векторы |
| [`testdata/configs/README.md`](testdata/configs/README.md) | Корпус совместимости конфигов |

## Лицензия и благодарности

XRustCore распространяется под лицензией **MPL-2.0** (см. [`LICENSE`](LICENSE)).
Проект основан на идеях и схемах Xray-core/Hray; исходный Go-код и протоколы
принадлежат их авторам. Лицензии зависимостей и сторонних компонентов
приведены в `rust/LICENSE-Crates`, `rust/LICENSE-Go` и генерируемых
`THIRD_PARTY_NOTICES`.

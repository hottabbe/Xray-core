# XRustCore

XRustCore — реализация ядра Xray с расширениями Hray на Rust. Версия CLI:
`xrustcore version`. Для исходного кода XRustCore и его лицензии MPL-2.0
см. [репозиторий XRustCore](https://github.com/hottabbe/Xray-core) и файл
`LICENSE`. У собранного архива точная ревизия указана в `BUILD-INFO.txt`.

Обзор проекта и структура репозитория — в [корневом README](../README.md),
архитектура и карта крейтов — в [ARCHITECTURE.md](ARCHITECTURE.md),
спецификация расширений — в [XRUSTCORE_V1.md](XRUSTCORE_V1.md), матрица
совместимости — в [COMPATIBILITY.md](COMPATIBILITY.md).

## Установка и миграция

Выберите архив для своей архитектуры: `linux-gnu` требует совместимой
glibc; `linux-musl` — статически слинкованный ELF. На старых дистрибутивах
используйте musl, если системная glibc не удовлетворяет требованиям
`linux-gnu`. Для TLS, использующего системное хранилище, установите системный
пакет корневых сертификатов. Проверьте и распакуйте архив из каталога, где
лежат он и его `SHA256SUMS`:

```sh
sha256sum --check SHA256SUMS
tar -xzf xrustcore-0.2.0-x86_64-unknown-linux-musl.tar.gz
cd xrustcore-0.2.0-x86_64-unknown-linux-musl
./xrustcore version
./xrustcore --help
./xrustcore run -test -config /etc/xray/config.json
./xrustcore run -config /etc/xray/config.json
```

Для запуска через systemd или панель укажите путь к `xrustcore` в настройках
сервиса. Если интеграция требует имя `xray`, можно создать локальный
симлинк рядом с `xrustcore` (`ln -s xrustcore xray`) в отдельном каталоге,
проверив команды этой интеграции. Архив использует имя `xrustcore`.

Поддерживаются конфиги Xray JSON/JSONC, YAML, TOML и protobuf; начните с
`run -test` на существующем конфиге, затем проверьте реальный трафик и команды
управления на отдельном экземпляре. `run -dump` выводит объединённый
текстовый конфиг и может включать учётные данные. Если используются
GeoIP/GeoSite, передайте свой каталог с `geoip.dat` и `geosite.dat` через
`XRAY_LOCATION_ASSET`. Архив не включает geodata, настройки сервиса или
драйверы. Проверка конфигурации не удостоверяет паритет runtime, поддержку
всех сочетаний transport/security или совместимость с конкретной панелью.
Мобильный API libXray и выпуск артефактов для ОС кроме Linux пока не входят
в эту упаковку. Для Linux TUN требуются `/dev/net/tun` и соответствующие
права на сетевые операции.

Без аргументов выполняется `run`. При `run -test` ядро создаёт обработчики,
проверяет ограничения `version.min/max`, открывает и закрывает файлы журналов,
но не запускает слушатели и TUN. `run -dump` выполняется до инициализации ядра.

В `dns.servers` DoQ выбирается схемой `quic+local://`. Схемы `quic://`,
`tls://` и `tls+local://`, как в Go, трактуются как обычный UDP с исходной
строкой URI в качестве имени адресата. DoT и `quic://` как DoQ доступны
в низкоуровневом Rust API `xrustcore_dns::NameServer::parse`.

Для ECH DNS просроченная запись используется до четырёх часов после TTL,
пока обновляется в фоне. DNS DoH, ECH DoH и XDNS автоматически
распаковывают gzip в пределах лимитов ответов и применяют браузерный
HTTP/2 профиль, включая SETTINGS и порядок заголовков. Для проверенных
комбинаций, оставшихся отличий от Go и платформенных ограничений см.
[матрицу совместимости](COMPATIBILITY.md).

`streamSettings.finalmask.quicParams.debug: true` включает для экземпляра
`HYSTERIA_BBR_DEBUG` и `HYSTERIA_BRUTAL_DEBUG`. В Go при сборке выставляются
обе переменные процесса; `false` их не сбрасывает, в protobuf они не входят.
XRustCore сохраняет флаги в окружении экземпляра. При работе контроллеров
в stdout выводятся профиль и смена фаз BBR, размер датаграммы и статистика
ACK Brutal (не чаще раза в две секунды). Формат диагностик отличается от Go.

Для Windows TUN запустите ядро с правами администратора. Поместите
`wintun.dll` нужной архитектуры рядом с исполняемым файлом или в System32
либо укажите абсолютный путь в `XRAY_WINTUN_DLL`. Windows использует
`gateway` как адреса интерфейса и `dns` как явный список DNS-серверов;
`autoSystemDnsToGateway` здесь не применяется. При наличии
`autoSystemRoutingTable` по умолчанию выбирается `autoOutboundsInterface:
"auto"`. Можно указать имя сетевого подключения, например `Ethernet 2`.

`autoSystemWfpBlockLeak` требует маршрутов, а правила для системного DNS
требуют и `dns`. Например, `["dns", "misconfigtun"]` ограничивает DNS и
трафик семейств IP без маршрутов в TUN. Если WFP не примет правила, запуск
завершится ошибкой и настройки TUN будут удалены. Фильтры существуют только
пока открыта динамическая сессия WFP. При повторном использовании Wintun
с тем же именем ядро управляет его адресами, маршрутами и DNS и очищает их
при остановке; используйте выделенный адаптер.

## Расширения XRustCore v1 и Chimera

Полная спецификация wire-формата, guards и правил совместимости —
[`XRUSTCORE_V1.md`](XRUSTCORE_V1.md).

XRustCore v1 — версионируемый набор расширений, кодируемый в неизвестном
protobuf-поле `50001` сообщения VLESS `Addons` (конверт `XRC!`, major 1,
OFFER/ACCEPT, случайный `offer_id`, TLV). Go Xray/Hray игнорирует поле в
запросе и ответе; Rust принимает только валидный ACCEPT, совпадающий с
исходным OFFER, и отклоняет явные `Flow`/`Seed` в response. Legacy-заголовки
и поведение при отсутствии маркера не изменены. В v1 реализован бит
`MUX_LIMIT`: сервер возвращает допустимый предел потоков для носителя, клиент
применяет его к `MuxClient` и `MuxPool`. Остальные биты (`XUDP_LIMIT`,
`IDLE_HINT_S`, `TX_DEBT_KIB`) определены в codec и не рекламируются.

Маркер передаётся только при наличии настроенного forward Mux pool и только
на разрешённом защищённом пути:

- `raw` TCP с outer TLS/REALITY или VLESS Encryption, без custom RAW
  header/proxy-protocol;
- `chimera` с outer TLS (`stream-one`, включая TLS 1.2/1.3 и
  Route12/route12d), без Vision/reverse/fallback;
- FinalMask только `filter` или `fragment` строго `tlshello` (`packets 0..=1`);
- XHTTP, plaintext Chimera, Vision, reverse/fallback и преобразующие маски
  используют legacy wire.

В Chimera TLS маркер размещается в VLESS-заголовке внутри существующего HTTP/2
POST body; HTTP-заголовки, HPACK, SETTINGS, ClientHello и маршрутизация
Route12/route12d не изменяются. Маркер увеличивает длину первого DATA/TLS-record
на десятки байт; это ограничение принято для Chimera TLS. Совместимость с
TLS 1.2, Route12/route12d и Go Xray/Hray подтверждена тестами.

Chimera также содержит локальные zero-copy/буферные оптимизации без изменения
wire-формата: разбор готовых H2-кадров без промежуточного `written`, явное
освобождение прочитанного `deliver` и сохранение первого частичного DATA-блока
до coalescing/таймера. В парном локальном бенчмарке bulk-скорость увеличилась
на 6,1% (медиана), CPU снизился на 7,0%; выигрыш TTFB не подтверждён.
Параметры и команды запуска приведены в
[`crates/xrustcore-bench/README.md`](crates/xrustcore-bench/README.md).

## Сборка и упаковка

Для сборки нужен полный checkout (включая `.proto` из Go-дерева), Rust
через rustup и системный C-компилятор/линкер. Go и `protoc` для сборки
XRustCore не требуются. `rust/rust-toolchain.toml` выбирает stable;
CI собирает с Rust 1.101.0 и отдельно проверяет MSRV 1.100.0.

Из корня репозитория:

```sh
(cd rust && cargo build --locked --release -p xrustcore-cli --bin xrustcore)
rust/target/release/xrustcore version

# Скрипту упаковки нужны Python 3, Git, readelf (binutils) и GNU coreutils/tar.
# Каждый вызов создаёт новый каталог с архивом и SHA256SUMS.
scripts/package-release.sh x86_64-unknown-linux-gnu /tmp/xrustcore-gnu

# Для musl на Debian/Ubuntu: sudo apt-get install musl-tools
(cd rust && rustup target add x86_64-unknown-linux-musl)
scripts/package-release.sh x86_64-unknown-linux-musl /tmp/xrustcore-musl
```

Для нативного ARM64 используйте `aarch64` вместо `x86_64`; ARM64 пока
не входит в CI-матрицу. Для сборки ARM64 на x86_64 установите Rust target,
ARM64 C-компилятор/линкер и sysroot соответствующей libc, например:

```sh
(cd rust && rustup target add aarch64-unknown-linux-gnu)
CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc \
  CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc \
  scripts/package-release.sh aarch64-unknown-linux-gnu /tmp/xrustcore-arm64
```

Для ARM64 musl замените `gnu`/`GNU` на `musl`/`MUSL` и укажите
ARM64 musl-компилятор для обеих переменных (`aarch64-linux-musl-gcc`
в типичном кросс-тулчейне). Для проверки запуска используйте ARM64
машину или эмулятор с соответствующей libc.

В архиве находятся `xrustcore`, `LICENSE`, этот README, `BUILD-INFO.txt`,
`THIRD_PARTY_NOTICES` и доступные лицензионные тексты зависимостей/тулчейна
в `licenses/`. Список пакетов строится по фактической release-сборке CLI,
включая proc macros и build-зависимости. При распространении предоставьте
доступ к точным исходникам сборки, включая локально изменённые зависимости,
и проверьте требования нативных компонентов. Go-бинарник и `xnet/` в архив
не входят; для таблиц из Go `math/rand` в VMess и Sudoku приложена лицензия
BSD-3-Clause (`licenses/LICENSE-Go`).

## Android libXray (AAR)

Android-библиотека libXray API v3 собирается отдельно от Linux-архива.
Нужны Android NDK, JDK (`javac`/`jar`), Python 3 и Rust-таргеты для выбранных
ABI (`arm64-v8a`, `armeabi-v7a`, `x86`, `x86_64`). По умолчанию собираются все
четыре ABI с `minSdk 21` и выравниванием ELF-сегментов под 16 KiB страницы:

```sh
export ANDROID_NDK_HOME=/path/to/android-ndk
LIBXRAY_ANDROID_API=21 scripts/build-libxray-android.sh /tmp/libXray.aar

# Host JNI smoke-тест (Java API v3, callbacks, SOCKS)
scripts/test-libxray-jni.sh
```

AAR не содержит Go runtime: только Java-классы API и
`jni/<abi>/libxrustcore_libxray.so`. Проверка на реальных Android-устройствах
и `VpnService` требует отдельного тестирования на целевом окружении.

## Проверки

```sh
cd rust
cargo fmt --all --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo test --locked -p xrustcore-cli
cargo +1.100.0 check --locked --workspace --all-targets --all-features
cargo audit --file Cargo.lock  # cargo-audit и актуальная база RustSec
```

В [XRustCore CI](../.github/workflows/rust.yml) также запускаются тесты
workspace и формируются Linux-архивы с проверкой SHA-256 и запуском CLI из
архива. Ручной запуск с `oracle: true` собирает Go Xray+Hray из того же
checkout, сверяет golden-файлы и сравнивает release CLI с Go на корпусе
`run -test` и `run -dump`. См. [Go-оракул](../tools/oracle/README.md) для
локального воспроизведения. Артефакты CI доступны для скачивания из
успешного запуска workflow; публикация GitHub Release не автоматизирована.

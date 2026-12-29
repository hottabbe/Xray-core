# XRustCore — Rust workspace

На этапе M0 собираются шесть библиотек и бинарник `xrustcore`. CLI показывает
версию Rust-ядра. Загрузка конфигураций, запуск ядра и протоколы — следующие
этапы [плана](../AGENTS/RUST_REWRITE_PLAN.md).

## Сборка и запуск

Нужны Rust через `rustup` и системный линкер. Из корня репозитория:

```sh
cd rust
cargo build --locked --release --workspace
./target/release/xrustcore --version
./target/release/xrustcore version
```

Обе команды выводят `XRustCore 0.1.0`. Во время разработки можно запускать
`cargo run -p xrustcore-cli -- version`. `rust-toolchain.toml` выбирает stable
с `rustfmt` и `clippy`; минимальная версия Rust/Cargo — 1.100 (Edition 2024,
настройка проверок манифеста Cargo). Лицензия — [MPL-2.0](../LICENSE).

## Проверки

Все команды ниже выполняются в `rust/`. Для теста `xrustcore-proto` нужен файл
`../core/configpb/config.proto` из этого репозитория. Go и `protoc` для M0
не требуются.

```sh
cargo fmt --all --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo test --locked --workspace --all-targets
cargo test --locked -p xrustcore-net

# Один раз установите cargo-audit. Для обновления базы RustSec нужна сеть.
cargo install cargo-audit --locked
cargo audit
```

Дополнительные проверки [CI](../.github/workflows/rust.yml) на Linux x86_64:

```sh
rustup target add x86_64-unknown-linux-musl
cargo build --locked --release --workspace --target x86_64-unknown-linux-musl
rustup toolchain install 1.100.0 --profile minimal
cargo +1.100.0 check --locked --workspace --all-targets --all-features
```

## Границы крейтов

| Каталог в `crates/` | Что есть в M0 |
|---|---|
| `xrustcore-proto` | Имя корневого protobuf-сообщения; место для генерации prost |
| `xrustcore-buf` | Размер обычного буфера и расчёт количества буферов |
| `xrustcore-net` | Проверяемое преобразование числа в `Port` |
| `xrustcore-session` | Ненулевой `SessionId` |
| `xrustcore-config` | Выбор `ConfigFormat` по расширению |
| `xrustcore-core` | Версия ядра из метаданных Cargo |
| `xrustcore-cli` | Бинарник `xrustcore` и проверки вывода и кодов возврата |

Пакеты наследуют настройки и линты из `Cargo.toml`. Для подключения общей
зависимости добавьте `имя.workspace = true` в `[dependencies]` нужного пакета,
включите только необходимые features и закоммитьте обновлённый `Cargo.lock`.
Зарезервированные версии M1 пока не входят в граф сборки.
См. [ADR D-0005–D-0007](../AGENTS/DECISIONS.md) и
[архитектуру](../AGENTS/RUST_DESIGN.md).

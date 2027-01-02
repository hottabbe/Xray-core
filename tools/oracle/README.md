# Go-оракул XRustCore

Модуль `tools/oracle` запускает Go-бинарник Xray+Hray для проверки CLI и
использует Go-пакеты из того же worktree для генерации wire-векторов. Оба
`replace` в `go.mod` обязательны: Xray берётся из корня репозитория, а
`golang.org/x/net` — из локальной копии с Hray-патчами.

## Запуск

Из корня worktree, с Go 1.27:

```sh
scripts/gen-golden.sh
XRAY_BIN=/path/to/go-xray scripts/gen-golden.sh
scripts/diff-compat.sh /path/to/go-xray /path/to/xrustcore
```

Генерация использует `XRAY_BIN`, затем `/root/tmp/xray-hray`, либо собирает
`./main` текущего worktree во временный файл. Скрипты по умолчанию используют
`TMPDIR=/root/tmp` и `GOTMPDIR=$TMPDIR/go`; в другом окружении задайте доступные
для записи каталоги. Для wire-векторов и CLI используйте один и тот же снимок
Go-исходников.

Прямой запуск из `tools/oracle`:

```sh
export TMPDIR=/root/tmp GOTMPDIR=/root/tmp/go
go test ./...
go run ./cmd/xray-oracle verify -xray /path/to/go-xray
```

Без `-xray` команды `generate` и `verify` ищут `XRAY_BIN`,
`/root/tmp/xray-hray`, `/root/tmp/xray-oracle`, затем `xray` в `PATH`.
Опция `-root DIR` переопределяет автоматический поиск корня worktree.
Коды собранного CLI: `0` — успех, `1` — несовпадение, `2` — неверный вызов
или ошибка запуска/чтения/генерации. `go run` и скрипты, запускающие его,
передают успешность, но сам `go run` сводит ненулевые коды дочернего
процесса к `1`. Для программной обработки точных кодов соберите CLI через
`go build ./cmd/xray-oracle` с `-o` на путь вне worktree.

## Конфиги

[`testdata/configs/manifest.json`](../../testdata/configs/manifest.json)
содержит ожидаемый `run -test` (`pass`/`fail`). Сценарии вызывают
`run -test -config <file>` и `run -dump -config <file>` из корня worktree
с автоопределением формата. Перед запуском очищаются внешние `xray.*` /
`XRAY_*`, `GODEBUG` и `GOTRACEBACK`, задаются `LC_ALL=C`, `TZ=UTC` и
`XRAY_LOCATION_ASSET` с путём к фикстурам. Каждый процесс ограничен десятью
секундами.

В `testdata/golden/configs/run.json` сохраняются отдельные exit code, stdout
и stderr для двух вызовов. У успешного `-dump` stdout хранится объектом
`merged_json`: ключи объектов сортируются, порядок массивов и числовые
литералы сохраняются. `-dump` отражает слияние разобранного конфига и может
пройти при ошибке сборки `-test`. В текстовом выводе убираются Go-баннер
версии, отметки времени, абсолютный префикс worktree и несколько
конкретных асинхронных сообщений, которые Go успевает вывести не всегда:
`Reading config`, выбор TCP/IP стека WireGuard, предупреждения об устаревании
WS/HTTPUpgrade/gRPC/VMess/Trojan/Shadowsocks. Для HTTPUpgrade исключена
только точная строка о переходе на XHTTP. Остальные строки, включая
цепочки ошибок, позиции в файле и разделение stdout/stderr, сравниваются
как есть.

`diff-compat.sh` запускает `run -test -c <file>` **и** `run -dump -c <file>`
у обоих бинарников для каждой записи манифеста, включая ожидаемые отказы.
Сравнение идёт с живым эталоном, независимо от файлов golden. Используется
та же нормализация, что и при `verify`. Некорректный JSON успешного `-dump`
кандидата считается расхождением; ошибки обоих режимов одного конфига
считаются за один несовпавший сценарий. Исполняемая заглушка без реализации
CLI отображается как расхождение, в том числе если она возвращает `0` с
пустым выводом.
Если процесс не запускается, выводится `unsupported`.

В [корпусе](../../testdata/configs/README.md) 137 сценариев: 74 pass,
63 fail, из них 53 с успешным `-dump`. Сканирования каталога нет. Чтобы
добавить конфиг, положите его в корпус, прогоните Go-эталон и добавьте в
манифест относительный `file`, `format`, полученный `expected` и краткие
`notes`. Затем выполните генерацию и проверьте diff golden.

## Wire-векторы

`testdata/golden/wire/vectors.json` — 39 векторов с полями `name`, `input`,
`hex` и опциональным `output`. `hex` — байты в порядке передачи либо результат
преобразования (UUID/base64). Для добавления вектора используйте
фиксированный вход и Go API в `cmd/xray-oracle/wire.go`; проверьте, что две
последовательные генерации дают одинаковые файлы.

* Адреса: `common/net` и `common/protocol` для SOCKS; экспортированный
  `common/xudp.AddrParser` использует тот же port-first формат, что закрытые
  парсеры VLESS и VMess. VLESS дополнительно проверен полными заголовками.
* VLESS: заголовки TCP/UDP/Mux/Reverse, включая Vision addons в TCP, Mux
  и Reverse, ответ без addons и два UDP-пакета с префиксами длины.
* Vision: `proxy.XtlsPadding` для двух последовательностей Continue → End
  и Continue → Direct. `testseed` задаёт два диапазона `[0,1)`; первый
  блок передаёт UUID и 16 байт padding, следующий — только заголовок и данные.
* Hysteria v2: `UDPMessage.Serialize` и `ParseUDPMessage`, IPv6, переход
  QUIC varint на два байта при длине адреса 64 и последний фрагмент.
  Session ID на уровне proxy нулевой, его заполняет транспорт. Rust проверяет
  VLESS, Vision и Hysteria в `cargo test -p xrustcore-proxy --test golden`.
* `mux.cool`: метаданные New, Keep, End, End с Error и KeepAlive;
  XUDP New/Keep — полные кадры с данными, фиксированным GlobalID для New и
  отдельными случаями Keep с адресом и без него.
* UUID: канонический, компактный и детерминированная генерация v5 из строк;
  base64: префиксный формат Xray и декодирование с префиксом или без него.
* VMess: последовательности обычных и SHAKE-masked заголовков длины чанков.

Проверка всех групп на Rust из `rust/`:

```sh
cargo test --locked -p xrustcore-net -p xrustcore-util -p xrustcore-mux \
  -p xrustcore-proxy --test address --test golden --test vmess_codec -- \
  match_go_oracle match_go_wire_vectors
```

Отложены случайный UUID v4, полный VMess AEAD-заголовок и пакеты SS/SS2022:
обычные writer API сами выбирают случайные параметры (VMess также
использует часы), а этот модуль не подменяет RNG или часы ядра. Не входят
в данный прогон сетевой интероп, TLS/Chimera handshake, `convert`, сравнение
runtime protobuf и фактический запуск приложений.

## XRustCore v1 marker probe

`go test ./tools/xrcprobe` — отдельный Go-harness (не входит в счёт
137 конфигов / 39 wire-векторов), который вызывает настоящие
`proxy/vless/encoding` декодеры Xray/Hray на заголовках с неизвестным
protobuf-полем `50001`. Фикстуры `tests/testdata/xrc_v1_vectors.json`
содержат legacy request/response, OFFER/ACCEPT (`MUX_LIMIT`, все четыре
бита, частичный ACCEPT 0x09), unknown-only response, Flow/Seed+ACCEPT и
ожидаемые тела; Rust-тесты сверяют те же байты. Harness проверяет, что Go
игнорирует неизвестное поле без изменения команды/адреса/Flow/Seed, а
невалидный protobuf отклоняет. Строгая проверка отсутствия
`Flow`/`Seed` в response — обязанность Rust-клиента.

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
WS/gRPC/VMess/Trojan/Shadowsocks. Остальные строки, включая цепочки ошибок,
позиции в файле и разделение stdout/stderr, сравниваются как есть.

`diff-compat.sh` использует `run -test -c <file>` и ту же нормализацию
для обоих бинарников. Исполняемая заглушка без реализации CLI отображается
как расхождение, в том числе если она возвращает `0` с пустым выводом.
Если процесс не запускается, выводится `unsupported`.

Чтобы добавить конфиг, положите его в корпус, прогоните Go-эталон и
добавьте в манифест относительный `file`, `format`, полученный `expected` и
краткие `notes`. Затем выполните генерацию и проверьте diff golden.

## Wire-векторы

`testdata/golden/wire/vectors.json` — массив объектов `name`, `input`, `hex`
и опционального `output`. `hex` — байты в порядке передачи либо результат
преобразования (UUID/base64). Для добавления вектора используйте
фиксированный вход и Go API в `cmd/xray-oracle/wire.go`; проверьте, что две
последовательные генерации дают одинаковые файлы.

* Адреса: `common/net` и `common/protocol` для SOCKS; экспортированный
  `common/xudp.AddrParser` использует тот же port-first формат, что закрытые
  парсеры VLESS и VMess. VLESS дополнительно проверен полными заголовками.
* VLESS: заголовки TCP/UDP/Mux, включая Vision addons в TCP, ответ без addons
  и два UDP-пакета с префиксами длины.
* `mux.cool`: метаданные New, Keep, End, End с Error и KeepAlive;
  XUDP New/Keep — полные кадры с данными, фиксированным GlobalID для New и
  отдельными случаями Keep с адресом и без него.
* UUID: канонический, компактный и детерминированная генерация v5 из строк;
  base64: префиксный формат Xray и декодирование с префиксом или без него.
* VMess: последовательности обычных и SHAKE-masked заголовков длины чанков.

Отложены случайный UUID v4, полный VMess AEAD-заголовок и пакеты SS/SS2022:
обычные writer API сами выбирают случайные параметры (VMess также
использует часы), а этот модуль не подменяет RNG или часы ядра. Не входят
в данный прогон сетевой интероп, TLS/Chimera handshake, `convert`, сравнение
runtime protobuf и фактический запуск приложений.

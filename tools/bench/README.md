# tools/bench — M0 baseline Go-эталона

Отдельный Go-модуль (`github.com/hottabbe/xray-bench`) с микробенчмарками
Go-эталона Xray-core 26.12.22 + Hray и loopback loadgen для end-to-end smoke.
Использует локальные `replace` на корень репозитория и `xnet/`; сеть/внешние
файлы не нужны.

## Структура

- `*_bench_test.go` — микробенчмарки (`go test -bench . -benchmem`):
  JSON-конфиг (`infra/conf`/`core.LoadConfig`), `common/buf` 8/64 KiB,
  VLESS encoding/Addons/UUID/UDP framing, VMess/AEAD, `net.Pipe` copy,
  `common/geodata/strmatcher` (linear vs MPH).
- `cmd/loadgen` — маленький dependency-free loadgen: локальный TCP echo,
  SOCKS5 CONNECT (или direct), throughput/latency JSON; helper-режимы
  `freeport` и `wait`.
- `scripts/run-baseline.sh` — полный воспроизводимый прогон: размер бинаря
  (обычный и `strip` временной копии), startup/stop latency, idle RSS,
  throughput/latency smoke через SOCKS5 -> freedom, direct in-process
  baseline; сохраняет `testdata/bench/{go-baseline.txt,go-baseline.json,
  baseline-e2e.txt}`.
- `scripts/summarize.py` — агрегация сырых файлов в JSON/текст (stdlib).

## Запуск

```sh
cd /root/xrust-wt/m0-bench

# Полный baseline (микробенчмарки + e2e), вывод по умолчанию в testdata/bench
XRAY_BIN=/root/tmp/xray-hray-bench \
TMPDIR=/root/tmp GOTMPDIR=/root/tmp/go \
  bash tools/bench/scripts/run-baseline.sh

# Только микробенчмарки
cd tools/bench
TMPDIR=/root/tmp GOTMPDIR=/root/tmp/go \
  go test -run '^$' -bench . -benchmem -count=1 ./...

# Быстрый e2e-прогон в отдельный каталог, без микробенчмарков
cd /root/xrust-wt/m0-bench
OUT_DIR=/root/tmp/bench-out RUN_MICROBENCH=0 \
LIFECYCLE_REPEATS=1 THROUGHPUT_REPEATS=1 LATENCY_REPEATS=1 DIRECT_REPEATS=0 \
  bash tools/bench/scripts/run-baseline.sh
```

Если `XRAY_BIN` не задан: используется `/root/tmp/xray-hray`, а при его
отсутствии собирается `/root/tmp/xray-hray-bench` из корня worktree
(`CGO_ENABLED=0 go build -trimpath -buildvcs=false -o ... ./main`).

Все временные файлы (конфиг, логи, stripped-копия, loadgen, промежуточные
TSV/JSONL) создаются в `mktemp -d` внутри `TMPDIR` и удаляются на выходе.
Исходный бинарник не изменяется.

## Основные переменные окружения

| Переменная | По умолчанию | Назначение |
|---|---|---|
| `XRAY_BIN` | `/root/tmp/xray-hray` (иначе сборка `xray-hray-bench`) | бинарник эталона |
| `OUT_DIR` | `<repo>/testdata/bench` | каталог результатов |
| `RUN_MICROBENCH` | `1` | запускать ли `go test -bench` |
| `BENCH_COUNT` / `BENCH_TIME` | `1` / пусто | `-count` / `-benchtime` для `go test` |
| `MICRO_CPUSET` / `MICRO_GOMAXPROCS` | `0` / `1` | pin микробенчмарков |
| `XRAY_CPUSET` / `XRAY_GOMAXPROCS` | `0,1` / `2` | pin Xray |
| `LOADGEN_CPUSET` / `LOADGEN_GOMAXPROCS` | `2,3` / `2` | pin loadgen+echo |
| `LIFECYCLE_REPEATS` | `5` | повторы старт/стоп/RSS |
| `IDLE_WAIT_MS` | `1000` | ожидание перед снятием VmRSS |
| `THROUGHPUT_REPEATS` / `LATENCY_REPEATS` | `5` / `5` | повторы e2e smoke |
| `DIRECT_REPEATS` | `3` | direct in-process baseline (0 = выкл.) |
| `THROUGHPUT_BYTES` / `WARMUP_BYTES` | `67108864` / `4194304` | размеры payload |
| `LATENCY_REQUESTS` / `LATENCY_PAYLOAD` | `300` / `64` | короткие echo-запросы |
| `CONNECT_SAMPLES` | `50` | замеры TCP(+SOCKS5) connect latency |

Подробная методика, результаты и ограничения —
`AGENTS/reports/m0-bench.md`.

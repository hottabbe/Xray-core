# XRustCore ↔ Xray+Hray: функциональная совместимость

Эталон: Xray+Hray 26.12.22 (`548352a`, Go 1.27.3). Срез Rust: XRustCore
0.2.0 (включая XRustCore v1 и Chimera zero-copy).

Конфигурационный [Go-оракул](../tools/oracle/README.md) покрывает 137
сценариев (`run -test` и `run -dump`, 74 успешных Build и 63 ожидаемых
отказа) и 39 детерминированных wire-векторов. `run -test` инициализирует
обработчики без открытия слушателей. Трафик проверяется отдельно
workspace-тестами и межъязыковыми сценариями; эти проверки покрывают
конкретные комбинации и роли.

| Область | Что работает и где проверяется | Оставшиеся границы |
|---|---|---|
| Конфиги, CLI, управление | JSON/JSONC, YAML, TOML и protobuf; `run`, `convert`, `api`, `tls ping`, `tls ech`; runtime build, gRPC management и `TestRoute` с несколькими IP; observatory и burst. См. `xrustcore-cli/tests/run.rs` и `xrustcore-runtime/tests/{management,observatory}.rs`. | RAW `header.type: "http"` разбирается при `run -test`, но отклоняется при прослушивании/подключении. Корпус не является полной сверкой RPC, текстов CLI и панелей. |
| Управляющий HTTP и обычный HTTP proxy | Routing webhook, загрузка конфигов и XMC Yggdrasil используют HTTP/1.1 и HTTP/2 с переиспользованием, правилами proxy env, gzip и redirect/replay. Plain inbound HTTP повторяет Go framing/keep-alive и обработку 1xx; lone 101 заканчивается 503. Outbound templates поддерживают типизированные поля `Source`/`Target` и управляющие конструкции; общие Go↔Rust фикстуры в `proxy/http/testdata/`. | Лимит загрузки конфига 32 МиБ; отличия глобального пула, отдельных retry и URL edge cases. Template evaluator реализует Go-шаблоны для предоставляемых типов, без полной Go reflection и всех вариантов `fmt`. |
| DNS, FakeDNS, ECH discovery | Общие cold/stale DNS queries, ранняя публикация ответа обоих семейств при наличии sibling в кеше, routed DNS и FakeDNS с TLS/Vision. DoH, ECH DoH и XDNS поддерживают gzip; общий браузерный HTTP/2 для DNS/ECH/XDNS. DoQ в конфиге — `quic+local://`; оба ядра получили ответ от публичного DoQ-сервера со штатными bundled roots. См. `xrustcore-dns/tests/` и `xrustcore-runtime/tests/{dns_geo,dns_outbound,vless}.rs`. | Наборы доверенных цепочек зависят от bundle; DNS JSON не позволяет задать CA/pinning. Rust не кеширует нулевой TTL, завершает UDP receive по deadline, ограничивает pending queries; `dnsLog` — очередь best effort. ECH pooling между отдельными запросами с настроенными sockopts остаётся ограниченным. |
| VLESS, VMess, Trojan, Shadowsocks и Freedom | VLESS/Vision/Encryption/Reverse, VMess, Trojan и SS/SS2022 TCP и UDP по поддерживаемым носителям. M13 добавил отзыв активных сессий, Go policy timers для relay и SS2022 UDP, multi-destination Trojan UDP и сохранение requested UDP reply endpoint, включая XUDP и Freedom. См. `xrustcore-proxy/tests/`, `xrustcore-runtime/tests/{vless,trojan,shadowsocks,loopback}.rs`. | SS2022 TCP не принуждает RST через `SO_LINGER=0`; таймеры legacy SS UDP различаются. Freedom использует отдельные подключённые UDP-сокеты по target; точный reuse source port Go не гарантируется. VLESS `testpre` ограничивает одновременные слоты до 128, Loopback — 64 перехода. |
| TLS, REALITY, Chimera | Браузерные TLS layouts, P-521 и гибридные группы, TLS 1.3 ECH с HRR/retry/PSK-DHE, mTLS и OCSP. Hot reload сертификатов, OCSP refresh, MITM policy/cache, REALITY Target HRR и same-origin Spider. Chimera cover, TLS 1.2 resumption, Route12 и `tls13Tunnel`/`tls13-full` покрыты локальными сценариями. См. `xrustcore-{tls,transport}/tests/` и `xrustcore-runtime/tests/vless/`. | TCP ECH не допускает early data (как Go); split-mode предназначен для доверенного backend. Исторический `hello360_7_5` не имеет согласуемого ring cipher suite. Explicit TLS policy имеет приоритет над профилем. REALITY `KeyUpdate(true)` Rust → закреплённый Go peer не интероперирует; Spider ограничен десятью запросами в одном origin. Для проверенных TLS 1.3 профилей Chimera Go не предлагал PSK; ordinary ECH/key log используют общий TLS layout. При активном Route12 FinalMask `fragment` ограничивает ClientHello 16 TLS-записями (дефолтный `maxRecords` route12d), даже если `maxSplit` больше; вне Route12 значение `maxSplit` сохраняется. |
| XHTTP и browser dialer | h1/h2/h3, split upload/download, браузерные HTTP/2 SETTINGS/HPACK, `h2Params`, `stream-up` через Fetch и `stream-one` через duplex bridge. Есть wire-фикстуры Chromium/Firefox/Safari, Node probes сервируемой страницы и Go↔Rust сценарии в `xrustcore-runtime/tests/vless/xhttp/`. | Firefox/Safari сохраняют decoder cap 10 МиБ; Safari TLS write grouping и произвольная Chrome network trace не воспроизводятся. Stock Chromium Fetch half-duplex; `stream-one` требует bridge, который Go не поддерживает. Native browser redirects/cookies зависят от браузера; живой Chromium не проверялся. |
| Hysteria и H3 | TCP/UDP proxy, QUIC receive limits, client ECH, rebinding, UDPHop и асинхронные UDP-маски. File masquerade стримит, поддерживает GET/HEAD, conditional/range, index/listing; reverse cover поддерживает HTTP/2 origin, gzip, 1xx/100-continue, trailers и HTTP(S) proxy env. См. `xrustcore-transport/tests/hysteria/`. | File cover доступен на Unix, требует UTF-8 и не разрешает выход из root, escaping symlinks и special files. Reverse cover не использует SOCKS env proxy, ограничивает 1xx и имеет per-origin пул. Точный QUIC packet scheduling и полный Chrome wire fingerprint не подтверждены. |
| CONNECT-IP, MASQUE и WARP | H2/H3 CONNECT negotiation, XMUX и отмена ожидания, маршруты/адреса, IPv4/IPv6 packet errors, mTLS. Runtime WARP TCP/UDP проверен локально с Rust- и Go-клиентами; см. `xrustcore-runtime/tests/masque.rs`. | Публичный Cloudflare WARP и registration не проверены; registration отсутствует в Go-эталоне. Transport разбирает P-384 SPKI, JSON WARP schema остаётся P-256-specific. |
| FinalMask и WireGuard | FinalMask UDP поддерживает многослойные маски и асинхронный QUIC carrier; XDNS/XICMP/XMC, TURN и REALM. WireGuard обновляет endpoint после аутентификации с масками и source/interface binding. См. `xrustcore-transport/tests/finalmask*.rs`, `xrustcore-runtime/tests/wireguard.rs`. | Mask-owned paths (UDPHop/REALM/XDNS/XICMP) управляют физическим направлением; XDNS/REALM должны быть socket-facing. UPnP проверяет `GetNATRSIPStatus`, но description/control только по HTTP и поиск SSDP не идентичен Go. NAT-PMP gateway discovery на Unix вне Linux зависит от `route -n get default`; на Windows отсутствует. Rust отправляет RFC 6886 delete, Go забывает локальную запись и ждёт expiry. XICMP raw есть на macOS/FreeBSD, datagram — на macOS, Linux/Android; Windows XICMP не поддерживается. |
| Original destination и TUN | Linux UDP TPROXY сохраняет cmsg через поддерживаемые цепочки масок и transparent replies; XHTTP/gRPC/Chimera передают logical streams accepted TCP destination. Linux TUN поддерживает inherited fd, multi-queue, extended virtio headers, route monitoring и system DNS. См. `xrustcore-runtime/tests/{tproxy,tun}.rs` и `xrustcore-tun/tests/offload.rs`. | UDP NAT REDIRECT не даёт исходного адреса; REALM/XDNS/XICMP и client-owned carriers не передают original destination. TUN использует первый пакет для sniffing; при fixed-target outbound маршрутизация остаётся по назначениям. |
| XDrive | Local на Unix/Windows, S3/Drive/template, браузерные headers, redirect/retry и H2 reuse, SigV4, Range, quota handling. См. `xrustcore-transport/src/xdrive/` и `xrustcore-runtime/tests/vless/xdrive.rs`. | Реальные облачные квоты и продолжительные разрывы под нагрузкой не проверены; различаются reserved media scheduling и время определения зависшего upload. |
| Metrics и libXray | `/debug/vars` и форматы pprof/trace, routing/observatory counters; API v3 C/JNI, hook защиты сокетов и TUN fd, DNS zones, HTTPS `pingBatch` с ALPN. См. `xrustcore-runtime/tests/metrics.rs`, `xrustcore-libxray` и `scripts/test-libxray-jni.sh`. | pprof отражает данные процесса/потоков, без Go allocator/GC/goroutine call stacks; symbol resolution полнее на Linux/Android. Native Windows/macOS/FreeBSD и реальные Android/VpnService/Realme требуют проверки на каждом целевом окружении. OpenBSD/NetBSD TUN отсутствует и в Go. |

### XRustCore v1 и Chimera zero-copy

Wire-контракт и transport guards: [`XRUSTCORE_V1.md`](XRUSTCORE_V1.md).

- **XRustCore v1** кодирует capability-маркер в неизвестном protobuf-поле
  `50001` VLESS `Addons` (конверт `XRC!`, major 1, OFFER/ACCEPT, `offer_id`,
  TLV). Go Xray/Hray игнорирует поле в request и response; Rust принимает
  только валидный ACCEPT, совпадающий с OFFER, и отклоняет явные
  `Flow`/`Seed` в response. Legacy-заголовки не изменены.
- Маркер передаётся только на защищённом `raw` TCP (TLS/REALITY/VLESS
  Encryption) или `chimera` с outer TLS (stream-one/Route12, TLS 1.2/1.3),
  с настроенным forward Mux pool, без Vision/reverse/fallback, с FinalMask
  только `filter` или `fragment` строго `tlshello` (`0..=1`). В Chimera
  маркер размещается в VLESS-заголовке внутри существующего H2 POST body и не
  меняет HTTP-заголовки/HPACK/SETTINGS/ClientHello; совместимость проверена с
  `route12d` и Go Xray/Hray. XHTTP, Vision и преобразующие маски остаются
  на legacy wire.
- Для Chimera добавлены локальные zero-copy оптимизации без изменения
  wire-формата: staging H2-кадров без промежуточного `written`, явное
  освобождение прочитанного `deliver`, owned первый частичный DATA-блок до
  coalescing/таймера. В локальном paired bulk-бенче +6,1% медиана скорости и
  −7,0% CPU; выигрыш TTFB не подтверждён. Методика, ограничения и отклонённые
  варианты описаны в `crates/xrustcore-bench/README.md`.
- В Chimera TLS маркер добавляет несколько десятков байт к первому
  VLESS request/response, поэтому длина первого DATA/TLS-record меняется;
  это принято как ограничение Chimera TLS; совместимость проверена с
  Route12/route12d, TLS 1.2 и Go Xray/Hray. Fragment/Vision/HTTP-заголовки и границы
  ClientHello не затрагиваются. Проверены Rust↔Rust (`https12`, `https13`,
  `full-or-resume`, `no-1.3-offer` с breaker и Mux) и Rust-клиент с Mux →
  Go Xray/Hray через route12d; сервер принимал OFFER/ACCEPT с `MUX_LIMIT`,
  Go игнорировал неизвестное поле.

### Воспроизведение

```sh
(cd rust && cargo test --locked --workspace)
(cd rust && cargo clippy --locked --workspace --all-targets --all-features -- -D warnings)
(cd rust && cargo build --locked -p xrustcore-cli --bin xrustcore)
scripts/diff-compat.sh /path/to/xray-hray rust/target/debug/xrustcore
```

Для ignored-тестов межъязыковой связи укажите `XRUSTCORE_GO_XRAY`,
для Route12 — также `XRUSTCORE_GO_ROUTE12D`. Системные тесты TUN/TPROXY
требуют отдельного Linux network namespace и соответствующих прав.
Результаты loopback/mock и кросс-компиляции не заменяют нативные тесты,
приёмку реальными клиентами и отдельное сравнение производительности.

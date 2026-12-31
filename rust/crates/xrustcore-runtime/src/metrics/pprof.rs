use std::{
    collections::BTreeMap,
    fmt::Write,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use http::{HeaderValue, Method, Request, StatusCode, header};
use hyper::body::{Bytes, Incoming};
use tokio::{runtime::Handle, sync::Semaphore, task::spawn_blocking, time::sleep};

use super::{
    HTML, MetricsResponse, TEXT, nosniff,
    process::{self, Memory},
    response, streamed,
};

mod proto;
mod query;
mod symbols;
mod trace;

use proto::{Format, Samples};
use query::{Query, body_bytes};

const OCTET_STREAM: &str = "application/octet-stream";
static CPU_PROFILE: Semaphore = Semaphore::const_new(1);
static TRACE: Semaphore = Semaphore::const_new(1);
static DELTA_PROFILES: Semaphore = Semaphore::const_new(4);
static BLOCKING_PROFILES: Semaphore = Semaphore::const_new(4);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Named {
    Allocs,
    Block,
    Goroutine,
    GoroutineLeak,
    Heap,
    Mutex,
    ThreadCreate,
}

use Named::*;

// Keep the index ordered by profile name, as net/http/pprof does.
const INDEX: &[(&str, Option<Named>, &str)] = &[
    (
        "allocs",
        Some(Allocs),
        "A sampling of all past memory allocations",
    ),
    (
        "block",
        Some(Block),
        "Stack traces that led to blocking on synchronization primitives",
    ),
    (
        "cmdline",
        None,
        "The command line invocation of the current program",
    ),
    (
        "goroutine",
        Some(Goroutine),
        "Stack traces of all current goroutines. Use debug=2 as a query parameter to export in the same format as an unrecovered panic.",
    ),
    (
        "goroutineleak",
        Some(GoroutineLeak),
        "Stack traces of all leaked goroutines. Use debug=2 as a query parameter to export in the same format as an unrecovered panic.",
    ),
    (
        "heap",
        Some(Heap),
        "A sampling of memory allocations of live objects. You can specify the gc GET parameter to run GC before taking the heap sample.",
    ),
    (
        "mutex",
        Some(Mutex),
        "Stack traces of holders of contended mutexes",
    ),
    (
        "profile",
        None,
        "CPU profile. You can specify the duration in the seconds GET parameter. After you get the profile file, use the go tool pprof command to investigate the profile.",
    ),
    (
        "symbol",
        None,
        "Maps given program counters to function names. Counters can be specified in a GET raw query or POST body, multiple counters are separated by &#39;+&#39;.",
    ),
    (
        "threadcreate",
        Some(ThreadCreate),
        "Stack traces that led to the creation of new OS threads",
    ),
    (
        "trace",
        None,
        "A trace of execution of the current program. You can specify the duration in the seconds GET parameter. After you get the trace file, use the go tool trace command to investigate the trace.",
    ),
];

pub(super) async fn respond(
    request: Request<Incoming>,
    path: &str,
    args: &[String],
) -> MetricsResponse {
    let result = match path {
        "" => return index(),
        "cmdline" => return nosniff(response(StatusCode::OK, Some(TEXT), args.join("\0"))),
        "symbol" => return symbol(request).await,
        "profile" => cpu(Query::read(request).await).await,
        "trace" => execution_trace(Query::read(request).await).await,
        name => {
            let Some(&(name, Some(kind), _)) = INDEX.iter().find(|(key, _, _)| *key == name) else {
                return error(StatusCode::NOT_FOUND, "Unknown profile");
            };
            named(kind, name, Query::read(request).await).await
        }
    };
    result.unwrap_or_else(|(status, text)| error(status, text))
}

fn index() -> MetricsResponse {
    let memory = Memory::read();
    let tasks = Handle::current().metrics().num_alive_tasks();
    let mut html = String::from(
        "<html>\n<head>\n<title>/debug/pprof/</title>\n<style>\n\
         .profile-name{\n\tdisplay:inline-block;\n\twidth:6rem;\n}\n\
         </style>\n</head>\n<body>\n/debug/pprof/\n<br>\n\
         <p>Set debug=1 as a query parameter to export in legacy text format</p>\n\
         <br>\nTypes of profiles available:\n<table>\n<thead><td>Count</td><td>Profile</td></thead>\n",
    );
    for (name, kind, _) in INDEX {
        let count = match kind {
            Some(Allocs | Heap) => i64::from(memory.anonymous_resident != 0),
            Some(Goroutine) => tasks as i64,
            Some(ThreadCreate) => memory.threads,
            _ => 0,
        };
        let _ = writeln!(
            html,
            "<tr><td>{count}</td><td><a href='{name}?debug=1'>{name}</a></td></tr>"
        );
    }
    html.push_str(
        "</table>\n<a href=\"goroutine?debug=2\">full goroutine stack dump</a>\n\
         <br>\n<p>\nProfile Descriptions:\n<ul>\n",
    );
    for (name, _, desc) in INDEX {
        let _ = writeln!(
            html,
            "<li><div class=profile-name>{name}: </div> {desc}</li>"
        );
    }
    html.push_str("</ul>\n</p>\n</body>\n</html>");
    nosniff(response(StatusCode::OK, Some(HTML), html))
}

async fn symbol(request: Request<Incoming>) -> MetricsResponse {
    let input = if *request.method() == Method::POST {
        body_bytes(request.into_body()).await
    } else {
        Bytes::copy_from_slice(request.uri().query().unwrap_or_default().as_bytes())
    };
    match blocking(move || symbols::lookup(&input)).await {
        Ok(body) => nosniff(response(StatusCode::OK, Some(TEXT), body)),
        Err((status, text)) => error(status, text),
    }
}

type Problem = (StatusCode, &'static str);

async fn cpu(query: Query) -> Result<MetricsResponse, Problem> {
    let _permit = CPU_PROFILE.try_acquire().map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Could not enable CPU profiling: cpu profiling already in use",
        )
    })?;
    let initial = blocking(CpuSnapshot::read).await?;
    let start = SystemTime::now();
    let elapsed = wait(query.cpu_duration()).await;
    let data = blocking(move || {
        let (samples, period) = CpuSnapshot::read().delta(initial);
        Format {
            types: &[("samples", "count"), ("cpu", "nanoseconds")],
            default: "cpu",
            period: ("cpu", "nanoseconds", period),
            comment: "XRustCore: Linux process/thread CPU accounting; no call stacks",
        }
        .encode(samples, unix_nanos(start), elapsed.as_nanos() as i64)
    })
    .await?;
    Ok(attachment("profile", profile_bytes(data)?))
}

struct CpuSnapshot {
    ticks: i64,
    threads: Vec<process::Thread>,
}

impl CpuSnapshot {
    fn read() -> Self {
        Self {
            ticks: process::process_ticks(),
            threads: process::threads(),
        }
    }

    fn delta(self, previous: Self) -> (Samples, i64) {
        let period = process::tick_nanos();
        let baseline: BTreeMap<_, _> = previous
            .threads
            .into_iter()
            .map(|thread| ((thread.id, thread.start), thread.ticks))
            .collect();
        let mut samples = Samples::new();
        let mut attributed = 0i64;
        for thread in self.threads {
            let key = (thread.id, thread.start);
            let ticks = thread
                .ticks
                .saturating_sub(*baseline.get(&key).unwrap_or(&0))
                .max(0);
            if ticks > 0 {
                attributed = attributed.saturating_add(ticks);
                samples.insert(
                    format!("OS thread {} ({})", thread.id, thread.name),
                    vec![ticks, ticks.saturating_mul(period)],
                );
            }
        }
        let remaining = self
            .ticks
            .saturating_sub(previous.ticks)
            .saturating_sub(attributed);
        if remaining > 0 {
            samples.insert(
                "Other OS threads".into(),
                vec![remaining, remaining.saturating_mul(period)],
            );
        }
        (samples, period)
    }
}

async fn execution_trace(query: Query) -> Result<MetricsResponse, Problem> {
    let _permit = TRACE.try_acquire().map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Could not enable tracing: execution tracer already enabled",
        )
    })?;
    let start = SystemTime::now();
    let first = Memory::read().anonymous_resident;
    let elapsed = wait(query.trace_duration()).await;
    let last = Memory::read().anonymous_resident;
    Ok(attachment(
        "trace",
        trace::encode(start, elapsed, first, last),
    ))
}

async fn named(kind: Named, name: &'static str, query: Query) -> Result<MetricsResponse, Problem> {
    let duration = query
        .delta_duration()
        .map_err(|text| (StatusCode::BAD_REQUEST, text))?;
    let runtime = Handle::current();
    if let Some(duration) = duration {
        let _permit = DELTA_PROFILES.try_acquire().map_err(|_| busy())?;
        let before = {
            let runtime = runtime.clone();
            blocking(move || kind.snapshot(runtime.metrics().num_alive_tasks())).await?
        };
        let elapsed = wait(duration).await;
        let data = blocking(move || {
            let after = kind.snapshot(runtime.metrics().num_alive_tasks());
            kind.format(name).encode(
                subtract(after, before),
                unix_nanos(SystemTime::now()),
                elapsed.as_nanos() as i64,
            )
        })
        .await?;
        return Ok(attachment(&format!("{name}-delta"), profile_bytes(data)?));
    }

    let debug = query.debug;
    let text = debug > 0 || (debug != 0 && matches!(kind, Allocs | Heap));
    if text {
        let body =
            blocking(move || kind.text(name, debug, runtime.metrics().num_alive_tasks())).await?;
        return Ok(nosniff(response(StatusCode::OK, Some(TEXT), body)));
    }
    let data = blocking(move || {
        kind.format(name).encode(
            kind.snapshot(runtime.metrics().num_alive_tasks()),
            unix_nanos(SystemTime::now()),
            0,
        )
    })
    .await?;
    let bytes = profile_bytes(data)?;
    if debug != 0 {
        // Go's HTTP handler labels any nonzero debug as text; its runtime
        // still serializes negative debug as protobuf for these profiles.
        return Ok(nosniff(response(StatusCode::OK, Some(TEXT), bytes)));
    }
    Ok(attachment(name, bytes))
}

impl Named {
    fn format(self, name: &'static str) -> Format {
        match self {
            Allocs | Heap => Format {
                types: &[
                    ("alloc_objects", "count"),
                    ("alloc_space", "bytes"),
                    ("inuse_objects", "count"),
                    ("inuse_space", "bytes"),
                ],
                default: if self == Allocs {
                    "alloc_space"
                } else {
                    "inuse_space"
                },
                period: ("space", "bytes", 0),
                comment: "XRustCore: process anonymous RSS; allocator objects and lifetime totals unavailable",
            },
            Block | Mutex => Format {
                types: &[("contentions", "count"), ("delay", "nanoseconds")],
                default: "delay",
                period: ("contentions", "count", 1),
                comment: "XRustCore: synchronization contention sampling is unavailable",
            },
            Goroutine | GoroutineLeak | ThreadCreate => Format {
                types: match self {
                    Goroutine => &[("goroutine", "count")],
                    GoroutineLeak => &[("goroutineleak", "count")],
                    _ => &[("threadcreate", "count")],
                },
                default: name,
                period: (name, "count", 1),
                comment: match self {
                    Goroutine => "XRustCore: live Tokio tasks on this runtime; no call stacks",
                    GoroutineLeak => "XRustCore: task leak detection is unavailable",
                    _ => "XRustCore: live OS threads; no historical thread creation stacks",
                },
            },
        }
    }

    fn snapshot(self, tasks: usize) -> Samples {
        match self {
            Allocs | Heap => BTreeMap::from([(
                "Process anonymous RSS".into(),
                vec![0, 0, 0, Memory::read().anonymous_resident],
            )]),
            Goroutine => BTreeMap::from([("Live Tokio tasks".into(), vec![tasks as i64])]),
            ThreadCreate => {
                BTreeMap::from([("Live OS threads".into(), vec![Memory::read().threads])])
            }
            Block | Mutex | GoroutineLeak => BTreeMap::new(),
        }
    }

    fn text(self, name: &str, debug: i64, tasks: usize) -> String {
        match self {
            Allocs | Heap => {
                let memory = Memory::read();
                let rss = memory.anonymous_resident;
                // Go offsets the header's alloc bytes by one when they equal
                // in-use bytes, so legacy readers retain all four sample types.
                format!(
                    "heap profile: 0: 0 [0: 1] @ heap/0\n\
                     # XRustCore: anonymous RSS appears below (no allocation-site samples)\n\
                     # runtime.MemStats\n# Alloc = {rss}\n# HeapAlloc = {rss}\n# HeapSys = {}\n# NumGC = 0\n",
                    memory.data
                )
            }
            Block => "--- contention:\ncycles/second=1000000000\n".into(),
            Mutex => "--- mutex:\ncycles/second=1000000000\nsampling period=0\n".into(),
            Goroutine | GoroutineLeak if debug >= 2 => {
                let mut dump =
                    format!("# XRustCore: {tasks} live Tokio tasks; OS thread states follow\n");
                for thread in process::threads() {
                    let _ = writeln!(
                        dump,
                        "thread {} [{}]:\n\t{}\n",
                        thread.id, thread.state, thread.name
                    );
                }
                dump
            }
            Goroutine | GoroutineLeak | ThreadCreate => {
                let (total, description) = match self {
                    Goroutine => (tasks as i64, "live Tokio tasks"),
                    ThreadCreate => (Memory::read().threads, "live OS threads"),
                    _ => (0, "task leak detection unavailable"),
                };
                let mut output = format!("{name} profile: total {total}\n");
                if total != 0 {
                    let _ = writeln!(output, "{total} @ 0x0");
                }
                let _ = writeln!(output, "# XRustCore: {description}");
                output
            }
        }
    }
}

fn subtract(mut current: Samples, previous: Samples) -> Samples {
    for (frame, values) in previous {
        let entry = current
            .entry(frame)
            .or_insert_with(|| vec![0; values.len()]);
        for (after, before) in entry.iter_mut().zip(values) {
            *after = after.saturating_sub(before);
        }
    }
    current
}

async fn wait(duration: Duration) -> Duration {
    let started = Instant::now();
    sleep(duration).await;
    started.elapsed()
}

fn unix_nanos(time: SystemTime) -> i64 {
    time.duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as i64
}

async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, Problem> {
    let permit = BLOCKING_PROFILES.try_acquire().map_err(|_| busy())?;
    spawn_blocking(move || {
        let _permit = permit;
        work()
    })
    .await
    .map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to collect profile",
        )
    })
}

fn busy() -> Problem {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        "too many concurrent profiles",
    )
}

fn profile_bytes(data: std::io::Result<Vec<u8>>) -> Result<Vec<u8>, Problem> {
    data.map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to encode profile",
        )
    })
}

fn attachment(name: &str, body: Vec<u8>) -> MetricsResponse {
    let reply = if name == "trace" {
        // Go flushes the trace writer instead of inferring a Content-Length.
        let body = streamed(body.into());
        let mut reply = http::Response::new(body);
        reply
            .headers_mut()
            .insert(header::CONTENT_TYPE, HeaderValue::from_static(OCTET_STREAM));
        reply
    } else {
        response(StatusCode::OK, Some(OCTET_STREAM), body)
    };
    let mut reply = nosniff(reply);
    reply.headers_mut().insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_str(&format!("attachment; filename=\"{name}\""))
            .expect("static profile name"),
    );
    reply
}

fn error(status: StatusCode, message: &str) -> MetricsResponse {
    let mut reply = nosniff(response(status, Some(TEXT), format!("{message}\n")));
    reply
        .headers_mut()
        .insert("x-go-pprof", HeaderValue::from_static("1"));
    reply
}

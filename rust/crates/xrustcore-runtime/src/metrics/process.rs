use std::{
    fs::{self, File},
    io::{self, Read},
    path::Path,
};

use serde_json::{Value, json};

// Go 1.27's runtime.MemStats keeps only the first 61 allocator size classes.
const SIZE_CLASSES: [u16; 61] = [
    0, 8, 16, 24, 32, 48, 64, 80, 96, 112, 128, 144, 160, 176, 192, 208, 224, 240, 256, 288, 320,
    352, 384, 416, 448, 480, 512, 576, 640, 704, 768, 896, 1024, 1152, 1280, 1408, 1536, 1792,
    2048, 2304, 2688, 3072, 3200, 3456, 4096, 4864, 5376, 6144, 6528, 6784, 6912, 8192, 9472, 9728,
    10240, 10880, 12288, 13568, 14336, 16384, 18432,
];

#[derive(Default)]
pub(crate) struct Memory {
    pub(crate) anonymous_resident: i64,
    pub(super) data: i64,
    pub(crate) virtual_size: i64,
    stack: i64,
    pub(super) threads: i64,
}

impl Memory {
    pub(crate) fn read() -> Self {
        let Ok(status) = proc_text("/proc/self/status", 16 * 1024) else {
            return Self::default();
        };
        let mut memory = Self::default();
        for line in status.lines() {
            let Some((key, value)) = line.split_once(':') else {
                continue;
            };
            let bytes = || number(value).saturating_mul(1024);
            match key {
                "RssAnon" => memory.anonymous_resident = bytes(),
                "VmData" => memory.data = bytes(),
                "VmSize" => memory.virtual_size = bytes(),
                "VmStk" => memory.stack = bytes(),
                "Threads" => memory.threads = number(value),
                _ => {}
            }
        }
        memory
    }

    pub(super) fn memstats(&self) -> Value {
        // procfs exposes process memory, not allocator accounting. Anonymous
        // RSS includes committed stacks and non-heap anonymous mappings.
        // VmData is a proxy for the writable data/heap address space.
        json!({
            "Alloc": self.anonymous_resident,
            "TotalAlloc": 0,
            "Sys": self.virtual_size,
            "Lookups": 0,
            "Mallocs": 0,
            "Frees": 0,
            "HeapAlloc": self.anonymous_resident,
            "HeapSys": self.data,
            "HeapIdle": self.data.saturating_sub(self.anonymous_resident).max(0),
            "HeapInuse": self.anonymous_resident,
            "HeapReleased": 0,
            "HeapObjects": 0,
            "StackInuse": 0,
            "StackSys": self.stack,
            "MSpanInuse": 0, "MSpanSys": 0,
            "MCacheInuse": 0, "MCacheSys": 0,
            "BuckHashSys": 0, "GCSys": 0, "OtherSys": 0,
            "NextGC": 0, "LastGC": 0, "PauseTotalNs": 0,
            "PauseNs": &vec![0; 256],
            "PauseEnd": &vec![0; 256],
            "NumGC": 0, "NumForcedGC": 0, "GCCPUFraction": 0.0,
            "EnableGC": false, "DebugGC": false,
            "BySize": &SIZE_CLASSES.map(|size| json!({"Size": size, "Mallocs": 0, "Frees": 0}))[..],
        })
    }
}

const MAX_THREADS: usize = 256;

pub(super) struct Thread {
    pub(super) id: u32,
    pub(super) name: String,
    pub(super) state: &'static str,
    pub(super) start: u64,
    pub(super) ticks: i64,
}

impl Thread {
    fn read(path: impl AsRef<Path>, id: u32) -> Option<Self> {
        let stat = proc_text(path, 4096).ok()?;
        // The name can contain spaces, ')' and even newlines.
        let (_, rest) = stat.split_once('(')?;
        let (name, rest) = rest.rsplit_once(')')?;
        let mut fields = rest.split_ascii_whitespace();
        let state = match fields.next()? {
            "R" => "running",
            "S" => "sleeping",
            "D" => "uninterruptible sleep",
            "T" | "t" => "stopped",
            "Z" => "zombie",
            _ => "unknown",
        };
        let user: i64 = fields.nth(10)?.parse().ok()?;
        let system: i64 = fields.next()?.parse().ok()?;
        let start = fields.nth(6)?.parse().ok()?;
        Some(Self {
            id,
            name: name.replace(char::is_control, "?"),
            state,
            start,
            ticks: user.saturating_add(system),
        })
    }
}

pub(super) fn threads() -> Vec<Thread> {
    let Ok(entries) = fs::read_dir("/proc/self/task") else {
        return Vec::new();
    };
    entries
        .take(MAX_THREADS)
        .filter_map(|entry| {
            let entry = entry.ok()?;
            let id = entry.file_name().to_str()?.parse().ok()?;
            Thread::read(entry.path().join("stat"), id)
        })
        .collect()
}

pub(super) fn process_ticks() -> i64 {
    Thread::read("/proc/self/stat", 0).map_or(0, |process| process.ticks)
}

pub(super) fn tick_nanos() -> i64 {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        1_000_000_000 / (rustix::param::clock_ticks_per_second().max(1) as i64)
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        10_000_000
    }
}

pub(super) fn proc_text(path: impl AsRef<Path>, limit: u64) -> io::Result<String> {
    let mut bytes = Vec::new();
    File::open(path)?.take(limit).read_to_end(&mut bytes)?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

fn number(value: &str) -> i64 {
    value
        .split_ascii_whitespace()
        .next()
        .and_then(|value| value.parse().ok())
        .unwrap_or(0)
}

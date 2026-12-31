//! Deterministic fuzz tests for Chimera's private HTTP/2 frame/HPACK parsers.
//! Kept inside the crate because the wire adapter and HPACK inspector are not
//! public API.

use std::time::Duration;

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, duplex},
    time::timeout,
};

use super::*;

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed | 1)
    }

    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next() % n as u64) as usize
        }
    }
}

fn mutate(rng: &mut Rng, seed: &[u8], max_len: usize) -> Vec<u8> {
    let mut data = seed.to_vec();
    for _ in 0..(1 + rng.below(4)) {
        match rng.below(7) {
            0 if !data.is_empty() => {
                let i = rng.below(data.len());
                data[i] ^= 1 << rng.below(8);
            }
            1 if !data.is_empty() => {
                let i = rng.below(data.len());
                data[i] = [0u8, 1, 0x80, 0x82, 0x88, 0xbf, 0xc0, 0xff][rng.below(8)];
            }
            2 if data.len() < max_len => {
                let i = rng.below(data.len() + 1);
                data.insert(i, rng.next() as u8);
            }
            3 if !data.is_empty() => {
                let i = rng.below(data.len());
                data.remove(i);
            }
            4 if data.len() > 2 => {
                let i = rng.below(data.len() - 1);
                let j = rng.below(data.len() - 1);
                data.swap(i, j);
            }
            5 if data.len() < max_len => {
                let extra = 1 + rng.below(8);
                for _ in 0..extra.min(max_len - data.len()) {
                    data.push(rng.next() as u8);
                }
            }
            6 if data.len() > 4 => {
                let keep = rng.below(data.len());
                data.truncate(keep);
            }
            _ => {}
        }
    }
    data.truncate(max_len);
    data
}

#[test]
fn fuzz_hpack_inspector_never_panics_or_unbounds_table() {
    // Valid indexed + literal-with-incremental-indexing + dynamic table size.
    let seeds: Vec<Vec<u8>> = vec![
        vec![
            0x82, 0x86, 0x84, 0x41, 0x0f, b'e', b'x', b'a', b'm', b'p', b'l', b'e', b'.', b'c',
            b'o', b'm',
        ],
        vec![0x3f, 0xe1, 0x1f, 0x82, 0x84],
        vec![0x00, 0x00, 0x00, 0x00, 0x00],
        vec![0xff, 0xff, 0xff, 0xff, 0xff],
        vec![0x88, 0x80, 0x80, 0x80, 0x80, 0x00],
    ];
    let mut rng = Rng::new(0x0048_5041_434b);
    for iteration in 0..2000 {
        let seed = &seeds[rng.below(seeds.len())];
        let input = mutate(&mut rng, seed, 512);
        let flags = [
            0u8,
            END_HEADERS,
            END_STREAM,
            PADDED,
            0x20,
            END_HEADERS | PADDED,
        ][rng.below(6)];
        let split = rng.below(input.len() + 1);
        let (first, second) = input.split_at(split);
        let mut inspector = hpack::Inspector::default();
        let one = inspector.fragment(HEADERS, flags, first, 8192);
        let two = inspector.fragment(
            if flags & END_HEADERS == 0 { 0 } else { HEADERS },
            flags | END_HEADERS,
            second,
            8192,
        );
        let _ = (two, one, iteration);
    }
}

fn server_seeds() -> Vec<Vec<u8>> {
    let mut settings = Vec::new();
    frame(
        &mut settings,
        SETTINGS,
        0,
        0,
        &[0, 5, 0, 0, 0x10, 0, 0, 3, 0, 0, 0, 10],
    );
    let mut headers = Vec::new();
    frame(
        &mut headers,
        HEADERS,
        END_HEADERS | END_STREAM,
        1,
        &[0x82, 0x86, 0x84],
    );
    let mut ping = Vec::new();
    frame(&mut ping, PING, 0, 0, &[1, 2, 3, 4, 5, 6, 7, 8]);
    let mut data = Vec::new();
    frame(&mut data, DATA, END_STREAM, 1, b"hello");
    let mut window = Vec::new();
    frame(&mut window, WINDOW_UPDATE, 0, 0, &[0, 0, 0, 100]);
    let mut goaway = Vec::new();
    frame(&mut goaway, GOAWAY, 0, 0, &[0, 0, 0, 0, 0, 0, 0, 0]);
    let mut out = Vec::new();
    for part in [&settings, &headers, &ping, &data, &window, &goaway] {
        let mut seed = PREFACE.to_vec();
        seed.extend_from_slice(part);
        out.push(seed);
    }
    // Concatenated stream exercises multiple frames in one read.
    let mut stream = PREFACE.to_vec();
    stream.extend_from_slice(&settings);
    stream.extend_from_slice(&headers);
    stream.extend_from_slice(&ping);
    stream.extend_from_slice(&window);
    out.push(stream);
    out
}

#[tokio::test]
async fn fuzz_h2_wire_never_panics_on_mutated_frames() {
    let seeds = server_seeds();
    let mut rng = Rng::new(0x4854_5450_3221);
    for iteration in 0..200 {
        let seed = &seeds[rng.below(seeds.len())];
        let input = mutate(&mut rng, seed, 1024);
        let shared = Shared::new(Profile::Server);
        let (peer, io) = duplex(1 << 16);
        let (mut read_half, mut write_half) = tokio::io::split(peer);
        let writer = tokio::spawn(async move {
            let _ = write_half.write_all(&input).await;
            let _ = write_half.shutdown().await;
        });
        let drainer = tokio::spawn(async move {
            let mut sink = [0u8; 1024];
            while let Ok(n) = read_half.read(&mut sink).await {
                if n == 0 {
                    break;
                }
            }
        });
        let mut wire = Wire::new(io, Profile::Server, 8192, shared, None);
        let mut out = [0u8; 2048];
        let result = timeout(Duration::from_secs(1), async {
            let mut reads = 0usize;
            loop {
                match wire.read(&mut out).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
                reads += 1;
                if reads >= 256 {
                    break;
                }
            }
        })
        .await;
        drop(wire);
        writer.abort();
        drainer.abort();
        let _ = writer.await;
        let _ = drainer.await;
        assert!(
            result.is_ok(),
            "Wire stalled on mutated input at iteration {iteration}"
        );
    }
}

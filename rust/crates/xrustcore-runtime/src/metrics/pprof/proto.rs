use std::{collections::BTreeMap, io::Write};

use flate2::{Compression, write::GzEncoder};
use prost::Message;

// Wire subset of google/pprof's profile.proto. Aggregates have named
// locations with no fabricated code addresses or source line numbers.
#[derive(Clone, PartialEq, Message)]
pub(super) struct Profile {
    #[prost(message, repeated, tag = "1")]
    sample_type: Vec<ValueType>,
    #[prost(message, repeated, tag = "2")]
    sample: Vec<Sample>,
    #[prost(message, repeated, tag = "4")]
    location: Vec<Location>,
    #[prost(message, repeated, tag = "5")]
    function: Vec<Function>,
    #[prost(string, repeated, tag = "6")]
    string_table: Vec<String>,
    #[prost(int64, tag = "9")]
    time_nanos: i64,
    #[prost(int64, tag = "10")]
    duration_nanos: i64,
    #[prost(message, optional, tag = "11")]
    period_type: Option<ValueType>,
    #[prost(int64, tag = "12")]
    period: i64,
    #[prost(int64, repeated, tag = "13")]
    comment: Vec<i64>,
    #[prost(int64, tag = "14")]
    default_sample_type: i64,
}

#[derive(Clone, Copy, PartialEq, Message)]
struct ValueType {
    #[prost(int64, tag = "1")]
    kind: i64,
    #[prost(int64, tag = "2")]
    unit: i64,
}

#[derive(Clone, PartialEq, Message)]
struct Sample {
    #[prost(uint64, repeated, tag = "1")]
    location_id: Vec<u64>,
    #[prost(int64, repeated, tag = "2")]
    value: Vec<i64>,
}

#[derive(Clone, PartialEq, Message)]
struct Location {
    #[prost(uint64, tag = "1")]
    id: u64,
    #[prost(message, repeated, tag = "4")]
    line: Vec<Line>,
}

#[derive(Clone, Copy, PartialEq, Message)]
struct Line {
    #[prost(uint64, tag = "1")]
    function_id: u64,
}

#[derive(Clone, Copy, PartialEq, Message)]
struct Function {
    #[prost(uint64, tag = "1")]
    id: u64,
    #[prost(int64, tag = "2")]
    name: i64,
    #[prost(int64, tag = "3")]
    system_name: i64,
}

pub(super) type Samples = BTreeMap<String, Vec<i64>>;

pub(super) struct Format {
    pub(super) types: &'static [(&'static str, &'static str)],
    pub(super) default: &'static str,
    pub(super) period: (&'static str, &'static str, i64),
    pub(super) comment: &'static str,
}

impl Format {
    pub(super) fn encode(
        &self,
        samples: Samples,
        time_nanos: i64,
        duration_nanos: i64,
    ) -> std::io::Result<Vec<u8>> {
        let mut profile = Profile {
            string_table: vec![String::new()],
            time_nanos,
            duration_nanos,
            ..Profile::default()
        };
        for &(kind, unit) in self.types {
            let value = profile.value_type(kind, unit);
            profile.sample_type.push(value);
        }
        let (kind, unit, period) = self.period;
        profile.period_type = Some(profile.value_type(kind, unit));
        profile.period = period;
        profile.default_sample_type = profile.intern(self.default);
        let comment = profile.intern(self.comment);
        profile.comment.push(comment);
        for (frame, value) in samples {
            if value.iter().all(|&value| value == 0) {
                continue;
            }
            let id = profile.function.len() as u64 + 1;
            // Sample keys are unique and do not need to be interned by a scan.
            let name = profile.string_table.len() as i64;
            profile.string_table.push(frame);
            profile.function.push(Function {
                id,
                name,
                system_name: name,
            });
            profile.location.push(Location {
                id,
                line: vec![Line { function_id: id }],
            });
            profile.sample.push(Sample {
                location_id: vec![id],
                value,
            });
        }
        let mut gzip = GzEncoder::new(Vec::new(), Compression::fast());
        gzip.write_all(&profile.encode_to_vec())?;
        gzip.finish()
    }
}

impl Profile {
    fn value_type(&mut self, kind: &str, unit: &str) -> ValueType {
        ValueType {
            kind: self.intern(kind),
            unit: self.intern(unit),
        }
    }

    fn intern(&mut self, value: &str) -> i64 {
        if let Some(index) = self.string_table.iter().position(|string| string == value) {
            return index as i64;
        }
        let index = self.string_table.len();
        self.string_table.push(value.into());
        index as i64
    }
}

//! GeoData `.dat` counting helper ported from libXray `geo/count.go`.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::Serialize;
use xrustcore_geodata::{GeoIpList, GeoSiteList};
use xrustcore_proto::Message;

const GEO_TYPE_DOMAIN: &str = "domain";
const GEO_TYPE_IP: &str = "ip";

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct GeoList {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    codes: Vec<GeoCountryCode>,
    #[serde(skip_serializing_if = "is_zero")]
    category_count: usize,
    #[serde(skip_serializing_if = "is_zero")]
    rule_count: usize,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct GeoCountryCode {
    #[serde(skip_serializing_if = "String::is_empty")]
    code: String,
    #[serde(skip_serializing_if = "is_zero")]
    rule_count: usize,
}

fn is_zero(value: &usize) -> bool {
    *value == 0
}

/// Reads `<datDir>/<name>.dat` and writes `<datDir>/<name>.json`.
pub fn count_geo_data(dat_dir: &str, name: &str, geo_type: &str) -> Result<(), String> {
    match geo_type {
        GEO_TYPE_DOMAIN => count_geosite(dat_dir, name),
        GEO_TYPE_IP => count_geoip(dat_dir, name),
        _ => Err(format!("wrong geoType: {geo_type}")),
    }
}

fn dat_paths(dat_dir: &str, name: &str) -> (PathBuf, PathBuf) {
    let base = Path::new(dat_dir);
    (
        base.join(format!("{name}.dat")),
        base.join(format!("{name}.json")),
    )
}

fn read_file(path: &Path) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|error| go_os_error("open", path, &error))
}

fn write_bytes(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut options = OpenOptions::new();
    options.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o664);
    }
    let mut file = options
        .open(path)
        .map_err(|error| go_os_error("open", path, &error))?;
    file.write_all(bytes)
        .map_err(|error| format!("write {}: {}", path.display(), error))
}

fn go_os_error(op: &str, path: &Path, error: &std::io::Error) -> String {
    use std::io::ErrorKind;
    let reason = match error.kind() {
        ErrorKind::NotFound => "no such file or directory".to_owned(),
        ErrorKind::PermissionDenied => "permission denied".to_owned(),
        ErrorKind::AlreadyExists => "file exists".to_owned(),
        ErrorKind::IsADirectory => "is a directory".to_owned(),
        _ => error.to_string(),
    };
    format!("{op} {}: {reason}", path.display())
}

fn find_attr_code<'a>(
    codes: &'a mut [GeoCountryCode],
    attr_code: &str,
) -> Option<&'a mut GeoCountryCode> {
    codes.iter_mut().find(|code| code.code == attr_code)
}

fn sort_codes(codes: &mut [GeoCountryCode]) {
    codes.sort_by(|left, right| left.code.cmp(&right.code));
}

fn count_geosite(dat_dir: &str, name: &str) -> Result<(), String> {
    let (dat_path, json_path) = dat_paths(dat_dir, name);
    let bytes = read_file(&dat_path)?;
    let list = GeoSiteList::decode(bytes.as_slice()).map_err(|error| {
        format!(
            "failed to decode GeoSite protobuf {}: {error}",
            dat_path.display()
        )
    })?;

    let mut result = GeoList {
        codes: Vec::new(),
        category_count: list.entry.len(),
        rule_count: 0,
    };
    let mut codes = Vec::new();
    for site in list.entry {
        let rule_count = site.domain.len();
        codes.push(GeoCountryCode {
            code: site.code.clone(),
            rule_count,
        });
        result.rule_count += rule_count;
        for domain in site.domain {
            for attribute in domain.attribute {
                let attr = format!("{}@{}", site.code, attribute.key);
                if let Some(existing) = find_attr_code(&mut codes, &attr) {
                    existing.rule_count += 1;
                } else {
                    codes.push(GeoCountryCode {
                        code: attr,
                        rule_count: 1,
                    });
                }
            }
        }
    }
    sort_codes(&mut codes);
    result.codes = codes;
    let json = serde_json::to_vec(&result).map_err(|error| error.to_string())?;
    write_bytes(&json_path, &json)
}

fn count_geoip(dat_dir: &str, name: &str) -> Result<(), String> {
    let (dat_path, json_path) = dat_paths(dat_dir, name);
    let bytes = read_file(&dat_path)?;
    let list = GeoIpList::decode(bytes.as_slice()).map_err(|error| {
        format!(
            "failed to decode GeoIP protobuf {}: {error}",
            dat_path.display()
        )
    })?;

    let mut result = GeoList {
        codes: Vec::new(),
        category_count: list.entry.len(),
        rule_count: 0,
    };
    let mut codes = Vec::with_capacity(list.entry.len());
    for geoip in list.entry {
        let rule_count = geoip.cidr.len();
        codes.push(GeoCountryCode {
            code: geoip.code,
            rule_count,
        });
        result.rule_count += rule_count;
    }
    sort_codes(&mut codes);
    result.codes = codes;
    let json = serde_json::to_vec(&result).map_err(|error| error.to_string())?;
    write_bytes(&json_path, &json)
}

#[cfg(test)]
mod tests {
    use super::*;
    use xrustcore_geodata::domain;
    use xrustcore_geodata::{Cidr, Domain, GeoIp, GeoSite};

    #[test]
    fn counts_geosite_categories_attributes_and_sorts() {
        let dir = tempfile::tempdir().unwrap();
        let list = GeoSiteList {
            entry: vec![
                GeoSite {
                    code: "ZZ".into(),
                    domain: vec![
                        Domain {
                            r#type: domain::Type::Domain.into(),
                            value: "a.example".into(),
                            attribute: vec![domain::Attribute {
                                key: "ads".into(),
                                typed_value: None,
                            }],
                        },
                        Domain {
                            r#type: domain::Type::Full.into(),
                            value: "b.example".into(),
                            attribute: vec![
                                domain::Attribute {
                                    key: "ads".into(),
                                    typed_value: None,
                                },
                                domain::Attribute {
                                    key: "geo".into(),
                                    typed_value: None,
                                },
                            ],
                        },
                    ],
                },
                GeoSite {
                    code: "AA".into(),
                    domain: vec![],
                },
            ],
        };
        let dat = dir.path().join("geosite.dat");
        std::fs::write(&dat, list.encode_to_vec()).unwrap();
        count_geo_data(dir.path().to_str().unwrap(), "geosite", "domain").unwrap();
        let output: serde_json::Value =
            serde_json::from_slice(&std::fs::read(dir.path().join("geosite.json")).unwrap())
                .unwrap();
        assert_eq!(
            output,
            serde_json::json!({
                "codes": [
                    {"code": "AA"},
                    {"code": "ZZ", "ruleCount": 2},
                    {"code": "ZZ@ads", "ruleCount": 2},
                    {"code": "ZZ@geo", "ruleCount": 1}
                ],
                "categoryCount": 2,
                "ruleCount": 2
            })
        );
    }

    #[test]
    fn counts_geoip_and_rejects_wrong_type() {
        let dir = tempfile::tempdir().unwrap();
        let list = GeoIpList {
            entry: vec![
                GeoIp {
                    code: "B".into(),
                    cidr: vec![Cidr {
                        ip: vec![1, 1, 1, 0],
                        prefix: 24,
                    }],
                    reverse_match: false,
                },
                GeoIp {
                    code: "A".into(),
                    cidr: vec![
                        Cidr {
                            ip: vec![0; 16],
                            prefix: 128,
                        },
                        Cidr {
                            ip: vec![0; 4],
                            prefix: 0,
                        },
                    ],
                    reverse_match: false,
                },
            ],
        };
        std::fs::write(dir.path().join("geoip.dat"), list.encode_to_vec()).unwrap();
        count_geo_data(dir.path().to_str().unwrap(), "geoip", "ip").unwrap();
        let output: serde_json::Value =
            serde_json::from_slice(&std::fs::read(dir.path().join("geoip.json")).unwrap()).unwrap();
        assert_eq!(
            output,
            serde_json::json!({
                "codes": [
                    {"code": "A", "ruleCount": 2},
                    {"code": "B", "ruleCount": 1}
                ],
                "categoryCount": 2,
                "ruleCount": 3
            })
        );
        assert_eq!(
            count_geo_data(dir.path().to_str().unwrap(), "geoip", "bad"),
            Err("wrong geoType: bad".into())
        );
    }

    #[test]
    fn missing_dat_returns_error() {
        let dir = tempfile::tempdir().unwrap();
        let error = count_geo_data(dir.path().to_str().unwrap(), "missing", "domain").unwrap_err();
        assert!(error.contains("missing.dat"));
        assert!(error.contains("no such file or directory"));
    }
}

use std::{fs, path::Path};

use tempfile::tempdir;
use xrustcore_util::{PlatformEnv, platform::normalize_env_name};

#[test]
fn dotted_flag_wins_even_when_empty_and_numbers_are_signed_i32() {
    let flags = PlatformEnv::from_iter([
        ("XRAY_JSON_STRICT", "true"),
        ("xray.json.strict", ""),
        ("XRAY_RAY_BUFFER_SIZE", "-2147483648"),
        ("xray.tun.fd", "2147483648"),
        ("xray.hray.uplink.kibps", " 32"),
        ("hray.uplink.kibps", "64"),
        ("HRAY_ICMP_REJECT443", "true"),
        ("UNRELATED", "ignored"),
    ]);
    assert_eq!(
        normalize_env_name(" xray.location.asset\t"),
        "XRAY_LOCATION_ASSET"
    );
    assert_eq!(flags.get_or("xray.json.strict", "fallback"), "");
    assert!(!flags.strict_json());
    assert_eq!(flags.get_or("xray.buf.readv", "default"), "default");
    assert_eq!(flags.get_i32("xray.ray.buffer.size", 10), i32::MIN);
    assert_eq!(flags.get_i32("xray.tun.fd", 10), 10);
    assert_eq!(flags.get_i32("xray.hray.uplink.kibps", 10), 10);
    assert_eq!(flags.get("hray.uplink.kibps"), Some("64"));
    assert_eq!(flags.get("hray.icmp.reject443"), Some("true"));
    assert_eq!(flags.get_i32("xray.unknown", 10), 10);
    assert_eq!(flags.get("UNRELATED"), None);
    assert!(PlatformEnv::from_iter([("XRAY_JSON_STRICT", "true")]).strict_json());
    assert!(!PlatformEnv::from_iter([("XRAY_JSON_STRICT", "True")]).strict_json());
}

#[test]
fn config_lookup_uses_working_directory_suffix_order_then_env_or_executable() {
    let root = tempdir().unwrap();
    let cwd = root.path().join("working");
    let bin = root.path().join("bin");
    let config = root.path().join("config");
    for dir in [&cwd, &bin, &config] {
        fs::create_dir(dir).unwrap();
    }
    let defaults = PlatformEnv::default();
    assert_eq!(defaults.find_config(&cwd, &bin), None);
    assert_eq!(defaults.conf_dir(), None);
    fs::write(bin.join("config.json"), []).unwrap();
    assert_eq!(
        defaults.find_config(&cwd, &bin),
        Some(bin.join("config.json"))
    );
    let flags = PlatformEnv::from_iter([
        ("XRAY_LOCATION_CONFIG", config.as_path()),
        ("xray.location.confdir", root.path()),
    ]);
    assert_eq!(flags.conf_dir(), Some(root.path()));
    assert_eq!(flags.find_config(&cwd, &bin), None);
    fs::write(config.join("config.json"), []).unwrap();
    assert_eq!(
        flags.find_config(&cwd, &bin),
        Some(config.join("config.json"))
    );
    let relative = PlatformEnv::from_iter([("xray.location.config", "config")]);
    assert_eq!(
        relative.find_config(root.path(), &bin),
        Some(config.join("config.json"))
    );
    fs::create_dir(cwd.join("config.json")).unwrap();
    for name in [
        "config.yml",
        "config.yaml",
        "config.toml",
        "config.jsonc",
        "config.json",
    ] {
        let file = cwd.join(name);
        if file.is_dir() {
            fs::remove_dir(&file).unwrap();
        }
        fs::write(&file, []).unwrap();
        assert_eq!(flags.find_config(&cwd, &bin), Some(file));
    }
}

#[test]
fn asset_search_and_certificates_use_separate_overrides() {
    let root = tempdir().unwrap();
    let bin = root.path().join("bin");
    let file = Path::new("xrustcore-test.dat");
    let defaults = PlatformEnv::default();
    assert_eq!(defaults.asset_path(&bin, file).unwrap(), bin.join(file));
    assert_eq!(defaults.cert_path(&bin, file), bin.join(file));
    let certs = root.path().join("certs");
    let flags = PlatformEnv::from_iter([
        ("XRAY_LOCATION_ASSET", root.path()),
        ("xray.location.cert", &certs),
    ]);
    fs::write(root.path().join(file), []).unwrap();
    assert_eq!(
        flags.asset_path(&bin, file).unwrap(),
        root.path().join(file)
    );
    assert_eq!(flags.cert_path(&bin, file), certs.join(file));
    assert_eq!(flags.cert_path(&bin, &bin.join(file)), bin.join(file));
    let mut dirs = flags.asset_dirs(&bin);
    assert_eq!(dirs.next(), Some(root.path()));
    #[cfg(not(windows))]
    assert!(
        dirs.eq([
            "/usr/local/share/xray",
            "/usr/share/xray",
            "/opt/share/xray"
        ]
        .map(Path::new))
    );
    #[cfg(windows)]
    assert!(dirs.next().is_none());
    for bad in [
        Path::new(""),
        Path::new("."),
        Path::new("../a"),
        root.path(),
    ] {
        assert!(flags.asset_path(&bin, bad).is_err());
    }
}

#[test]
fn explicitly_empty_locations_suppress_fallbacks() {
    let flags = PlatformEnv::from_iter([
        ("xray.location.config", ""),
        ("XRAY_LOCATION_CONFIG", "other"),
        ("XRAY_LOCATION_CONFDIR", ""),
        ("XRAY_LOCATION_ASSET", ""),
    ]);
    let bin = Path::new("bin");
    assert_eq!(flags.config_path(bin), Path::new("config.json"));
    assert_eq!(flags.conf_dir(), None);
    assert_eq!(flags.asset_dirs(bin).next(), Some(Path::new("")));
}

#[cfg(unix)]
#[test]
fn paths_preserve_non_utf8_bytes() {
    use std::{ffi::OsStr, os::unix::ffi::OsStrExt};
    let dir = OsStr::from_bytes(b"cfg-\xff");
    let flags = PlatformEnv::from_iter([("xray.location.config", dir)]);
    assert_eq!(
        flags.config_path(Path::new("bin")),
        Path::new(dir).join("config.json")
    );
}

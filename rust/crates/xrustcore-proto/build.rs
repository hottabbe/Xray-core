use std::error::Error;
use std::path::{Path, PathBuf};
use std::{env, fs, io};

include!("src/redacted_messages.rs");

macro_rules! debug_paths {
    ($($name:literal => $path:path { $($fields:tt)* })*) => {
        &[$($name),*]
    };
}

fn collect_protos(dir: &Path, files: &mut Vec<PathBuf>) -> io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        let path = entry.path();
        if kind.is_dir() {
            collect_protos(&path, files)?;
        } else if kind.is_file() && path.extension().is_some_and(|ext| ext == "proto") {
            files.push(path);
        }
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    // Cargo runs build scripts in the crate directory. Xray imports from the repo root.
    let root = Path::new("../../..");
    let mut files = Vec::new();
    for dir in ["app", "common", "core", "proxy", "transport"] {
        let path = root.join(dir);
        // Watch directories so adding a new, unreferenced schema also triggers codegen.
        println!("cargo::rerun-if-changed={}", path.display());
        collect_protos(&path, &mut files)?;
    }
    files.sort_unstable();

    let mut compiler = protox::Compiler::new([root])?;
    compiler.include_imports(true).open_files(files)?;

    // Keep source comments for Rust docs, but omit source locations from the binary.
    let out = PathBuf::from(env::var("OUT_DIR")?);
    fs::write(out.join("xray.bin"), compiler.encode_file_descriptor_set())?;
    prost_build::Config::new()
        .include_file("xray.rs")
        .enable_type_names()
        .skip_debug(redacted_messages!(debug_paths))
        .compile_fds(compiler.include_source_info(true).file_descriptor_set())?;
    Ok(())
}

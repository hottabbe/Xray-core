use std::{error::Error, path::Path};

fn main() -> Result<(), Box<dyn Error>> {
    let root = Path::new("../../..");
    let commands = [
        "app/log/command/config.proto",
        "app/observatory/command/command.proto",
        "app/proxyman/command/command.proto",
        "app/router/command/command.proto",
        "app/stats/command/command.proto",
    ];
    let descriptors = protox::compile(commands.map(|path| root.join(path)), [root])?;
    for file in &descriptors.file {
        println!(
            "cargo::rerun-if-changed={}",
            root.join(file.name()).display()
        );
    }

    // Generate only the RPC layer. All messages (including operation envelopes)
    // must be the same Rust types used by the configuration and runtime crates.
    tonic_prost_build::configure()
        .extern_path(".xray", "::xrustcore_proto::xray")
        .compile_fds(descriptors)?;
    Ok(())
}

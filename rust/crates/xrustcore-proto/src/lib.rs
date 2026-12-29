//! Protobuf schema names shared by XRustCore components.
//!
//! Generated prost messages and the `TypedMessage` registry will live here.

/// Full protobuf name of the root configuration, without a type URL prefix.
pub const CONFIG_FULL_NAME: &str = "xray.core.Config";

#[cfg(test)]
mod tests {
    use super::CONFIG_FULL_NAME;

    #[test]
    fn config_name_matches_reference_schema() {
        let schema = include_str!("../../../../core/configpb/config.proto");
        let (package, message) = CONFIG_FULL_NAME.rsplit_once('.').unwrap();
        assert!(schema.contains(&format!("package {package};")));
        assert!(schema.contains(&format!("message {message} {{")));
    }
}

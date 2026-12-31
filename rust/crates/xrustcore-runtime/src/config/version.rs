use std::cmp::Ordering;

use xrustcore_proto::xray::app::version::Config;

pub(super) fn validate(config: &Config) -> Result<(), String> {
    let min = &config.min_version;
    let max = &config.max_version;
    if !min.is_empty() && compare(min, &config.core_version)?.is_gt() {
        return Err(format!(
            "this config must be run on version {min} or higher"
        ));
    }
    if !max.is_empty() && compare(max, &config.core_version)?.is_lt() {
        return Err(format!(
            "this config should be run on version {max} or lower"
        ));
    }
    Ok(())
}

// Go's strconv.Atoi accepts signed, machine-sized decimal integers. Only
// parse components up to the first difference; missing components are zero.
fn compare(bound: &str, core: &str) -> Result<Ordering, String> {
    fn component(part: Option<&str>, version: &str) -> Result<isize, String> {
        let part = part.unwrap_or("0");
        part.parse()
            .map_err(|_| format!("invalid version component {part} in {version}"))
    }

    let mut left = bound.split('.');
    let mut right = core.split('.');
    loop {
        let pair = (left.next(), right.next());
        if pair == (None, None) {
            return Ok(Ordering::Equal);
        }
        let order = component(pair.0, bound)?.cmp(&component(pair.1, core)?);
        if !order.is_eq() {
            return Ok(order);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounds_use_the_embedded_core_version_and_go_integer_comparison() {
        for (core, min, max, expected) in [
            ("", "", "", None),
            ("1.02", "+1.2.0", "1.2.0.0", None),
            ("1.2.0.0", "1.-1", "1.2", None),
            ("1.2.10", "1.2.9", "2.bad", None),
            ("0", "0.0", "0", None),
            ("1.2", "1.2.0.1", "", Some("or higher")),
            ("1.2.1", "", "1.2", Some("or lower")),
            ("1.2", "1..0", "", Some("component  in 1..0")),
            ("1.2", "", "1.2.", Some("component  in 1.2.")),
            ("1.2", "1. 2", "", Some("component  2")),
            ("1.bad", "1", "", Some("component bad in 1.bad")),
            ("", "0", "", Some("component  in ")),
            (
                "1",
                "9223372036854775808",
                "",
                Some("invalid version component"),
            ),
        ] {
            let result = validate(&Config {
                core_version: core.into(),
                min_version: min.into(),
                max_version: max.into(),
            });
            match expected {
                Some(reason) => assert!(result.unwrap_err().contains(reason)),
                None => result.unwrap(),
            }
        }
    }
}

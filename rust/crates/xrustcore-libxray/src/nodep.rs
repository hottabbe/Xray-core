//! Node helper methods ported from libXray `nodep`.

use std::collections::HashSet;
use std::net::TcpListener;

/// Returns distinct free TCP ports on localhost, excluding caller-reserved
/// ports.  Listeners stay open during selection and close before returning.
pub fn get_free_ports(count: i64, exclude_ports: &[i64]) -> Result<Vec<u16>, String> {
    get_free_ports_with(count, exclude_ports, || {
        let listener = TcpListener::bind(("localhost", 0)).map_err(|error| error.to_string())?;
        let port = listener
            .local_addr()
            .map_err(|error| error.to_string())?
            .port();
        Ok((listener, port))
    })
}

fn get_free_ports_with<L>(
    count: i64,
    exclude_ports: &[i64],
    mut listen: impl FnMut() -> Result<(L, u16), String>,
) -> Result<Vec<u16>, String> {
    let mut excluded = HashSet::new();
    for &port in exclude_ports {
        if !(1..=65535).contains(&port) {
            return Err(format!("excluded port must be between 1 and 65535: {port}"));
        }
        excluded.insert(port);
    }
    let available = 65535i64 - excluded.len() as i64;
    if count < 0 || count > available {
        return Err(format!(
            "requested port count exceeds the available range: {count}"
        ));
    }
    if count == 0 {
        return Ok(Vec::new());
    }

    let mut ports = Vec::with_capacity(count as usize);
    let mut listeners = Vec::new();
    while (ports.len() as i64) < count {
        let (listener, port) = listen()?;
        listeners.push(listener);
        let key = i64::from(port);
        if excluded.insert(key) {
            ports.push(port);
        }
    }
    // Dropping `listeners` closes every selected and rejected port before the
    // caller receives the result.
    drop(listeners);
    Ok(ports)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };

    struct FakeListener(Arc<AtomicBool>);

    impl Drop for FakeListener {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    #[test]
    fn returns_distinct_free_ports_excluding_reserved() {
        let ports = get_free_ports(8, &[18587, 18587, 9000]).unwrap();
        assert_eq!(ports.len(), 8);
        let mut seen: HashSet<u16> = [18587, 9000].into_iter().collect();
        for port in ports {
            assert!(port >= 1);
            assert!(seen.insert(port), "duplicate or excluded port {port}");
        }
    }

    #[test]
    fn holds_rejected_and_selected_listeners_until_selection_completes() {
        let flags: Vec<Arc<AtomicBool>> =
            (0..3).map(|_| Arc::new(AtomicBool::new(false))).collect();
        let queue = [18587u16, 50001, 50002];
        let closed_during_call = Arc::new(AtomicBool::new(false));
        let flags_for_closure = flags.clone();
        let check = closed_during_call.clone();
        let mut calls = 0usize;
        let ports = get_free_ports_with(2, &[18587], || {
            if calls > 0 && (0..calls).any(|index| flags_for_closure[index].load(Ordering::SeqCst))
            {
                check.store(true, Ordering::SeqCst);
            }
            let flag = flags_for_closure[calls].clone();
            let port = queue[calls];
            calls += 1;
            Ok((FakeListener(flag), port))
        })
        .unwrap();
        assert_eq!(ports, vec![50001, 50002]);
        assert!(!closed_during_call.load(Ordering::SeqCst));
        assert!(flags.iter().all(|flag| flag.load(Ordering::SeqCst)));
    }

    #[test]
    fn closes_listeners_on_error() {
        for first in [18587u16, 50001] {
            let flag = Arc::new(AtomicBool::new(false));
            let mut calls = 0;
            let result = get_free_ports_with(2, &[18587], || {
                calls += 1;
                if calls == 1 {
                    Ok((FakeListener(flag.clone()), first))
                } else {
                    Err("no more ports".into())
                }
            });
            assert_eq!(result.unwrap_err(), "no more ports");
            assert!(flag.load(Ordering::SeqCst));
        }
    }

    #[test]
    fn rejects_impossible_requests_before_listening() {
        for (count, exclude) in [
            (-1, vec![]),
            (65536, vec![]),
            (65535, vec![18587]),
            (1, vec![0]),
            (1, vec![-1]),
            (1, vec![65536]),
        ] {
            let mut listened = false;
            let result = get_free_ports_with(count, &exclude, || {
                listened = true;
                Ok(((), 1))
            });
            assert!(result.is_err());
            assert!(!listened, "request {count} {exclude:?}");
        }
    }

    #[test]
    fn zero_does_not_listen() {
        let mut listened = false;
        let ports = get_free_ports_with(0, &[], || {
            listened = true;
            Ok(((), 1))
        })
        .unwrap();
        assert!(ports.is_empty());
        assert!(!listened);
    }
}

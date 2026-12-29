use std::{
    collections::{BTreeMap, btree_map::Entry},
    sync::{Arc, RwLock},
};

/// A name is already registered.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
#[error("{0:?} is already registered")]
pub struct DuplicateName(pub String);

/// An instance-local, named registry of shared values or callable factories.
///
/// The caller chooses the value type, including trait objects such as
/// `dyn Fn(...) -> ... + Send + Sync`. Factories are invoked outside the lock.
pub struct FactoryRegistry<T: ?Sized> {
    entries: RwLock<BTreeMap<String, Arc<T>>>,
}

impl<T: ?Sized> Default for FactoryRegistry<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: ?Sized> FactoryRegistry<T> {
    pub fn new() -> Self {
        Self {
            entries: RwLock::new(BTreeMap::new()),
        }
    }

    pub fn register(&self, name: impl Into<String>, value: Arc<T>) -> Result<(), DuplicateName> {
        let name = name.into();
        let mut entries = self.entries.write().unwrap_or_else(|e| e.into_inner());
        match entries.entry(name) {
            Entry::Occupied(entry) => Err(DuplicateName(entry.key().clone())),
            Entry::Vacant(entry) => {
                entry.insert(value);
                Ok(())
            }
        }
    }

    pub fn get(&self, name: &str) -> Option<Arc<T>> {
        let entries = self.entries.read().unwrap_or_else(|e| e.into_inner());
        entries.get(name).cloned()
    }

    /// Returns a snapshot of the names in lexicographic order.
    pub fn names(&self) -> Vec<String> {
        let entries = self.entries.read().unwrap_or_else(|e| e.into_inner());
        entries.keys().cloned().collect()
    }
}

#[cfg(test)]
mod tests {
    use std::thread;

    use super::*;

    #[test]
    fn rejects_duplicates_and_supports_concurrent_factory_lookup() {
        type Factory = dyn Fn() -> u32 + Send + Sync;
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<FactoryRegistry<Factory>>();

        let registry = FactoryRegistry::<Factory>::default();
        registry.register("socks", Arc::new(|| 1080)).unwrap();
        registry.register("http", Arc::new(|| 8080)).unwrap();
        assert_eq!(
            registry.register("http", Arc::new(|| 1)),
            Err(DuplicateName("http".to_owned()))
        );
        assert_eq!(registry.names(), ["http", "socks"]);
        assert!(registry.get("missing").is_none());
        thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| assert_eq!(registry.get("http").unwrap()(), 8080));
            }
        });
    }
}

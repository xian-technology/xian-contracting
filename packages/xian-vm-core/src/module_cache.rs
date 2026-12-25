//! What the executions of one process derive from a contract's stored IR: its
//! decoded text and its validated module.
//!
//! Decoding, parsing and validating are pure: the same source bytes always
//! yield the same value or the same error, and a transaction pays for loading
//! a module whether or not a cache holds it. An execution therefore reuses the
//! value derived from byte-identical source instead of deriving it again. A
//! cached value is found only through its full source, so a deploy, an update
//! or a rollback that changes a contract's IR can never reach a stale value,
//! and what a cache holds (or evicts) never changes a result. Failures are not
//! cached; they are cheap to repeat.
use crate::{IrValidationError, ValidatedModuleIr};
use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError};

/// Contracts a cache keeps at most; the least recently used one is evicted
/// first.
const MAX_CONTRACTS: usize = 512;
/// Source a cache keeps at most, in bytes. A value from larger source is not
/// kept. A parsed module takes about 14 bytes of memory per byte of its text
/// and a decoded text at most one per stored byte, so this bounds both caches
/// to some 280 MB: about as much as one transaction may load.
const MAX_SOURCE_BYTES: usize = 16 << 20;

struct Derived<V> {
    source: Box<[u8]>,
    value: V,
    last_used: u64,
}

/// Values derived from contracts' source bytes, by contract name.
pub(crate) struct SourceCache<V> {
    entries: HashMap<String, Derived<V>>,
    max_contracts: usize,
    max_source_bytes: usize,
    source_bytes: usize,
    clock: u64,
}

impl<V: Clone> SourceCache<V> {
    fn new(max_contracts: usize, max_source_bytes: usize) -> Self {
        Self {
            entries: HashMap::new(),
            max_contracts,
            max_source_bytes,
            source_bytes: 0,
            clock: 0,
        }
    }

    /// The value kept for contract `name`, if it comes from exactly `source`.
    pub(crate) fn get(&mut self, name: &str, source: &[u8]) -> Option<V> {
        self.clock += 1;
        let derived = self.entries.get_mut(name)?;
        (*derived.source == *source).then(|| {
            derived.last_used = self.clock;
            derived.value.clone()
        })
    }

    pub(crate) fn keep(&mut self, name: &str, source: &[u8], value: V) {
        self.forget(name);
        if source.len() > self.max_source_bytes {
            return;
        }
        while self.entries.len() >= self.max_contracts
            || self.source_bytes + source.len() > self.max_source_bytes
        {
            self.evict_least_recently_used();
        }
        self.source_bytes += source.len();
        self.entries.insert(
            name.to_owned(),
            Derived {
                source: source.into(),
                value,
                last_used: self.clock,
            },
        );
    }

    fn forget(&mut self, name: &str) {
        if let Some(removed) = self.entries.remove(name) {
            self.source_bytes -= removed.source.len();
        }
    }

    fn evict_least_recently_used(&mut self) {
        let oldest = self
            .entries
            .iter()
            .min_by_key(|(_, derived)| derived.last_used)
            .map(|(name, _)| name.clone());
        if let Some(name) = oldest {
            self.forget(&name);
        }
    }
}

impl SourceCache<ValidatedModuleIr> {
    /// The module parsed from `ir_json`, the IR stored for contract `name`.
    fn module(
        &mut self,
        name: &str,
        ir_json: &str,
    ) -> Result<ValidatedModuleIr, IrValidationError> {
        if let Some(module) = self.get(name, ir_json.as_bytes()) {
            return Ok(module);
        }
        let module = ValidatedModuleIr::parse(ir_json)?;
        self.keep(name, ir_json.as_bytes(), module.clone());
        Ok(module)
    }
}

type Shared<V> = LazyLock<Mutex<SourceCache<V>>>;

const fn shared<V: Clone>() -> Shared<V> {
    LazyLock::new(|| Mutex::new(SourceCache::new(MAX_CONTRACTS, MAX_SOURCE_BYTES)))
}

fn lock<V>(cache: &Mutex<SourceCache<V>>) -> MutexGuard<'_, SourceCache<V>> {
    cache.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The process-wide module parsed from `ir_json`.
pub(crate) fn shared_module(
    name: &str,
    ir_json: &str,
) -> Result<ValidatedModuleIr, IrValidationError> {
    static MODULES: Shared<ValidatedModuleIr> = shared();
    lock(&MODULES).module(name, ir_json)
}

/// The process-wide IR texts decoded from stored bytes.
pub(crate) fn shared_texts() -> MutexGuard<'static, SourceCache<Arc<str>>> {
    static TEXTS: Shared<Arc<str>> = shared();
    lock(&TEXTS)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse_module_ir;

    fn same(left: &ValidatedModuleIr, right: &ValidatedModuleIr) -> bool {
        Arc::ptr_eq(&left.shared(), &right.shared())
    }
    use serde_json::json;

    fn ir(name: &str, docstring: &str) -> String {
        json!({
            "ir_version": "xian_ir_v1",
            "vm_profile": "xian_vm_v2",
            "host_catalog_version": "xian_vm_v1_host_v1",
            "module_name": name,
            "source_hash": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "docstring": docstring,
            "imports": [],
            "global_declarations": [],
            "functions": [],
            "module_body": [],
            "host_dependencies": []
        })
        .to_string()
    }

    #[test]
    fn identical_text_reuses_the_parsed_module() {
        let mut cache = SourceCache::new(4, 1 << 20);
        let text = ir("con_a", "v1");

        let first = cache.module("con_a", &text).unwrap();
        let second = cache.module("con_a", &text.clone()).unwrap();

        assert!(same(&first, &second));
        assert_eq!(*first, parse_module_ir(&text).unwrap());
    }

    #[test]
    fn changed_text_for_a_contract_is_parsed_again() {
        let mut cache = SourceCache::new(4, 1 << 20);
        let old = cache.module("con_a", &ir("con_a", "v1")).unwrap();

        let new = cache.module("con_a", &ir("con_a", "v2")).unwrap();
        let back = cache.module("con_a", &ir("con_a", "v1")).unwrap();

        assert_eq!(new.docstring.as_deref(), Some("v2"));
        assert_eq!(back.docstring.as_deref(), Some("v1"));
        assert!(!same(&old, &back));
        assert_eq!(cache.entries.len(), 1);
        assert_eq!(cache.source_bytes, ir("con_a", "v1").len());
    }

    #[test]
    fn invalid_text_fails_like_a_fresh_parse_every_time() {
        let mut cache = SourceCache::new(4, 1 << 20);
        let valid = cache.module("con_a", &ir("con_a", "v1")).unwrap();
        let invalid = ir("con_a", "v1").replace("xian_ir_v1", "xian_ir_v0");

        let error = cache.module("con_a", &invalid).unwrap_err();

        assert_eq!(error, parse_module_ir(&invalid).unwrap_err());
        assert_eq!(cache.module("con_a", &invalid).unwrap_err(), error);
        assert_eq!(cache.source_bytes, ir("con_a", "v1").len());
        assert!(same(
            &cache.module("con_a", &ir("con_a", "v1")).unwrap(),
            &valid
        ));
    }

    #[test]
    fn the_least_recently_used_module_is_evicted_at_the_count_limit() {
        let names: Vec<_> = (0..16).map(|index| format!("con_{index}")).collect();
        let mut cache = SourceCache::new(names.len(), 1 << 20);
        let read =
            |cache: &mut SourceCache<_>, name: &str| cache.module(name, &ir(name, "text")).unwrap();
        let modules: Vec<_> = names.iter().map(|name| read(&mut cache, name)).collect();
        for (name, module) in names
            .iter()
            .zip(&modules)
            .filter(|(name, _)| *name != "con_7")
        {
            assert!(same(module, &read(&mut cache, name)));
        }

        read(&mut cache, "con_new");

        assert_eq!(cache.entries.len(), names.len());
        assert!(!cache.entries.contains_key("con_7"));
    }

    #[test]
    fn the_text_limit_bounds_what_is_kept() {
        let size = ir("con_a", "a").len();
        let mut cache = SourceCache::new(8, 2 * size);
        cache.module("con_a", &ir("con_a", "a")).unwrap();
        cache.module("con_b", &ir("con_b", "b")).unwrap();
        cache.module("con_c", &ir("con_c", "c")).unwrap();
        assert_eq!(cache.entries.len(), 2);
        assert_eq!(cache.source_bytes, 2 * size);

        let mut exact = SourceCache::new(8, size);
        exact.module("con_a", &ir("con_a", "a")).unwrap();
        assert_eq!(exact.source_bytes, size);

        let oversized = ir("con_big", &"x".repeat(2 * size));
        let module = cache.module("con_big", &oversized).unwrap();

        assert_eq!(module.module_name, "con_big");
        assert!(cache.entries.get("con_big").is_none());
        assert_eq!(cache.entries.len(), 2);
    }

    #[test]
    fn the_shared_cache_parses_like_parse_module_ir() {
        let text = ir("con_shared_probe", "shared");

        let first = shared_module("con_shared_probe", &text).unwrap();
        let second = shared_module("con_shared_probe", &text).unwrap();

        assert!(same(&first, &second));
        assert_eq!(*first, parse_module_ir(&text).unwrap());
    }
}

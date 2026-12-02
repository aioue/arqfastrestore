// SPDX-License-Identifier: MIT
//! Persistent tree cache backed by a [redb] database.
//!
//! Each entry maps a tree blob identifier (SHA256 hex string) to a serialized
//! [`Tree`] struct (using `bitcode` for compact, fast encoding). A cache hit
//! replaces the read → decrypt → decompress → parse pipeline with a single
//! local key-value lookup.
//!
//! ## Performance
//! - **First run**: cache is populated on the fly; negligible overhead.
//! - **Subsequent runs**: 22,000+ SMB round-trips → 22,000 local redb lookups.
//!   Tree walk time drops from 30+ minutes to seconds.
//!
//! ## Crash safety
//! redb is ACID. A partial/interrupted first run leaves a valid, partially
//! populated cache. The next run will hit for already-walked trees and miss for
//! the rest, resuming transparently.
//!
//! ## Write batching
//! A durable redb commit is a full flush (about 5 ms on macOS), so committing
//! once per tree made a cold walk of 81k trees take 7 minutes. [`TreeCache::put`]
//! therefore commits with `Durability::None` (visible to `get` immediately, but
//! not yet on disk) and makes everything durable with one flushing commit every
//! [`DURABLE_EVERY`] puts, on [`TreeCache::flush`] and on drop. After a crash
//! the newest entries may be missing, which for a cache only costs a re-read.

use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};

use anyhow::{Context, Result};
use redb::{Database, Durability, TableDefinition};
use tracing::warn;

use crate::format::arq7::Tree;

const TREE_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("trees");

/// Number of non-durable puts after which one durable commit persists them all.
///
/// Bounds how much redb keeps in memory (non-durable commits do not free pages)
/// and how many entries a crash can lose.
const DURABLE_EVERY: usize = 2000;

/// Persistent disk-backed cache of parsed [`Tree`] structs.
pub struct TreeCache {
    db: Database,
    /// Puts committed with `Durability::None` since the last durable commit.
    unflushed: AtomicUsize,
    /// Number of cache hits during this session.
    hits: AtomicUsize,
    /// Number of cache misses during this session.
    misses: AtomicUsize,
}

impl TreeCache {
    /// Open (or create) the cache database at `path`.
    ///
    /// The parent directory must already exist.
    pub fn open(path: &Path) -> Result<Self> {
        let db = Database::create(path)
            .with_context(|| format!("opening tree cache at {}", path.display()))?;
        Ok(Self {
            db,
            unflushed: AtomicUsize::new(0),
            hits: AtomicUsize::new(0),
            misses: AtomicUsize::new(0),
        })
    }

    /// Look up a tree by its blob identifier. Returns `None` on miss or error.
    pub fn get(&self, tree_id: &str) -> Option<Tree> {
        let txn = self.db.begin_read().ok()?;
        let table = txn.open_table(TREE_TABLE).ok()?;
        let guard = table.get(tree_id).ok()??;
        let tree: Tree = bitcode::deserialize(guard.value()).ok()?;
        self.hits.fetch_add(1, Ordering::Relaxed);
        Some(tree)
    }

    /// Store a tree in the cache. Non-fatal on failure (warns instead).
    pub fn put(&self, tree_id: &str, tree: &Tree) {
        if let Err(e) = self.put_inner(tree_id, tree) {
            warn!("tree cache write failed for {tree_id}: {e:#}");
        }
        self.misses.fetch_add(1, Ordering::Relaxed);
    }

    fn put_inner(&self, tree_id: &str, tree: &Tree) -> Result<()> {
        let encoded = bitcode::serialize(tree).context("serializing tree for cache")?;
        let mut txn = self
            .db
            .begin_write()
            .context("beginning cache write transaction")?;
        // No flush here: see "Write batching" in the module docs.
        txn.set_durability(Durability::None);
        {
            let mut table = txn.open_table(TREE_TABLE).context("opening tree table")?;
            table
                .insert(tree_id, encoded.as_slice())
                .context("inserting tree into cache")?;
        }
        txn.commit().context("committing cache write transaction")?;
        if self.unflushed.fetch_add(1, Ordering::Relaxed) + 1 >= DURABLE_EVERY {
            self.flush()?;
        }
        Ok(())
    }

    /// Make every entry written so far durable (one flushing commit).
    ///
    /// Call after a walk; also runs on drop. A durable commit persists all
    /// earlier non-durable commits, so an empty transaction is enough. Safe to
    /// call from several threads: redb serialises write transactions.
    pub fn flush(&self) -> Result<()> {
        // Reset first so concurrent puts arriving during the commit count
        // towards the next batch rather than being forgotten.
        if self.unflushed.swap(0, Ordering::Relaxed) == 0 {
            return Ok(());
        }
        let txn = self
            .db
            .begin_write()
            .context("beginning cache flush transaction")?;
        txn.commit().context("committing cache flush transaction")?;
        Ok(())
    }

    /// Store multiple trees in the cache in a single write transaction.
    ///
    /// Much faster than calling [`put`] in a loop because redb only calls
    /// `fdatasync()` once per transaction instead of once per tree.
    #[allow(dead_code)]
    pub fn put_batch(&self, entries: &[(&str, &Tree)]) {
        if entries.is_empty() {
            return;
        }
        if let Err(e) = self.put_batch_inner(entries) {
            warn!(
                "tree cache batch write failed ({} entries): {e:#}",
                entries.len()
            );
        }
        self.misses.fetch_add(entries.len(), Ordering::Relaxed);
    }

    fn put_batch_inner(&self, entries: &[(&str, &Tree)]) -> Result<()> {
        let txn = self
            .db
            .begin_write()
            .context("beginning cache batch write transaction")?;
        {
            let mut table = txn.open_table(TREE_TABLE).context("opening tree table")?;
            for (tree_id, tree) in entries {
                let encoded = bitcode::serialize(tree)
                    .with_context(|| format!("serializing tree {tree_id} for cache"))?;
                table
                    .insert(*tree_id, encoded.as_slice())
                    .with_context(|| format!("inserting tree {tree_id} into cache"))?;
            }
        }
        txn.commit()
            .context("committing cache batch write transaction")?;
        self.unflushed.store(0, Ordering::Relaxed);
        Ok(())
    }

    /// Store multiple trees in the cache given pre-serialized byte blobs.
    ///
    /// Callers that have already serialized trees (e.g. to avoid holding large
    /// `Tree` structs in memory) can use this to flush without re-serializing.
    /// One `fdatasync` per call.
    pub fn put_batch_raw(&self, entries: &[(String, Vec<u8>)]) {
        if entries.is_empty() {
            return;
        }
        if let Err(e) = self.put_batch_raw_inner(entries) {
            warn!(
                "tree cache raw batch write failed ({} entries): {e:#}",
                entries.len()
            );
        }
        self.misses.fetch_add(entries.len(), Ordering::Relaxed);
    }

    fn put_batch_raw_inner(&self, entries: &[(String, Vec<u8>)]) -> Result<()> {
        // Chunked non-durable commits, like `put_inner`: one durable commit for
        // a whole snapshot's trees kept every page dirty in memory, and
        // flushing per chunk keeps the same durable cadence as `put`.
        for chunk in entries.chunks(DURABLE_EVERY) {
            let mut txn = self
                .db
                .begin_write()
                .context("beginning cache raw batch write transaction")?;
            txn.set_durability(Durability::None);
            {
                let mut table = txn.open_table(TREE_TABLE).context("opening tree table")?;
                for (tree_id, encoded) in chunk {
                    table
                        .insert(tree_id.as_str(), encoded.as_slice())
                        .with_context(|| format!("inserting tree {tree_id} into cache"))?;
                }
            }
            txn.commit()
                .context("committing cache raw batch write transaction")?;
            if self.unflushed.fetch_add(chunk.len(), Ordering::Relaxed) + chunk.len()
                >= DURABLE_EVERY
            {
                self.flush()?;
            }
        }
        Ok(())
    }

    /// Print cache statistics to stderr in `key=value` format.
    pub fn print_stats(&self) {
        let hits = self.hits.load(Ordering::Relaxed);
        let misses = self.misses.load(Ordering::Relaxed);
        let total = hits + misses;
        if total == 0 {
            return;
        }
        let hit_pct = (hits * 100) / total;
        eprintln!("tree_cache.hits={hits} misses={misses} hit_pct={hit_pct}");
    }
}

impl Drop for TreeCache {
    fn drop(&mut self) {
        if let Err(e) = self.flush() {
            warn!("tree cache final flush failed: {e:#}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::format::arq7::{BlobLoc, Tree};
    use tempfile::tempdir;

    #[allow(dead_code)]
    fn make_blob_loc(id: &str) -> BlobLoc {
        BlobLoc {
            identifier: id.to_owned(),
            is_packed: false,
            is_large_pack: false,
            relative_path: None,
            offset: 0,
            length: 10,
            stretch_encryption_key: true,
            compression_type: 0,
            is_arq5_pack_entry: false,
        }
    }

    fn make_tree() -> Tree {
        Tree {
            version: 2,
            nodes: vec![],
        }
    }

    #[test]
    fn miss_on_empty_cache() {
        let dir = tempdir().unwrap();
        let cache = TreeCache::open(&dir.path().join("cache.redb")).unwrap();
        assert!(cache.get("nonexistent").is_none());
    }

    #[test]
    fn put_then_get_roundtrip() {
        let dir = tempdir().unwrap();
        let cache = TreeCache::open(&dir.path().join("cache.redb")).unwrap();
        let tree = make_tree();
        cache.put("abc123", &tree);
        let retrieved = cache.get("abc123").expect("should be a cache hit");
        assert_eq!(retrieved.version, 2);
        assert!(retrieved.nodes.is_empty());
    }

    #[test]
    fn cache_persists_across_open() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("cache.redb");
        {
            let cache = TreeCache::open(&path).unwrap();
            cache.put("key1", &make_tree());
        }
        // Re-open — data should survive
        let cache2 = TreeCache::open(&path).unwrap();
        assert!(cache2.get("key1").is_some());
    }

    #[test]
    fn many_puts_persist_after_drop_and_flush() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("cache.redb");
        let n = DURABLE_EVERY * 2 + 17; // crosses the periodic durable commit twice
        {
            let cache = TreeCache::open(&path).unwrap();
            for i in 0..n {
                cache.put(&format!("k{i}"), &make_tree());
                // Visible on the same handle immediately, flushed or not.
                assert!(cache.get(&format!("k{i}")).is_some());
            }
        }
        let cache = TreeCache::open(&path).unwrap();
        for i in 0..n {
            assert!(cache.get(&format!("k{i}")).is_some(), "k{i} lost");
        }
        // Explicit flush is idempotent and leaves data readable.
        cache.put("extra", &make_tree());
        cache.flush().unwrap();
        cache.flush().unwrap();
        assert!(cache.get("extra").is_some());
    }

    #[test]
    fn concurrent_puts_are_all_kept() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("cache.redb");
        {
            let cache = TreeCache::open(&path).unwrap();
            std::thread::scope(|s| {
                for t in 0..4 {
                    let cache = &cache;
                    s.spawn(move || {
                        for i in 0..100 {
                            cache.put(&format!("t{t}-{i}"), &make_tree());
                        }
                    });
                }
            });
        }
        let cache = TreeCache::open(&path).unwrap();
        for t in 0..4 {
            for i in 0..100 {
                assert!(cache.get(&format!("t{t}-{i}")).is_some());
            }
        }
    }

    #[test]
    fn get_missing_returns_none() {
        let dir = tempdir().unwrap();
        let cache = TreeCache::open(&dir.path().join("cache.redb")).unwrap();
        cache.put("key1", &make_tree());
        assert!(cache.get("key_does_not_exist").is_none());
    }
}

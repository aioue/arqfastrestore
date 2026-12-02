// SPDX-License-Identifier: MIT
//! Scan command: walk all snapshots across all backup folders, collect file
//! metadata, deduplicate by content SHA, and emit a CSV for user review.
//!
//! ## What scan does
//!
//! For each backup folder (plan) in the backup root, scan walks every snapshot
//! (backup record) and every file in its tree.  It collects:
//!
//! - `path`            — the original file path
//! - `size_bytes`      — file size
//! - `mtime`           — last-modified timestamp (ISO 8601)
//! - `blob_sha`        — SHA of the first data blob (content fingerprint)
//! - `backup_uuid`     — UUID of the backup folder
//! - `snapshot_ts`     — Unix timestamp of the snapshot this file came from
//!
//! After walking all snapshots, it groups rows by `blob_sha`:
//!
//! - **Same blob_sha** → one CSV row.  `first_seen`/`last_seen` span the
//!   earliest/latest snapshots containing this exact content.  `snapshot_count`
//!   is the exact number of snapshots that contained it.  `sources` is a
//!   deduplicated, semicolon-separated list of backup UUIDs that hold this blob.
//!
//! - **Same path, different blob_sha** → separate rows (content changed
//!   between snapshots).
//!
//! - **Empty files** (no data blobs, size 0) are emitted with an empty
//!   `blob_sha`.  `restore-from-csv` matches an empty `blob_sha` by path alone
//!   and the restore engine writes a zero-byte file for a node without blobs.
//!
//! The output CSV has an empty `action` column for the user to fill in:
//!   `restore` / `skip` / `latest` / `largest` / `all`
//!
//! ## Glob filter
//!
//! `--filter` accepts a comma-separated list of glob patterns applied to the
//! **filename** component (not the full path).  For example:
//! `--filter '*.mov,*.mp4,*.jpg'` will only emit rows for files whose name
//! matches one of those patterns.  If `--filter` is omitted, all files are
//! included.
//!
//! ## Exact counts without re-reading trees
//!
//! A tree identifier depends only on a directory's content, so an unchanged
//! directory has the same identifier in every snapshot.  Re-reading it would
//! cost storage I/O, so each (tree identifier, path) node is walked only the
//! first time it is reached within a backup folder.  Every later snapshot that
//! reaches an already-walked node records a *skipped visit* on it (count plus
//! earliest/latest snapshot time) and does not descend.  After the folder's
//! last snapshot the skipped visits are pushed down the in-memory node graph
//! (parents before children) onto the file rows, which makes `snapshot_count`,
//! `first_seen` and `last_seen` exact.  The path is part of the node key so the
//! same content at a second path (a copied or renamed directory) is walked too,
//! and read from storage again.
//!
//! ## Memory optimizations
//!
//! - **Compact SHA**: blob identifiers are stored as `[u8; 32]` (32 bytes)
//!   rather than a 64-char hex `String` (88 bytes). Hex encoding only happens
//!   at CSV-output time.
//! - **String interning**: `source_root`, `computer_name`, `backup_name`, and
//!   backup UUIDs appear in every `Accum` entry but have only 5–20 unique
//!   values across an entire scan.  A `StringPool` stores one copy of each
//!   and replaces per-entry `String` fields with `u16` indices.
//! - **jemalloc**: declared in `main.rs`; returns freed pages to the OS
//!   aggressively, avoiding glibc arena growth during millions of small allocs.

use std::collections::HashMap;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result};
use tracing::warn;

use crate::format::arq7::{BlobLoc, Node};
use crate::restore::TreeParseFn;
use crate::storage::{BlobReader, DecryptFn};

/// Map from folder UUID → decryption function for that backup set.
///
/// Different backup sets may be encrypted with different keys.  Using a per-UUID
/// map ensures each set's tree blobs are decrypted with the correct key.
pub type DecryptMap = HashMap<String, DecryptFn>;

// ---------------------------------------------------------------------------
// String pool — intern repeated metadata strings
// ---------------------------------------------------------------------------

/// A compact string interner.  Each unique string is stored exactly once;
/// callers receive a `u16` index (supports up to 65,535 unique strings —
/// far more than the 5–20 distinct metadata values we expect in practice).
struct StringPool {
    strings: Vec<String>,
    index: HashMap<String, u16>,
}

impl StringPool {
    fn new() -> Self {
        Self {
            strings: Vec::new(),
            index: HashMap::new(),
        }
    }

    /// Return the index for `s`, inserting it if not already present.
    fn intern(&mut self, s: &str) -> u16 {
        if let Some(&idx) = self.index.get(s) {
            return idx;
        }
        let idx = self.strings.len() as u16;
        self.strings.push(s.to_owned());
        self.index.insert(s.to_owned(), idx);
        idx
    }

    /// Retrieve the string for an index.
    fn get(&self, idx: u16) -> &str {
        &self.strings[idx as usize]
    }
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Header row of the scan CSV.  `restore-from-csv` finds columns by name, so
/// the order here is for humans.
pub(crate) const CSV_HEADER: &str = "source_root,computer_name,backup_name,path,size_bytes,mtime,blob_sha,sources,first_seen,last_seen,snapshot_count,path_count,sha_count,action";

/// Configuration for a scan run.
pub struct ScanConfig {
    /// Root path of the backup storage (parent of all plan UUID directories).
    /// Used as the default for any folder UUID not in `storage_root_map`.
    pub storage_root: PathBuf,
    /// Per-folder-UUID storage roots.  Arq5 backup sets use the UUID directory
    /// itself as the storage root (BlobLoc paths are relative to it), while
    /// Arq7 sets use the parent.  Any UUID absent from this map falls back to
    /// `storage_root`.
    pub storage_root_map: HashMap<String, PathBuf>,
    /// Per-folder-UUID decryption functions.  Each backup set may have a
    /// different encryption key; the map ensures the correct key is used for
    /// each UUID's tree blobs.  An absent entry means no decryption is needed.
    pub decrypt_map: DecryptMap,
    /// Default tree-parse function (used when folder UUID is absent from
    /// `parse_tree_map`).
    pub parse_tree: TreeParseFn,
    /// Per-folder-UUID tree-parse functions.  Arq5 buckets require a custom
    /// parse_tree that resolves pack indexes for that bucket; Arq7 folders
    /// share a single generic parser.  Any UUID absent from this map falls
    /// back to `parse_tree`.
    pub parse_tree_map: HashMap<String, TreeParseFn>,
    /// Comma-separated glob patterns to filter by filename.  `None` = all files.
    pub filter: Option<String>,
    /// If true, skip directory entries (they have no blob_sha).
    #[allow(dead_code)]
    pub files_only: bool,
}

/// Compact SHA-256 representation: 32 bytes instead of a 64-char hex String.
///
/// This halves the per-entry cost of storing the content fingerprint.
type Sha256 = [u8; 32];

/// Incremental accumulator for a unique (path, blob_sha) pair.
///
/// `path` and `blob_sha` are NOT stored here — they live as the HashMap key,
/// so `into_iter()` at materialization time gives us ownership without cloning.
/// All repeated metadata strings are stored as `u16` indices into a `StringPool`.
struct Accum {
    /// Stable index of this row, assigned on insert.  The visit graph refers to
    /// rows by this `u32` instead of by (path, sha) key.
    row_id: u32,
    size_bytes: u64,
    mtime_sec: i64,
    /// Interned index into `StringPool` for the `source_root` value.
    source_root_idx: u16,
    /// Interned index into `StringPool` for `computer_name`.
    computer_name_idx: u16,
    /// Interned index into `StringPool` for `backup_name`.
    backup_name_idx: u16,
    /// Interned indices into `StringPool` for each backup UUID that holds
    /// this blob.  At most ~20 backup sets, so a small Vec is fine.
    uuid_idxs: Vec<u16>,
    first_seen: u64,
    last_seen: u64,
    snapshot_count: usize,
}

/// Fingerprint stored for a file with no data blobs (an empty file).  Written
/// to the CSV as an empty `blob_sha`; a real SHA never is all zeros.
const EMPTY_FILE_SHA: Sha256 = [0u8; 32];

/// Visits of a node (or of an ancestor) that were skipped because the node had
/// already been walked: how many, and the earliest and latest snapshot time.
#[derive(Clone, Copy, Default)]
struct Skips {
    count: u32,
    min_ts: u64,
    max_ts: u64,
}

impl Skips {
    fn record(&mut self, ts: u64) {
        self.merge(Skips {
            count: 1,
            min_ts: ts,
            max_ts: ts,
        });
    }

    fn merge(&mut self, other: Skips) {
        if other.count == 0 {
            return;
        }
        if self.count == 0 {
            *self = other;
            return;
        }
        self.count += other.count;
        self.min_ts = self.min_ts.min(other.min_ts);
        self.max_ts = self.max_ts.max(other.max_ts);
    }
}

/// One directory (tree identifier at a path) walked for a backup folder.
///
/// Memory per node: 24 bytes of `Skips`, 4 of depth, two `Vec` headers (48),
/// plus 4 bytes per direct file row and per child edge.  The key (tree id and
/// path strings) lives in `VisitGraph::index`.
struct VisitNode {
    /// Number of path components; a child is always one deeper than its parent.
    depth: u32,
    /// Rows of the files directly in this directory that passed the filter.
    files: Vec<u32>,
    /// Subdirectory nodes reached through this directory.
    children: Vec<u32>,
    /// Visits that found this node already walked.
    own_skips: Skips,
}

/// The paths at which one tree id was walked, with each path's node index.
///
/// Most tree ids are walked at a single path, so that case stores just the
/// path; only a tree id seen at several paths (e.g. an empty directory, or the
/// same content under many parents) gets a hash map.
enum PathNodes {
    One(String, u32),
    Many(HashMap<String, u32>),
}

/// The directories walked for one backup folder, keyed by (tree id, path).
#[derive(Default)]
struct VisitGraph {
    /// tree id → paths walked → node index.  Both lookups are hashed and take
    /// `&str`, and equality is always on the full strings (no hash-only match),
    /// so a lookup allocates nothing.  Each path string is stored once.
    index: HashMap<String, PathNodes>,
    nodes: Vec<VisitNode>,
}

impl VisitGraph {
    fn lookup(&self, tree_id: &str, path: &str) -> Option<u32> {
        match self.index.get(tree_id)? {
            PathNodes::One(p, idx) => (p == path).then_some(*idx),
            PathNodes::Many(m) => m.get(path).copied(),
        }
    }

    /// Record a newly walked node.  The caller must have found `lookup` empty
    /// for this (tree id, path); inserting a duplicate would shadow the old node.
    fn insert(&mut self, tree_id: &str, path: &str, depth: u32) -> u32 {
        let idx = self.nodes.len() as u32;
        self.nodes.push(VisitNode {
            depth,
            files: Vec::new(),
            children: Vec::new(),
            own_skips: Skips::default(),
        });
        match self.index.get_mut(tree_id) {
            None => {
                self.index
                    .insert(tree_id.to_owned(), PathNodes::One(path.to_owned(), idx));
            }
            Some(entry) => {
                if let PathNodes::One(p, i) = entry {
                    let first = HashMap::from([(std::mem::take(p), *i)]);
                    *entry = PathNodes::Many(first);
                }
                if let PathNodes::Many(m) = entry {
                    m.insert(path.to_owned(), idx);
                }
            }
        }
        idx
    }
}

/// Push every node's skipped visits down onto the file rows below it.
///
/// A skipped node's descendants were not walked in that snapshot, and a node is
/// reached at most once per snapshot, so each snapshot is counted exactly once
/// per row.  Nodes are processed parents-before-children by depth; a node can
/// have several parents (the same subdirectory under two versions of its parent
/// directory) and then inherits from all of them, which is still exact because
/// each snapshot reached it through exactly one.
///
/// Temporary memory: one 24-byte `Skips` per node plus a 4-byte order entry.
/// Rows that were never walked (a tree that failed to read) have no node and
/// are not counted for that snapshot.
fn apply_skipped_visits(graph: &VisitGraph, dedup: &mut HashMap<(String, Sha256), Accum>) {
    if graph.nodes.iter().all(|n| n.own_skips.count == 0) {
        return;
    }
    let mut rows: Vec<Option<&mut Accum>> = (0..dedup.len()).map(|_| None).collect();
    for accum in dedup.values_mut() {
        let slot = accum.row_id as usize;
        rows[slot] = Some(accum);
    }

    let mut inherited = vec![Skips::default(); graph.nodes.len()];
    let mut order: Vec<u32> = (0..graph.nodes.len() as u32).collect();
    order.sort_unstable_by_key(|&i| graph.nodes[i as usize].depth);

    for idx in order {
        let node = &graph.nodes[idx as usize];
        let mut total = inherited[idx as usize];
        total.merge(node.own_skips);
        if total.count == 0 {
            continue;
        }
        for &row_id in &node.files {
            if let Some(accum) = rows[row_id as usize].as_deref_mut() {
                accum.snapshot_count += total.count as usize;
                accum.first_seen = accum.first_seen.min(total.min_ts);
                accum.last_seen = accum.last_seen.max(total.max_ts);
            }
        }
        for &child in &node.children {
            inherited[child as usize].merge(total);
        }
    }
}

/// One deduplicated output row.
#[derive(Debug)]
pub struct ScanRow {
    pub source_root: String,
    pub computer_name: String,
    pub backup_name: String,
    pub path: String,
    pub size_bytes: u64,
    pub mtime: String,
    pub blob_sha: String,
    /// Semicolon-separated list of backup folder UUIDs that contain this blob.
    pub sources: String,
    pub first_seen: u64,
    pub last_seen: u64,
    pub snapshot_count: usize,
    /// How many rows share the same `path` (content changed over time).
    pub path_count: usize,
    /// How many rows share the same `blob_sha` (same content, different names/locations).
    pub sha_count: usize,
    pub action: String,
}

/// Walk all backup folders, collect file metadata from every snapshot, and
/// write deduplicated CSV rows to `out`.
///
/// Memory is bounded to the number of unique (path, blob_sha) pairs — not
/// the total observations across all snapshots.  Each observation is merged
/// into the in-memory map immediately and then discarded.
pub fn run_scan<W: Write>(
    config: &ScanConfig,
    folders: &[(String, String, Vec<crate::format::arq7::BackupRecord>)],
    plan_meta: &HashMap<String, (String, String)>,
    out: &mut W,
) -> Result<()> {
    let is_tty = {
        use std::io::IsTerminal;
        std::io::stderr().is_terminal()
    };

    // Write CSV header — source_root first per user request.
    writeln!(out, "{CSV_HEADER}")?;

    // Incremental dedup map: (path, Sha256) → Accum.
    // Merging happens inline as each file is visited — no Vec<Observation>.
    let mut dedup: HashMap<(String, Sha256), Accum> = HashMap::new();

    // String pool for metadata fields shared across many entries.
    let mut pool = StringPool::new();

    // Trees are read straight from the backup, with no persistent tree cache.
    // Measured on a 431 GB plan (172 snapshots, filter "*.gitkeep"): 208 s
    // without a cache, 5399 s with a cold redb cache and 1798 s with a warm
    // one, same rows. The cache I/O costs more than re-reading the trees.
    let total_snapshots: usize = folders.iter().map(|(_, _, recs)| recs.len()).sum();
    let mut snap_idx = 0usize;

    for (folder_uuid, local_path, records) in folders {
        let (computer_name, backup_name) = plan_meta
            .get(folder_uuid.as_str())
            .cloned()
            .unwrap_or_default();
        // Reset per folder: nodes are only shared between snapshots of one
        // folder, and the skipped visits are applied once the folder is done.
        let mut graph = VisitGraph::default();
        for record in records {
            snap_idx += 1;
            if !is_tty {
                eprintln!(
                    "scan: snapshot {snap_idx}/{total_snapshots} uuid={folder_uuid} ts={} unique_so_far={}",
                    record.timestamp,
                    dedup.len(),
                );
            } else {
                eprint!(
                    "\rscan: {snap_idx}/{total_snapshots} snapshots  {} unique files    ",
                    dedup.len(),
                );
            }

            let root_loc = match &record.root_tree_blob_loc {
                Some(loc) => loc.clone(),
                None => {
                    warn!(
                        "skipping snapshot ts={}: no root_tree_blob_loc",
                        record.timestamp
                    );
                    continue;
                }
            };

            let storage_root = config
                .storage_root_map
                .get(folder_uuid.as_str())
                .unwrap_or(&config.storage_root);
            let storage: Arc<dyn crate::storage::Storage> =
                Arc::new(crate::storage::LocalStorage::new(storage_root));
            let decrypt = config.decrypt_map.get(folder_uuid.as_str()).cloned();
            let blob_reader = BlobReader::new(storage, decrypt);

            let parse_tree = config
                .parse_tree_map
                .get(folder_uuid.as_str())
                .unwrap_or(&config.parse_tree);

            let collect_result = collect_into_map(
                &blob_reader,
                &root_loc,
                "",
                0,
                parse_tree,
                folder_uuid,
                local_path,
                &computer_name,
                &backup_name,
                record.timestamp,
                config.filter.as_deref(),
                &mut dedup,
                &mut pool,
                &mut graph,
            );

            if let Err(e) = collect_result {
                warn!(
                    "scan: error walking snapshot ts={}: {e:#}",
                    record.timestamp
                );
            }
        }

        apply_skipped_visits(&graph, &mut dedup);
    }

    if is_tty {
        eprintln!(); // newline after \r progress
    }

    eprintln!(
        "scan: {} unique (path, blob) pairs across {} snapshots",
        dedup.len(),
        total_snapshots
    );

    // Materialise and sort. Using into_iter() gives ownership of (path, sha)
    // keys without an extra clone — path lives in the key, not duplicated in Accum.
    let mut rows: Vec<ScanRow> = dedup
        .into_iter()
        .map(|((path, sha), a)| {
            let mut uuid_strs: Vec<&str> = a.uuid_idxs.iter().map(|&idx| pool.get(idx)).collect();
            uuid_strs.sort();
            ScanRow {
                source_root: pool.get(a.source_root_idx).to_owned(),
                computer_name: pool.get(a.computer_name_idx).to_owned(),
                backup_name: pool.get(a.backup_name_idx).to_owned(),
                path,
                size_bytes: a.size_bytes,
                mtime: format_ts(a.mtime_sec),
                blob_sha: if sha == EMPTY_FILE_SHA {
                    String::new()
                } else {
                    hex::encode(sha)
                },
                sources: uuid_strs.join(";"),
                first_seen: a.first_seen,
                last_seen: a.last_seen,
                snapshot_count: a.snapshot_count,
                path_count: 0,
                sha_count: 0,
                action: String::new(),
            }
        })
        .collect();

    // Sort: by path ascending, then by mtime ascending (earliest version first).
    rows.sort_by(|a, b| a.path.cmp(&b.path).then(a.mtime.cmp(&b.mtime)));

    // Compute path_count: how many rows share the same path.
    {
        let mut path_counts: HashMap<String, usize> = HashMap::new();
        for row in &rows {
            *path_counts.entry(row.path.clone()).or_insert(0) += 1;
        }
        for row in &mut rows {
            row.path_count = *path_counts.get(&row.path).unwrap_or(&1);
        }
    }

    // Compute sha_count: how many rows share the same blob_sha.
    {
        let mut sha_counts: HashMap<String, usize> = HashMap::new();
        for row in &rows {
            *sha_counts.entry(row.blob_sha.clone()).or_insert(0) += 1;
        }
        for row in &mut rows {
            row.sha_count = *sha_counts.get(&row.blob_sha).unwrap_or(&1);
        }
    }

    eprintln!("scan: writing {} CSV rows", rows.len());

    for row in &rows {
        write_csv_row(out, row)?;
    }

    out.flush()?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Tree walking (metadata only — no blob data reads)
// ---------------------------------------------------------------------------

/// Recursively walk a tree blob, merging file metadata directly into the
/// deduplication map.  No intermediate `Vec` is allocated — each observation
/// is merged in-place and then discarded.
///
/// Returns the graph node of this directory, whether it was walked now or had
/// been walked for an earlier snapshot (then only a skipped visit is recorded
/// and nothing below it is read).
#[allow(clippy::too_many_arguments)]
fn collect_into_map(
    blob_reader: &BlobReader,
    tree_loc: &BlobLoc,
    path_prefix: &str,
    depth: u32,
    parse_tree: &TreeParseFn,
    backup_uuid: &str,
    source_root: &str,
    computer_name: &str,
    backup_name: &str,
    snapshot_ts: u64,
    filter: Option<&str>,
    map: &mut HashMap<(String, Sha256), Accum>,
    pool: &mut StringPool,
    graph: &mut VisitGraph,
) -> Result<u32> {
    // Read and parse the tree blob.
    let tree_id = &tree_loc.identifier;
    // Only skip if we have already *successfully* walked this tree.  We must
    // not cache the id before the walk completes: if reading fails (e.g. a
    // missing object file), a later snapshot may supply the same tree_id from
    // a healthy blob, and we must not skip it.
    //
    // The node is keyed by path as well as tree id: identical content at
    // another path is a different node (and is walked).
    if let Some(idx) = graph.lookup(tree_id, path_prefix) {
        graph.nodes[idx as usize].own_skips.record(snapshot_ts);
        return Ok(idx);
    }
    let tree_bytes = blob_reader
        .read_blob(tree_loc)
        .with_context(|| format!("reading tree blob {tree_id}"))?;
    let tree = (parse_tree)(&tree_bytes).with_context(|| format!("parsing tree blob {tree_id}"))?;
    // Mark as visited only after successful read+parse so that a failed
    // attempt does not permanently block future snapshots with the same id.
    let node_idx = graph.insert(tree_id, path_prefix, depth);

    for (name, node) in tree.nodes {
        if node.deleted {
            continue;
        }

        if node.is_tree {
            let item_path = join_path(path_prefix, &name);
            // Recurse into subdirectory.
            if let Some(ref subtree_loc) = node.tree_blob_loc {
                match collect_into_map(
                    blob_reader,
                    subtree_loc,
                    &item_path,
                    depth + 1,
                    parse_tree,
                    backup_uuid,
                    source_root,
                    computer_name,
                    backup_name,
                    snapshot_ts,
                    filter,
                    map,
                    pool,
                    graph,
                ) {
                    Ok(child_idx) => graph.nodes[node_idx as usize].children.push(child_idx),
                    Err(e) => warn!("scan: error walking subtree '{item_path}': {e:#}"),
                }
            }
        } else {
            // File node: merge into the dedup map immediately. The filter
            // matches the filename only, so check it before decoding the
            // fingerprint or building the path string (most files of a
            // filtered scan are rejected here).
            if passes_filter(&name, filter)
                && let Some(sha) = file_fingerprint(&node)
            {
                let item_path = join_path(path_prefix, &name);
                let source_root_idx = pool.intern(source_root);
                let computer_name_idx = pool.intern(computer_name);
                let backup_name_idx = pool.intern(backup_name);
                let uuid_idx = pool.intern(backup_uuid);

                // Row ids are dense: the next id is the current row count.
                let next_row_id = map.len() as u32;
                let entry = map.entry((item_path, sha)).or_insert_with(|| Accum {
                    row_id: next_row_id,
                    size_bytes: node.item_size,
                    mtime_sec: node.mtime_sec,
                    source_root_idx,
                    computer_name_idx,
                    backup_name_idx,
                    uuid_idxs: Vec::new(),
                    first_seen: snapshot_ts,
                    last_seen: snapshot_ts,
                    snapshot_count: 0,
                });
                entry.snapshot_count += 1;
                if snapshot_ts < entry.first_seen {
                    entry.first_seen = snapshot_ts;
                }
                if snapshot_ts > entry.last_seen {
                    entry.last_seen = snapshot_ts;
                }
                // UUID dedup: small list, linear scan is fine (~20 max).
                if !entry.uuid_idxs.contains(&uuid_idx) {
                    entry.uuid_idxs.push(uuid_idx);
                }
                // Added memory: 4 bytes per row in the node's file list, plus
                // a 4-byte `row_id` in each `Accum`.
                graph.nodes[node_idx as usize].files.push(entry.row_id);
            }
        }
    }

    Ok(node_idx)
}

/// Path of the entry `name` inside the directory `path_prefix` ("" = root).
fn join_path(path_prefix: &str, name: &str) -> String {
    if path_prefix.is_empty() {
        name.to_owned()
    } else {
        format!("{path_prefix}/{name}")
    }
}

/// Fingerprint used as the dedup key of a file node: its primary blob SHA, or
/// [`EMPTY_FILE_SHA`] for a zero-byte file that has no data blobs.
///
/// A node with no blobs but a non-zero size is not an empty file (the tree is
/// damaged or the format unknown), so it is still left out.
fn file_fingerprint(node: &Node) -> Option<Sha256> {
    if node.data_blob_locs.is_empty() && node.item_size == 0 {
        return Some(EMPTY_FILE_SHA);
    }
    primary_blob_sha(node)
}

/// Extract the SHA-256 fingerprint of the primary data blob as `[u8; 32]`.
///
/// Returns `None` if there is no blob loc, the identifier is empty, or it is
/// not a valid 64-char lowercase hex string.
fn primary_blob_sha(node: &Node) -> Option<Sha256> {
    let id = node.data_blob_locs.first().map(|loc| &loc.identifier)?;
    let mut out = [0u8; 32];
    match id.len() {
        64 => {
            // SHA-256: 32 bytes
            hex::decode_to_slice(id.as_bytes(), &mut out).ok()?;
        }
        40 => {
            // SHA-1 (Arq5): 20 bytes — store in the first 20 bytes, rest stay 0
            hex::decode_to_slice(id.as_bytes(), &mut out[..20]).ok()?;
        }
        _ => return None,
    }
    Some(out)
}

// ---------------------------------------------------------------------------
// Glob filter
// ---------------------------------------------------------------------------

/// Returns true if `filename` matches any of the comma-separated glob patterns
/// in `filter`.  If `filter` is None or empty, all files pass.
fn passes_filter(filename: &str, filter: Option<&str>) -> bool {
    let Some(patterns) = filter else {
        return true;
    };
    for pat in patterns.split(',') {
        let pat = pat.trim();
        if pat.is_empty() {
            continue;
        }
        if glob_match(pat, filename) {
            return true;
        }
    }
    false
}

/// Minimal glob matching: `*` matches any sequence of characters within a
/// filename component (no path separator matching), `?` matches one char.
/// Literal characters compare case-insensitively (Unicode lowercase).
///
/// Iterative with single-star backtracking over `Chars` (cheap to clone), so
/// there is no per-name allocation.
fn glob_match(pattern: &str, text: &str) -> bool {
    let mut p = pattern.chars();
    let mut t = text.chars();
    // Position to resume from after the most recent `*`: (pattern after it,
    // text where the star currently ends).
    let mut star: Option<(std::str::Chars, std::str::Chars)> = None;
    loop {
        let mut pn = p.clone();
        match pn.next() {
            Some('*') => {
                star = Some((pn.clone(), t.clone()));
                p = pn;
                continue;
            }
            Some('?') => {
                let mut tn = t.clone();
                if tn.next().is_some() {
                    p = pn;
                    t = tn;
                    continue;
                }
            }
            Some(pc) => {
                let mut tn = t.clone();
                if let Some(tc) = tn.next()
                    && (pc == tc || pc.to_lowercase().eq(tc.to_lowercase()))
                {
                    p = pn;
                    t = tn;
                    continue;
                }
            }
            None => {
                if t.as_str().is_empty() {
                    return true;
                }
            }
        }
        // Mismatch: let the last star swallow one more text character.
        let Some((sp, st)) = star.as_mut() else {
            return false;
        };
        if st.next().is_none() {
            return false;
        }
        p = sp.clone();
        t = st.clone();
    }
}

// ---------------------------------------------------------------------------
// CSV output
// ---------------------------------------------------------------------------

/// Write one CSV row, quoting fields that contain commas or quotes.
pub(crate) fn write_csv_row<W: Write>(out: &mut W, row: &ScanRow) -> Result<()> {
    writeln!(
        out,
        "{},{},{},{},{},{},{},{},{},{},{},{},{},{}",
        csv_field(&row.source_root),
        csv_field(&row.computer_name),
        csv_field(&row.backup_name),
        csv_field(&row.path),
        row.size_bytes,
        csv_field(&row.mtime),
        csv_field(&row.blob_sha),
        csv_field(&row.sources),
        row.first_seen,
        row.last_seen,
        row.snapshot_count,
        row.path_count,
        row.sha_count,
        csv_field(&row.action),
    )?;
    Ok(())
}

/// Quote a CSV field if it contains commas, double-quotes, or newlines.
fn csv_field(s: &str) -> String {
    if s.contains(',') || s.contains('"') || s.contains('\n') || s.contains('\r') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_owned()
    }
}

/// Format a Unix timestamp (seconds) as `YYYY-MM-DD HH:MM:SS UTC`.
fn format_ts(sec: i64) -> String {
    if sec == 0 {
        return String::new();
    }
    // Manual UTC formatting without an extra dependency.
    use std::time::{Duration, UNIX_EPOCH};
    let secs = if sec >= 0 {
        sec as u64
    } else {
        return sec.to_string();
    };
    // Sanity check: compute a SystemTime just to avoid blatant overflow;
    // we don't actually use it.
    if UNIX_EPOCH.checked_add(Duration::from_secs(secs)).is_none() {
        return sec.to_string();
    }
    let s = secs % 60;
    let m = (secs / 60) % 60;
    let h = (secs / 3600) % 24;
    let days = secs / 86400;

    // Days since Unix epoch → Gregorian calendar.
    let (year, month, day) = days_to_ymd(days);
    format!("{year:04}-{month:02}-{day:02} {h:02}:{m:02}:{s:02}")
}

/// Convert days-since-Unix-epoch to (year, month, day).
///
/// Uses the algorithm from the C standard (Proleptic Gregorian calendar).
fn days_to_ymd(days: u64) -> (u64, u64, u64) {
    // Algorithm: https://howardhinnant.github.io/date_algorithms.html
    let z = days + 719468;
    let era = z / 146097;
    let doe = z % 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y, m, d)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glob_star_matches_extension() {
        assert!(glob_match("*.mov", "vacation.mov"));
        assert!(glob_match("*.mov", "VACATION.MOV")); // case-insensitive
        assert!(!glob_match("*.mov", "vacation.mp4"));
        assert!(glob_match("*.mov", ".mov")); // dot-file with just the extension
    }

    #[test]
    fn glob_question_matches_one_char() {
        assert!(glob_match("file?.txt", "file1.txt"));
        assert!(!glob_match("file?.txt", "file12.txt"));
    }

    #[test]
    fn glob_no_wildcard_exact_match() {
        assert!(glob_match("readme.txt", "readme.txt"));
        assert!(glob_match("*a*b", "xaxab"));
        assert!(!glob_match("*a*b", "xaxa"));
        assert!(glob_match("*", ""));
        assert!(glob_match("**.txt", "a.TXT"));
        assert!(glob_match("caf\u{e9}?", "CAF\u{c9}\u{1f600}"));
        assert!(!glob_match("?", ""));
        assert!(!glob_match("readme.txt", "readme.md"));
    }

    #[test]
    fn passes_filter_none_allows_all() {
        assert!(passes_filter("anything.exe", None));
    }

    #[test]
    fn passes_filter_comma_separated() {
        assert!(passes_filter("video.mov", Some("*.mov,*.mp4")));
        assert!(passes_filter("clip.mp4", Some("*.mov,*.mp4")));
        assert!(!passes_filter("photo.jpg", Some("*.mov,*.mp4")));
    }

    #[test]
    fn format_ts_zero_is_empty() {
        assert_eq!(format_ts(0), "");
    }

    #[test]
    fn format_ts_known_date() {
        // 2023-06-14 00:00:00 UTC = 1686700800
        assert_eq!(format_ts(1686700800), "2023-06-14 00:00:00");
    }

    #[test]
    fn dedup_same_sha_merges() {
        let mut map: HashMap<(String, Sha256), Accum> = HashMap::new();
        let mut pool = StringPool::new();
        let sha = [0xabu8; 32];

        for (uuid, ts) in [("UUID1", 2000u64), ("UUID2", 3000u64)] {
            let source_root_idx = pool.intern("");
            let computer_name_idx = pool.intern("");
            let backup_name_idx = pool.intern("");
            let uuid_idx = pool.intern(uuid);
            let key = ("a/b.txt".to_string(), sha);
            let entry = map.entry(key).or_insert_with(|| Accum {
                row_id: 0,
                size_bytes: 100,
                mtime_sec: 1000,
                source_root_idx,
                computer_name_idx,
                backup_name_idx,
                uuid_idxs: Vec::new(),
                first_seen: ts,
                last_seen: ts,
                snapshot_count: 0,
            });
            entry.snapshot_count += 1;
            if ts < entry.first_seen {
                entry.first_seen = ts;
            }
            if ts > entry.last_seen {
                entry.last_seen = ts;
            }
            if !entry.uuid_idxs.contains(&uuid_idx) {
                entry.uuid_idxs.push(uuid_idx);
            }
        }
        assert_eq!(map.len(), 1);
        let accum = map.values().next().unwrap();
        assert_eq!(accum.snapshot_count, 2);
        assert_eq!(accum.first_seen, 2000);
        assert_eq!(accum.last_seen, 3000);
        assert_eq!(accum.uuid_idxs.len(), 2);
    }

    #[test]
    fn dedup_different_sha_same_path_stays_separate() {
        let mut map: HashMap<(String, Sha256), Accum> = HashMap::new();
        let mut pool = StringPool::new();
        let sha1 = [0x11u8; 32];
        let sha2 = [0x22u8; 32];

        for (sha, ts, size) in [(sha1, 1000u64, 100u64), (sha2, 2000u64, 200u64)] {
            let source_root_idx = pool.intern("");
            let computer_name_idx = pool.intern("");
            let backup_name_idx = pool.intern("");
            let uuid_idx = pool.intern("UUID1");
            let key = ("doc.psd".to_string(), sha);
            map.entry(key).or_insert_with(|| Accum {
                row_id: 0,
                size_bytes: size,
                mtime_sec: ts as i64,
                source_root_idx,
                computer_name_idx,
                backup_name_idx,
                uuid_idxs: vec![uuid_idx],
                first_seen: ts,
                last_seen: ts,
                snapshot_count: 1,
            });
        }
        assert_eq!(map.len(), 2);
    }

    #[test]
    fn csv_field_quotes_commas() {
        assert_eq!(csv_field("a,b"), "\"a,b\"");
        assert_eq!(csv_field("plain"), "plain");
        assert_eq!(csv_field("has\"quote"), "\"has\"\"quote\"");
    }

    #[test]
    fn string_pool_intern_dedup() {
        let mut pool = StringPool::new();
        let i1 = pool.intern("hello");
        let i2 = pool.intern("world");
        let i3 = pool.intern("hello");
        assert_eq!(i1, i3);
        assert_ne!(i1, i2);
        assert_eq!(pool.get(i1), "hello");
        assert_eq!(pool.get(i2), "world");
    }

    #[test]
    fn primary_blob_sha_valid_hex() {
        use crate::format::arq7::{BlobLoc, Node};
        let sha_hex = "a".repeat(64); // 64 'a' chars → valid hex
        let node = Node {
            data_blob_locs: vec![BlobLoc {
                identifier: sha_hex.clone(),
                is_packed: false,
                is_large_pack: false,
                relative_path: None,
                offset: 0,
                length: 0,
                stretch_encryption_key: false,
                compression_type: 0,
                is_arq5_pack_entry: false,
            }],
            ..Default::default()
        };
        let sha = primary_blob_sha(&node).expect("should parse valid hex");
        assert_eq!(hex::encode(sha), sha_hex);
    }

    #[test]
    fn primary_blob_sha_sha1_padded() {
        // Arq5 uses SHA1 (40 hex chars / 20 bytes); result should be in first 20 bytes, rest zero.
        use crate::format::arq7::{BlobLoc, Node};
        let sha1_hex = "b".repeat(40); // 40 'b' chars → valid SHA1 hex
        let node = Node {
            data_blob_locs: vec![BlobLoc {
                identifier: sha1_hex.clone(),
                is_packed: false,
                is_large_pack: false,
                relative_path: None,
                offset: 0,
                length: 0,
                stretch_encryption_key: false,
                compression_type: 0,
                is_arq5_pack_entry: false,
            }],
            ..Default::default()
        };
        let sha = primary_blob_sha(&node).expect("should parse valid SHA1 hex");
        // First 20 bytes match SHA1; last 12 bytes are zero padding.
        let expected_prefix = hex::decode(&sha1_hex).unwrap();
        assert_eq!(&sha[..20], expected_prefix.as_slice());
        assert_eq!(&sha[20..], &[0u8; 12]);
    }

    #[test]
    fn primary_blob_sha_empty_returns_none() {
        use crate::format::arq7::Node;
        let node = Node {
            data_blob_locs: vec![],
            ..Default::default()
        };
        assert!(primary_blob_sha(&node).is_none());
    }

    #[test]
    fn primary_blob_sha_wrong_length_returns_none() {
        use crate::format::arq7::{BlobLoc, Node};
        let node = Node {
            data_blob_locs: vec![BlobLoc {
                identifier: "a".repeat(50), // neither 40 nor 64 chars
                is_packed: false,
                is_large_pack: false,
                relative_path: None,
                offset: 0,
                length: 0,
                stretch_encryption_key: false,
                compression_type: 0,
                is_arq5_pack_entry: false,
            }],
            ..Default::default()
        };
        assert!(primary_blob_sha(&node).is_none());
    }

    // -----------------------------------------------------------------------
    // Visit graph: exact counts over unchanged / copied directories
    // -----------------------------------------------------------------------

    use crate::format::arq7::{BackupRecord, Tree};
    use crate::restore::TreeCache;
    use crate::storage::Storage;
    use tempfile::tempdir;

    /// Trees by id. Each id is also the blob path, and the blob bytes are the
    /// id itself, so [`Fake::parse`] can look the tree up again.
    #[derive(Clone, Default)]
    struct Fake(Arc<std::sync::Mutex<HashMap<String, Tree>>>);

    impl Storage for Fake {
        fn read(&self, path: &str) -> Result<Vec<u8>> {
            if self.0.lock().unwrap().contains_key(path) {
                Ok(path.as_bytes().to_vec())
            } else {
                anyhow::bail!("no such tree {path}")
            }
        }
        fn list(&self, _path: &str) -> Result<Vec<String>> {
            Ok(Vec::new())
        }
        fn exists(&self, path: &str) -> Result<bool> {
            Ok(self.0.lock().unwrap().contains_key(path))
        }
    }

    impl Fake {
        fn put(&self, id: &str, nodes: Vec<(&str, Node)>) {
            let tree = Tree {
                version: 2,
                nodes: nodes.into_iter().map(|(n, v)| (n.to_string(), v)).collect(),
            };
            self.0.lock().unwrap().insert(id.to_string(), tree);
        }

        fn parse(&self) -> TreeParseFn {
            let trees = self.0.clone();
            Arc::new(move |bytes: &[u8]| {
                let id = std::str::from_utf8(bytes)?;
                Ok(trees.lock().unwrap()[id].clone())
            })
        }

        /// Write every blob as a file under `root`, for `LocalStorage`.
        fn write_to(&self, root: &std::path::Path) {
            for id in self.0.lock().unwrap().keys() {
                std::fs::write(root.join(id), id).unwrap();
            }
        }

        fn reader(&self) -> BlobReader {
            BlobReader::new(Arc::new(self.clone()), None)
        }
    }

    fn loc(id: &str) -> BlobLoc {
        BlobLoc {
            identifier: id.to_string(),
            is_packed: false,
            is_large_pack: false,
            relative_path: None,
            offset: 0,
            length: 0,
            stretch_encryption_key: false,
            compression_type: 0,
            is_arq5_pack_entry: false,
        }
    }

    /// A file whose data blob id is `c` repeated 64 times.
    fn file(c: char) -> Node {
        Node {
            data_blob_locs: vec![loc(&c.to_string().repeat(64))],
            item_size: 1,
            ..Node::default()
        }
    }

    fn dir(tree_id: &str) -> Node {
        Node {
            is_tree: true,
            tree_blob_loc: Some(loc(tree_id)),
            ..Node::default()
        }
    }

    type DedupMap = HashMap<(String, Sha256), Accum>;

    fn walk_one(
        fake: &Fake,
        root_id: &str,
        ts: u64,
        graph: &mut VisitGraph,
        map: &mut DedupMap,
    ) -> Result<u32> {
        let mut pool = StringPool::new();
        collect_into_map(
            &fake.reader(),
            &loc(root_id),
            "",
            0,
            &fake.parse(),
            "UUID1",
            "/src",
            "pc",
            "backup",
            ts,
            None,
            map,
            &mut pool,
            graph,
        )
    }

    /// Walk `(timestamp, root tree id)` snapshots of one folder, oldest first.
    fn walk(fake: &Fake, snapshots: &[(u64, &str)]) -> DedupMap {
        let mut graph = VisitGraph::default();
        let mut map = DedupMap::new();
        for &(ts, root) in snapshots {
            walk_one(fake, root, ts, &mut graph, &mut map).unwrap();
        }
        apply_skipped_visits(&graph, &mut map);
        map
    }

    /// `(snapshot_count, first_seen, last_seen)` of the row for `path` whose
    /// blob id is `c` repeated.
    fn stats(map: &DedupMap, path: &str, c: char) -> (usize, u64, u64) {
        let sha = primary_blob_sha(&file(c)).unwrap();
        let a = map
            .get(&(path.to_string(), sha))
            .unwrap_or_else(|| panic!("no row for {path}"));
        (a.snapshot_count, a.first_seen, a.last_seen)
    }

    #[test]
    fn unchanged_subdirectory_counts_every_snapshot() {
        let fake = Fake::default();
        fake.put("deep", vec![("deep.txt", file('b'))]);
        fake.put("stable", vec![("f.txt", file('a')), ("sub", dir("deep"))]);
        for (root, c) in [("r1", '1'), ("r2", '2'), ("r3", '3')] {
            fake.put(
                root,
                vec![("changing.txt", file(c)), ("stable", dir("stable"))],
            );
        }
        let map = walk(&fake, &[(100, "r1"), (200, "r2"), (300, "r3")]);
        assert_eq!(stats(&map, "stable/f.txt", 'a'), (3, 100, 300));
        // Two levels below the skipped node: only reachable through inheritance.
        assert_eq!(stats(&map, "stable/sub/deep.txt", 'b'), (3, 100, 300));
        assert_eq!(stats(&map, "changing.txt", '2'), (1, 200, 200));
        assert_eq!(map.len(), 5);
    }

    #[test]
    fn directory_changing_in_one_snapshot_gives_each_version_its_count() {
        let fake = Fake::default();
        fake.put("d1", vec![("f.txt", file('a'))]);
        fake.put("d2", vec![("f.txt", file('b'))]);
        fake.put("r1", vec![("dir", dir("d1"))]);
        fake.put("r2", vec![("dir", dir("d2"))]);
        fake.put("r3", vec![("dir", dir("d1"))]);
        // Snapshot 4 has exactly snapshot 3's root: the root itself is skipped.
        let map = walk(&fake, &[(100, "r1"), (200, "r2"), (300, "r3"), (400, "r3")]);
        assert_eq!(stats(&map, "dir/f.txt", 'a'), (3, 100, 400));
        assert_eq!(stats(&map, "dir/f.txt", 'b'), (1, 200, 200));
    }

    #[test]
    fn same_directory_content_at_two_paths_gives_rows_for_both() {
        let fake = Fake::default();
        fake.put("d", vec![("f.txt", file('a'))]);
        fake.put("r1", vec![("a", dir("d")), ("b", dir("d"))]);
        fake.put("r2", vec![("a", dir("d")), ("c", dir("d"))]);
        let map = walk(&fake, &[(100, "r1"), (200, "r2")]);
        assert_eq!(stats(&map, "a/f.txt", 'a'), (2, 100, 200));
        assert_eq!(stats(&map, "b/f.txt", 'a'), (1, 100, 100));
        assert_eq!(stats(&map, "c/f.txt", 'a'), (1, 200, 200));
        assert_eq!(map.len(), 3);
    }

    #[test]
    fn subdirectory_shared_by_two_parent_versions_inherits_from_both() {
        // sub is walked in snapshot 1, skipped via the other parent version in
        // snapshot 2 (own skip) and via parent version 1 in snapshot 3
        // (inherited skip): 3 snapshots in total.
        let fake = Fake::default();
        fake.put("sub", vec![("x.txt", file('a'))]);
        fake.put("p1", vec![("m1", file('1')), ("sub", dir("sub"))]);
        fake.put("p2", vec![("m2", file('2')), ("sub", dir("sub"))]);
        fake.put("r1", vec![("p", dir("p1"))]);
        fake.put("r2", vec![("p", dir("p2"))]);
        fake.put("r3", vec![("p", dir("p1")), ("extra", file('9'))]);
        let map = walk(&fake, &[(100, "r1"), (200, "r2"), (300, "r3")]);
        assert_eq!(stats(&map, "p/sub/x.txt", 'a'), (3, 100, 300));
        assert_eq!(stats(&map, "p/m1", '1'), (2, 100, 300));
        assert_eq!(stats(&map, "p/m2", '2'), (1, 200, 200));
    }

    #[test]
    fn nested_unicode_and_root_files_get_full_paths() {
        let fake = Fake::default();
        fake.put("leaf", vec![("f\u{fc}\u{df}.txt", file('a'))]);
        fake.put("mid", vec![("n\u{e4}me", dir("leaf"))]);
        fake.put("r1", vec![("top.txt", file('b')), ("d/e", dir("mid"))]);
        let map = walk(&fake, &[(100, "r1")]);
        assert_eq!(stats(&map, "top.txt", 'b'), (1, 100, 100));
        assert_eq!(
            stats(&map, "d/e/n\u{e4}me/f\u{fc}\u{df}.txt", 'a'),
            (1, 100, 100)
        );
    }

    #[test]
    fn same_subtree_is_walked_once_per_path_not_per_snapshot() {
        // r1 holds "d" at two paths; r2 repeats r1, so nothing is re-read.
        let fake = Fake::default();
        fake.put("d", vec![("f.txt", file('a'))]);
        fake.put("r1", vec![("a", dir("d")), ("b", dir("d"))]);
        let mut graph = VisitGraph::default();
        let mut map = DedupMap::new();
        walk_one(&fake, "r1", 100, &mut graph, &mut map).unwrap();
        let nodes = graph.nodes.len();
        assert_eq!(nodes, 3);
        walk_one(&fake, "r1", 200, &mut graph, &mut map).unwrap();
        assert_eq!(graph.nodes.len(), nodes);
        apply_skipped_visits(&graph, &mut map);
        assert_eq!(stats(&map, "a/f.txt", 'a'), (2, 100, 200));
        assert_eq!(stats(&map, "b/f.txt", 'a'), (2, 100, 200));
        assert_ne!(graph.lookup("d", "a"), graph.lookup("d", "b"));
    }

    #[test]
    fn unreadable_tree_is_not_marked_visited() {
        let fake = Fake::default();
        fake.put("r1", vec![("bad", dir("late"))]);
        fake.put("r2", vec![("bad", dir("late"))]);
        let mut graph = VisitGraph::default();
        let mut map = DedupMap::new();
        // "late" is not in storage: the subtree error is only warned.
        walk_one(&fake, "r1", 100, &mut graph, &mut map).unwrap();
        assert!(graph.lookup("late", "bad").is_none());
        // A healthy copy turns up for snapshot 2 and must be walked.
        fake.put("late", vec![("f.txt", file('a'))]);
        walk_one(&fake, "r2", 200, &mut graph, &mut map).unwrap();
        apply_skipped_visits(&graph, &mut map);
        assert_eq!(stats(&map, "bad/f.txt", 'a'), (1, 200, 200));
    }

    #[test]
    fn awkward_file_names_round_trip_through_writer_and_csv_restore_parser() {
        let names = [
            "a\"b",
            "x\"",
            " lead.txt",
            "trail.txt ",
            "with,comma.txt",
            "line\nbreak.txt",
            "dir/cr\r\nlf,\"q\".txt",
        ];
        let mut out = Vec::new();
        writeln!(out, "{CSV_HEADER}").unwrap();
        for name in names {
            let row = ScanRow {
                source_root: "/src".to_string(),
                computer_name: "PC".to_string(),
                backup_name: "B".to_string(),
                path: name.to_string(),
                size_bytes: 1,
                mtime: "2024-01-01 00:00:00 UTC".to_string(),
                blob_sha: "ab".repeat(32),
                sources: "UUID1".to_string(),
                first_seen: 1,
                last_seen: 2,
                snapshot_count: 1,
                path_count: 1,
                sha_count: 1,
                action: "restore".to_string(),
            };
            write_csv_row(&mut out, &row).unwrap();
        }
        let rows =
            crate::restore::csv_restore::parse_csv_str(std::str::from_utf8(&out).unwrap()).unwrap();
        let paths: Vec<&str> = rows.iter().map(|r| r.path.as_str()).collect();
        assert_eq!(paths, names);
        assert!(rows.iter().all(|r| r.blob_sha == "ab".repeat(32)));
    }

    // -----------------------------------------------------------------------
    // Empty files
    // -----------------------------------------------------------------------

    #[test]
    fn empty_file_fingerprint_needs_zero_size() {
        let empty = Node::default();
        assert_eq!(file_fingerprint(&empty), Some(EMPTY_FILE_SHA));
        let sized_without_blobs = Node {
            item_size: 5,
            ..Node::default()
        };
        assert!(file_fingerprint(&sized_without_blobs).is_none());
        assert_eq!(file_fingerprint(&file('a')), primary_blob_sha(&file('a')));
    }

    #[test]
    fn empty_files_are_emitted_with_empty_sha_and_restorable_from_csv() {
        use crate::restore::csv_restore::{UuidContext, items_from_csv};

        let dir_ = tempdir().unwrap();
        let fake = Fake::default();
        fake.put(
            "r1",
            vec![
                ("empty1.txt", Node::default()),
                ("sub", dir("s")),
                ("full.txt", file('a')),
            ],
        );
        fake.put("s", vec![("empty2.txt", Node::default())]);
        let record = BackupRecord {
            timestamp: 100,
            root_tree_blob_loc: Some(loc("r1")),
            local_path: "/src".to_string(),
            arq_version: "arq7".to_string(),
            is_complete: true,
        };
        fake.write_to(dir_.path());
        let parse = fake.parse();
        let config = ScanConfig {
            storage_root: dir_.path().to_path_buf(),
            storage_root_map: HashMap::new(),
            decrypt_map: HashMap::new(),
            parse_tree: parse.clone(),
            parse_tree_map: HashMap::new(),
            filter: None,
            files_only: false,
        };
        let mut out = Vec::new();
        run_scan(
            &config,
            &[(
                "UUID1".to_string(),
                "/src".to_string(),
                vec![record.clone()],
            )],
            &HashMap::new(),
            &mut out,
        )
        .unwrap();

        // Mark every row for restore (the action column is last and empty).
        let text = String::from_utf8(out).unwrap();
        let mut lines = text.lines();
        let mut csv = format!("{}\n", lines.next().unwrap());
        for line in lines {
            csv.push_str(&format!("{line}restore\n"));
        }
        assert!(!csv.contains(&"0".repeat(64)), "zero sha leaked: {csv}");
        let empty_rows: Vec<&str> = csv.lines().filter(|l| l.contains("empty")).collect();
        assert_eq!(empty_rows.len(), 2, "two empty files stay separate rows");
        // ...,mtime,blob_sha,sources,... : blob_sha cell is empty.
        assert!(empty_rows.iter().all(|l| l.contains(",,UUID1,")), "{csv}");

        let csv_path = dir_.path().join("scan.csv");
        std::fs::write(&csv_path, &csv).unwrap();
        let mut contexts = HashMap::new();
        contexts.insert(
            "UUID1".to_string(),
            UuidContext {
                storage_root: dir_.path().to_path_buf(),
                decrypt: None,
                parse_tree: Arc::new(|_| anyhow::bail!("parse_tree must not be called")),
                records: vec![record],
            },
        );
        // The restore side reads trees from the tree cache.
        let cache = Arc::new(TreeCache::open(&dir_.path().join("t.redb")).unwrap());
        for (id, tree) in fake.0.lock().unwrap().iter() {
            cache.put(id, tree);
        }
        let dest = dir_.path().join("restore");
        let (items, not_found) = items_from_csv(&csv_path, &dest, &contexts, Some(&cache)).unwrap();
        assert!(not_found.is_empty(), "{not_found:?}");
        let mut dests: Vec<_> = items
            .iter()
            .filter(|i| i.node.data_blob_locs.is_empty())
            .map(|i| i.dest_path.strip_prefix(&dest).unwrap().to_path_buf())
            .collect();
        dests.sort();
        assert_eq!(
            dests,
            vec![
                std::path::PathBuf::from("empty1.txt"),
                std::path::PathBuf::from("sub/empty2.txt")
            ]
        );
    }

    /// Scan one snapshot (`r1` with `a.txt`, `b.mov`, `sub/c.txt`) with `filter`.
    fn scan_csv(filter: Option<&str>) -> String {
        let dir_ = tempdir().unwrap();
        let fake = Fake::default();
        fake.put("s", vec![("c.txt", file('c'))]);
        fake.put(
            "r1",
            vec![
                ("a.txt", file('a')),
                ("b.mov", file('b')),
                ("sub", dir("s")),
            ],
        );
        let record = BackupRecord {
            timestamp: 100,
            root_tree_blob_loc: Some(loc("r1")),
            local_path: "/src".to_string(),
            arq_version: "arq7".to_string(),
            is_complete: true,
        };
        fake.write_to(dir_.path());
        let config = ScanConfig {
            storage_root: dir_.path().to_path_buf(),
            storage_root_map: HashMap::new(),
            decrypt_map: HashMap::new(),
            parse_tree: fake.parse(),
            parse_tree_map: HashMap::new(),
            filter: filter.map(str::to_owned),
            files_only: false,
        };
        let mut out = Vec::new();
        run_scan(
            &config,
            &[("UUID1".to_string(), "/src".to_string(), vec![record])],
            &HashMap::new(),
            &mut out,
        )
        .unwrap();
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn filtered_scan_lists_only_matching_files_with_unchanged_rows() {
        let all = scan_csv(None);
        let filtered = scan_csv(Some("*.txt"));
        let names = |csv: &str| -> Vec<String> {
            csv.lines()
                .skip(1)
                .filter_map(|l| {
                    l.split(',')
                        .find(|c| c.ends_with(".txt") || c.ends_with(".mov"))
                        .map(str::to_owned)
                })
                .collect()
        };
        assert_eq!(names(&all).len(), 3, "{all}");
        assert_eq!(names(&filtered), vec!["a.txt", "sub/c.txt"], "{filtered}");
        // Every filtered row is byte-identical to its row in the full scan.
        for line in filtered.lines().skip(1) {
            assert!(all.lines().any(|l| l == line), "row changed: {line}");
        }
    }
}

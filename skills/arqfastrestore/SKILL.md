---
name: arqfastrestore
description: Restore files from Arq 5 and Arq 7 backups with the arqfastrestore CLI. Use to list backup records, find a file across all snapshots (scan to CSV), restore one file or folder from one record (restore-path), restore a selection from a scan CSV, or restore a whole backup, or check a backup for damaged blobs (verify), without the Arq app. Handles encrypted backups on a local disk, USB or mount.
---

# arqfastrestore

Rust CLI that reads Arq 5 and Arq 7 backup folders directly (AES-CBC, LZ4/zlib/zstd) and restores in parallel, reading each pack file about once. Full usage and flags: `README.md` in the repo. Build with `cargo build --release`; the binary is `target/release/arqfastrestore`.

## Rules

- Restore into a scratch destination that is not the backup volume. `--dest` must be a directory you are happy to fill; never point it at the live source.
- Passwords: use `--password-file <file>` (one per line) or the `ARQ_PASSWORD` environment variable. Never put a password on the command line, in a commit or in your output. `--password` and `--password-file` are mutually exclusive.
- Put `--cache-path` (a `trees.redb` file) on local storage, not on the backup volume. Default is `~/Library/Caches/arqfastrestore/` on macOS, `~/.cache/arqfastrestore/` on Linux. `restore`, `restore-path` and `restore-from-csv` take both flags; `scan` does not use the cache. Use `--no-cache` if the cache looks stale.
- Try `--dry-run` first on `restore` and `restore-path`: it resolves everything and writes nothing.
- `--backup-path` is the plan's UUID directory. `scan` also accepts the parent holding several UUID directories and tries each password against each.

## Pick the command

| Need | Command |
|------|---------|
| What records exist, and when | `list` |
| Find a file or file type across every snapshot | `scan` then `restore-from-csv` |
| One file or folder from one point in time (Arq 7) | `restore-path` |
| Everything in one snapshot | `restore` (add `--verify` to check blob identifiers, Arq 7 only) |
| Is the backup intact (read-only; exit 0 clean, 2 damage, 1 could not run) | `verify` |

## Recipes

```bash
# 1. Records and their dates
arqfastrestore list --backup-path /path/to/plan-uuid --password-file /path/to/pw

# 2. One file or folder as it was before a moment (Arq 7 only)
arqfastrestore restore-path \
  --backup-path /path/to/plan-uuid --password-file /path/to/pw \
  --record before:2026-11-01T12:50:00Z \
  --path src/project/file.json \
  --dest /scratch/out --cache-path /scratch/trees.redb --dry-run
# Drop --dry-run to write. The relative path is recreated under --dest.

# 3. Find files across all snapshots, review, then restore the chosen versions
arqfastrestore scan --backup-path /path/to/backups/ --password-file /path/to/pw \
  --filter "*.pdf,*.jpg" > scan.csv
# Set action=restore on the rows to keep (path_count > 1 means several versions: pick one),
# then:
arqfastrestore restore-from-csv --csv scan.csv --backup-path /path/to/backups/ \
  --password-file /path/to/pw --dest /scratch/out --dry-run

# 4. A whole snapshot
arqfastrestore restore --backup-path /path/to/plan-uuid --password-file /path/to/pw \
  --dest /scratch/restore [--timestamp <unix>] [--pack-concurrency N] --dry-run

# 5. Integrity check, read-only; --latest N checks only the newest N records
arqfastrestore verify --backup-path /path/to/plan-uuid --password-file /path/to/pw \
  --latest 5 --report /scratch/damaged.csv
```

`--record` takes a Unix timestamp from `list`, `latest`, `before:<rfc3339>` (newest record strictly before) or `near:<rfc3339>`. The scan CSV has one row per unique `(path, blob_sha)`; `restore-from-csv` matches on that pair, so an older version is restored as selected.

## Tuning

- `--pack-concurrency 1` (default) for spinning disks, USB and SMB: sequential reads, about 1x read amplification. 4 to 8 for SSDs or fast network storage.
- The first restore parses every tree blob and fills the cache; later restores of the same backup are much faster. `scan` never uses the cache.
- Lower `--threads` when restoring to a slow disk.

## Troubleshooting

- "No matching password" or directories skipped in `scan`: wrong password for that UUID directory; supply all candidates in the password file.
- Arq 5 and Arq 7 differ: `restore-path` is Arq 7 only; `scan` and `restore` walk both, and Arq 5 history is followed through its commit chain.
- Stale or corrupt cache: delete the `trees.redb` or pass `--no-cache`.

//! Atomic power-loss-safe `blake3` CoW snapshot store (`S32`, `docs/04 §1.2`).

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::VhwError;
use crate::blake3;

/// Parsed snapshot manifest referencing content-addressed `blake3` objects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotManifest {
    pub name: String,
    pub root_hash: String,
    pub files: BTreeMap<String, String>, // logical_path -> blake3_hex
}

/// Per-instance atomic `blake3` CoW snapshot store (`S32`).
pub struct SnapshotStore {
    root: PathBuf,
}

impl SnapshotStore {
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn ensure_dirs(&self) -> Result<(), VhwError> {
        fs::create_dir_all(self.root.join("objects")).map_err(|_| VhwError::IoError)?;
        fs::create_dir_all(self.root.join("snapshots")).map_err(|_| VhwError::IoError)?;
        Ok(())
    }

    fn object_path(&self, hex_hash: &str) -> PathBuf {
        let prefix = if hex_hash.len() >= 2 {
            &hex_hash[..2]
        } else {
            "00"
        };
        self.root.join("objects").join(prefix).join(hex_hash)
    }

    fn snapshot_path(&self, name: &str) -> PathBuf {
        self.root.join("snapshots").join(format!("{name}.snap"))
    }

    fn write_atomic(final_path: &Path, data: &[u8]) -> Result<(), VhwError> {
        if let Some(parent) = final_path.parent() {
            fs::create_dir_all(parent).map_err(|_| VhwError::IoError)?;
        }
        let pid = std::process::id();
        let tmp_path = final_path.with_extension(format!("tmp.{pid}"));

        // 1. Temp-write
        {
            let mut f = File::create(&tmp_path).map_err(|_| VhwError::IoError)?;
            f.write_all(data).map_err(|_| VhwError::IoError)?;
            // 2. fsync temp file
            f.sync_all().map_err(|_| VhwError::IoError)?;
        }

        // 3. Re-read & verify blake3 integrity before atomic rename
        let expected = blake3::hash(data);
        let written = fs::read(&tmp_path).map_err(|_| VhwError::IoError)?;
        if blake3::hash(&written) != expected {
            let _ = fs::remove_file(&tmp_path);
            return Err(VhwError::IntegrityMismatch);
        }

        // 4. Atomic rename (on Windows remove existing target first since rename won't overwrite)
        #[cfg(windows)]
        if final_path.exists() {
            let _ = fs::remove_file(final_path);
        }
        fs::rename(&tmp_path, final_path).map_err(|_| VhwError::IoError)?;

        // 5. fsync parent directory on Unix for power-loss durability
        #[cfg(unix)]
        if let Some(parent) = final_path.parent()
            && let Ok(dir) = File::open(parent)
        {
            let _ = dir.sync_all();
        }
        Ok(())
    }

    /// Commits a snapshot atomically (`temp-write -> blake3 verify -> fsync -> rename`).
    pub fn commit_snapshot(
        &self,
        name: &str,
        files: &BTreeMap<String, Vec<u8>>,
    ) -> Result<SnapshotManifest, VhwError> {
        if name.is_empty() || name.contains('/') || name.contains('\\') || name.contains("..") {
            return Err(VhwError::InvalidArgument("invalid snapshot name"));
        }
        self.ensure_dirs()?;

        let mut file_hashes = BTreeMap::new();
        let mut manifest_body = String::new();
        for (logical, bytes) in files {
            let hex = blake3::to_hex(&blake3::hash(bytes));
            let obj_path = self.object_path(&hex);
            if !obj_path.exists() {
                Self::write_atomic(&obj_path, bytes)?;
            }
            manifest_body.push_str(&format!("{hex}\t{logical}\n"));
            file_hashes.insert(logical.clone(), hex);
        }

        let root_hash = blake3::to_hex(&blake3::hash(manifest_body.as_bytes()));
        let full_manifest = format!("ROOT\t{root_hash}\n{manifest_body}");
        Self::write_atomic(&self.snapshot_path(name), full_manifest.as_bytes())?;

        Ok(SnapshotManifest {
            name: name.to_string(),
            root_hash,
            files: file_hashes,
        })
    }

    /// Verifies snapshot manifest root hash and every referenced object's `blake3` digest.
    pub fn verify_snapshot(&self, name: &str) -> Result<SnapshotManifest, VhwError> {
        let content =
            fs::read_to_string(self.snapshot_path(name)).map_err(|_| VhwError::NotFound)?;
        let mut lines = content.lines();
        let first = lines.next().ok_or(VhwError::IntegrityMismatch)?;
        let expected_root = first
            .strip_prefix("ROOT\t")
            .ok_or(VhwError::IntegrityMismatch)?
            .to_string();

        let mut body = String::new();
        let mut files = BTreeMap::new();
        for line in lines {
            if line.is_empty() {
                continue;
            }
            let (hex, logical) = line.split_once('\t').ok_or(VhwError::IntegrityMismatch)?;
            body.push_str(line);
            body.push('\n');

            let obj_bytes = fs::read(self.object_path(hex)).map_err(|_| VhwError::NotFound)?;
            let actual_hex = blake3::to_hex(&blake3::hash(&obj_bytes));
            if actual_hex != hex {
                return Err(VhwError::IntegrityMismatch);
            }
            files.insert(logical.to_string(), hex.to_string());
        }

        let actual_root = blake3::to_hex(&blake3::hash(body.as_bytes()));
        if actual_root != expected_root {
            return Err(VhwError::IntegrityMismatch);
        }

        Ok(SnapshotManifest {
            name: name.to_string(),
            root_hash: expected_root,
            files,
        })
    }

    /// Restores a verified snapshot into `dest_dir`.
    pub fn restore_snapshot(
        &self,
        name: &str,
        dest_dir: &Path,
    ) -> Result<SnapshotManifest, VhwError> {
        let manifest = self.verify_snapshot(name)?;
        fs::create_dir_all(dest_dir).map_err(|_| VhwError::IoError)?;
        for (logical, hex) in &manifest.files {
            if logical.contains("..") {
                return Err(VhwError::InvalidArgument("path traversal in manifest"));
            }
            let obj_bytes = fs::read(self.object_path(hex)).map_err(|_| VhwError::NotFound)?;
            let target = dest_dir.join(logical);
            Self::write_atomic(&target, &obj_bytes)?;
        }
        Ok(manifest)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("sylix_cow_test_{}_{}", tag, std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn commit_verify_restore_and_midwrite_crash_safety() {
        let root = temp_dir("atomic");
        let store = SnapshotStore::new(&root);

        let mut files = BTreeMap::new();
        files.insert("app.bin".to_string(), b"\x7FELFdemo".to_vec());
        files.insert("cfg.toml".to_string(), b"seed = 42\n".to_vec());

        let m1 = store.commit_snapshot("base", &files);
        assert!(m1.is_ok());
        let Ok(m1) = m1 else {
            return;
        };

        // Simulate a crashed half-written temp file next to the committed snapshot.
        let orphan_tmp = root.join("snapshots").join("base.snap.tmp.99999");
        let _ = fs::write(&orphan_tmp, b"CORRUPTED_PARTIAL_WRITE");

        let v1 = store.verify_snapshot("base");
        assert!(v1.is_ok());
        if let Ok(v1) = v1 {
            assert_eq!(v1.root_hash, m1.root_hash);
        }

        let restore_dir = temp_dir("restore");
        assert!(store.restore_snapshot("base", &restore_dir).is_ok());
        assert_eq!(
            fs::read(restore_dir.join("cfg.toml")).ok().as_deref(),
            Some(b"seed = 42\n".as_slice())
        );

        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&restore_dir);
    }
}

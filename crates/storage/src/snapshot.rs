use crate::error::StorageError;
use crate::sandbox::ProfileSandbox;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use uuid::Uuid;
use vesper_domain::SnapshotMode;

/// Content-addressed manifest entry for a single file inside a profile snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotEntry {
    pub relative_path: String,
    pub size_bytes: u64,
    pub sha256: String,
}

/// Atomic SHA-256 snapshot manifest describing an entire profile directory state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotManifest {
    pub snapshot_id: Uuid,
    pub profile_id: Uuid,
    pub mode: SnapshotMode,
    pub manifest_sha256: String,
    pub file_count: usize,
    pub total_bytes: u64,
    pub entries: Vec<SnapshotEntry>,
    pub created_at: DateTime<Utc>,
}

/// Manages atomic staging snapshots and SHA-256 integrity-verified rollbacks.
#[derive(Debug, Clone)]
pub struct SnapshotManager {
    snapshots_root: PathBuf,
}

impl SnapshotManager {
    pub fn new(data_root: impl AsRef<Path>) -> Result<Self, StorageError> {
        let snapshots_root = data_root.as_ref().join("snapshots");
        fs::create_dir_all(&snapshots_root)?;
        Ok(Self {
            snapshots_root: fs::canonicalize(&snapshots_root)?,
        })
    }

    #[must_use]
    pub fn snapshots_root(&self) -> &Path {
        &self.snapshots_root
    }

    /// Creates an atomic snapshot in `<snapshots_root>/<profile_id>/<snapshot_id>`.
    ///
    /// Uses an isolated staging directory + SHA-256 verification before atomic rename.
    pub fn create_snapshot(
        &self,
        profile_id: Uuid,
        mode: SnapshotMode,
        sandbox: &ProfileSandbox,
    ) -> Result<(SnapshotManifest, PathBuf), StorageError> {
        let profile_dir = sandbox.ensure_profile_dir(profile_id)?;
        ProfileSandbox::verify_tree_no_escapes(&profile_dir)?;

        let snapshot_id = Uuid::now_v7();
        let profile_snaps_dir = self.snapshots_root.join(profile_id.to_string());
        fs::create_dir_all(&profile_snaps_dir)?;

        let staging_dir = profile_snaps_dir.join(format!(".staging-{snapshot_id}"));
        let staging_files_dir = staging_dir.join("files");
        fs::create_dir_all(&staging_files_dir)?;

        let mut entries = Vec::new();
        let copy_result = (|| -> Result<(), StorageError> {
            match mode {
                SnapshotMode::ResetToCleanBaseline => {
                    // Clean baseline snapshot intentionally stores zero profile files.
                }
                SnapshotMode::Persist | SnapshotMode::Ephemeral => {
                    collect_and_copy_files(
                        &profile_dir,
                        &profile_dir,
                        &staging_files_dir,
                        &mut entries,
                    )?;
                }
            }
            entries.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));
            Ok(())
        })();

        if let Err(err) = copy_result {
            let _ = fs::remove_dir_all(&staging_dir);
            return Err(err);
        }

        let total_bytes: u64 = entries.iter().map(|e| e.size_bytes).sum();
        let manifest_sha256 = compute_manifest_digest(&entries);
        let manifest = SnapshotManifest {
            snapshot_id,
            profile_id,
            mode,
            manifest_sha256,
            file_count: entries.len(),
            total_bytes,
            entries,
            created_at: Utc::now(),
        };

        let manifest_bytes = serde_json::to_vec_pretty(&manifest)?;
        fs::write(staging_dir.join("manifest.json"), &manifest_bytes)?;

        let final_dir = profile_snaps_dir.join(snapshot_id.to_string());
        if let Err(err) = fs::rename(&staging_dir, &final_dir) {
            let _ = fs::remove_dir_all(&staging_dir);
            return Err(StorageError::Io(err));
        }

        Ok((manifest, final_dir))
    }

    /// Computes the deterministic directory digest for a live profile directory (for metamorphic tests).
    pub fn compute_directory_digest(dir: &Path) -> Result<String, StorageError> {
        ProfileSandbox::verify_tree_no_escapes(dir)?;
        let mut entries = Vec::new();
        collect_hashes_only(dir, dir, &mut entries)?;
        entries.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));
        Ok(compute_manifest_digest(&entries))
    }

    /// Verifies that every file in `snapshot_dir` matches `manifest.json` and the root SHA-256 digest.
    pub fn verify_snapshot(&self, snapshot_dir: &Path) -> Result<SnapshotManifest, StorageError> {
        let manifest_path = snapshot_dir.join("manifest.json");
        if !manifest_path.exists() {
            return Err(StorageError::NotFound {
                entity: "snapshot_manifest",
                id: snapshot_dir.display().to_string(),
            });
        }
        let manifest: SnapshotManifest = serde_json::from_slice(&fs::read(&manifest_path)?)?;
        let files_root = snapshot_dir.join("files");
        ProfileSandbox::verify_tree_no_escapes(&files_root)?;

        let mut actual_entries = Vec::new();
        collect_hashes_only(&files_root, &files_root, &mut actual_entries)?;
        actual_entries.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));

        let expected_map: BTreeMap<&str, &SnapshotEntry> = manifest
            .entries
            .iter()
            .map(|e| (e.relative_path.as_str(), e))
            .collect();
        let actual_map: BTreeMap<&str, &SnapshotEntry> = actual_entries
            .iter()
            .map(|e| (e.relative_path.as_str(), e))
            .collect();

        for (path, expected) in &expected_map {
            let Some(actual) = actual_map.get(path) else {
                return Err(StorageError::SnapshotIntegrityFailure {
                    path: (*path).to_owned(),
                    expected: expected.sha256.clone(),
                    actual: "<missing>".to_owned(),
                });
            };
            if actual.sha256 != expected.sha256 || actual.size_bytes != expected.size_bytes {
                return Err(StorageError::SnapshotIntegrityFailure {
                    path: (*path).to_owned(),
                    expected: expected.sha256.clone(),
                    actual: actual.sha256.clone(),
                });
            }
        }

        for path in actual_map.keys() {
            if !expected_map.contains_key(path) {
                return Err(StorageError::SnapshotIntegrityFailure {
                    path: (*path).to_owned(),
                    expected: "<absent>".to_owned(),
                    actual: "<unexpected extra file>".to_owned(),
                });
            }
        }

        let recomputed_root = compute_manifest_digest(&actual_entries);
        if recomputed_root != manifest.manifest_sha256 {
            return Err(StorageError::SnapshotIntegrityFailure {
                path: "manifest.json".to_owned(),
                expected: manifest.manifest_sha256,
                actual: recomputed_root,
            });
        }

        Ok(manifest)
    }

    /// Atomically restores a verified snapshot into the profile's sandbox directory.
    ///
    /// Verifies snapshot integrity BEFORE mutating any profile state.
    pub fn restore_snapshot(
        &self,
        profile_id: Uuid,
        snapshot_dir: &Path,
        sandbox: &ProfileSandbox,
    ) -> Result<SnapshotManifest, StorageError> {
        let manifest = self.verify_snapshot(snapshot_dir)?;
        if manifest.profile_id != profile_id {
            return Err(StorageError::Conflict(format!(
                "snapshot {} belongs to profile {}, not {profile_id}",
                manifest.snapshot_id, manifest.profile_id
            )));
        }

        let profile_dir = sandbox.ensure_profile_dir(profile_id)?;
        let restore_staging =
            sandbox
                .profiles_root()
                .join(format!(".restore-{}-{}", profile_id, Uuid::now_v7()));
        fs::create_dir_all(&restore_staging)?;

        let files_root = snapshot_dir.join("files");
        let mut copied = Vec::new();
        if let Err(err) =
            collect_and_copy_files(&files_root, &files_root, &restore_staging, &mut copied)
        {
            let _ = fs::remove_dir_all(&restore_staging);
            return Err(err);
        }

        // Swap via backup sibling so restore is rollback-safe if rename fails.
        let backup_dir =
            sandbox
                .profiles_root()
                .join(format!(".backup-{}-{}", profile_id, Uuid::now_v7()));
        fs::rename(&profile_dir, &backup_dir)?;
        if let Err(err) = fs::rename(&restore_staging, &profile_dir) {
            let _ = fs::rename(&backup_dir, &profile_dir);
            let _ = fs::remove_dir_all(&restore_staging);
            return Err(StorageError::Io(err));
        }
        let _ = fs::remove_dir_all(&backup_dir);

        Ok(manifest)
    }
}

fn compute_manifest_digest(sorted_entries: &[SnapshotEntry]) -> String {
    let mut hasher = Sha256::new();
    for entry in sorted_entries {
        hasher.update(entry.relative_path.as_bytes());
        hasher.update(b"\0");
        hasher.update(entry.size_bytes.to_le_bytes());
        hasher.update(b"\0");
        hasher.update(entry.sha256.as_bytes());
        hasher.update(b"\n");
    }
    hex::encode(hasher.finalize())
}

fn normalize_rel_path(root: &Path, path: &Path) -> Result<String, StorageError> {
    let rel = path
        .strip_prefix(root)
        .map_err(|_| StorageError::SandboxEscape {
            path: path.display().to_string(),
        })?;
    let parts: Vec<String> = rel
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    Ok(parts.join("/"))
}

fn collect_and_copy_files(
    src_root: &Path,
    current: &Path,
    dst_root: &Path,
    entries: &mut Vec<SnapshotEntry>,
) -> Result<(), StorageError> {
    let mut read_entries: Vec<PathBuf> = fs::read_dir(current)?
        .map(|res| res.map(|e| e.path()))
        .collect::<Result<Vec<_>, _>>()?;
    read_entries.sort();

    for path in read_entries {
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            return Err(StorageError::SandboxEscape {
                path: path.display().to_string(),
            });
        }
        if meta.is_dir() {
            collect_and_copy_files(src_root, &path, dst_root, entries)?;
        } else if meta.is_file() {
            let rel_posix = normalize_rel_path(src_root, &path)?;
            let rel_os = path
                .strip_prefix(src_root)
                .map_err(|_| StorageError::SandboxEscape {
                    path: path.display().to_string(),
                })?;
            let dst_file = dst_root.join(rel_os);
            if let Some(parent) = dst_file.parent() {
                fs::create_dir_all(parent)?;
            }
            let (size_bytes, sha256) = copy_and_hash_file(&path, &dst_file)?;
            entries.push(SnapshotEntry {
                relative_path: rel_posix,
                size_bytes,
                sha256,
            });
        }
    }
    Ok(())
}

fn collect_hashes_only(
    root: &Path,
    current: &Path,
    entries: &mut Vec<SnapshotEntry>,
) -> Result<(), StorageError> {
    let mut read_entries: Vec<PathBuf> = fs::read_dir(current)?
        .map(|res| res.map(|e| e.path()))
        .collect::<Result<Vec<_>, _>>()?;
    read_entries.sort();

    for path in read_entries {
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            return Err(StorageError::SandboxEscape {
                path: path.display().to_string(),
            });
        }
        if meta.is_dir() {
            collect_hashes_only(root, &path, entries)?;
        } else if meta.is_file() {
            let rel_posix = normalize_rel_path(root, &path)?;
            let (size_bytes, sha256) = hash_file(&path)?;
            entries.push(SnapshotEntry {
                relative_path: rel_posix,
                size_bytes,
                sha256,
            });
        }
    }
    Ok(())
}

fn copy_and_hash_file(src: &Path, dst: &Path) -> Result<(u64, String), StorageError> {
    let mut reader = File::open(src)?;
    let mut writer = File::create(dst)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 16 * 1024];
    let mut total = 0u64;

    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        writer.write_all(&buf[..n])?;
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    writer.sync_all()?;
    Ok((total, hex::encode(hasher.finalize())))
}

fn hash_file(path: &Path) -> Result<(u64, String), StorageError> {
    let mut reader = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 16 * 1024];
    let mut total = 0u64;

    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((total, hex::encode(hasher.finalize())))
}

use crate::error::StorageError;
use std::fs;
use std::path::{Component, Path, PathBuf};
use uuid::Uuid;

/// Manages isolated per-profile filesystem roots and forbids symlink or traversal escapes.
#[derive(Debug, Clone)]
pub struct ProfileSandbox {
    profiles_root: PathBuf,
}

impl ProfileSandbox {
    /// Creates or opens a sandbox root under `<data_root>/profiles`.
    pub fn new(data_root: impl AsRef<Path>) -> Result<Self, StorageError> {
        let profiles_root = data_root.as_ref().join("profiles");
        fs::create_dir_all(&profiles_root)?;
        let canonical = fs::canonicalize(&profiles_root)?;
        Ok(Self {
            profiles_root: canonical,
        })
    }

    #[must_use]
    pub fn profiles_root(&self) -> &Path {
        &self.profiles_root
    }

    /// Ensures `<profiles_root>/<profile_id>` exists and returns its canonical path.
    pub fn ensure_profile_dir(&self, profile_id: Uuid) -> Result<PathBuf, StorageError> {
        let dir = self.profiles_root.join(profile_id.to_string());
        if dir.exists() {
            let meta = fs::symlink_metadata(&dir)?;
            if meta.file_type().is_symlink() {
                return Err(StorageError::SandboxEscape {
                    path: dir.display().to_string(),
                });
            }
        } else {
            fs::create_dir_all(&dir)?;
        }
        let canonical = fs::canonicalize(&dir)?;
        if !canonical.starts_with(&self.profiles_root) {
            return Err(StorageError::SandboxEscape {
                path: canonical.display().to_string(),
            });
        }
        Ok(canonical)
    }

    /// Resolves a relative path strictly inside a profile's sandbox, rejecting `..`,
    /// absolute paths, drive prefixes, and any symlink along the path.
    pub fn resolve_safe_path(
        &self,
        profile_id: Uuid,
        relative_path: impl AsRef<Path>,
    ) -> Result<PathBuf, StorageError> {
        let profile_root = self.ensure_profile_dir(profile_id)?;
        let rel = relative_path.as_ref();

        if rel.is_absolute() {
            return Err(StorageError::SandboxEscape {
                path: rel.display().to_string(),
            });
        }

        let mut current = profile_root.clone();
        for component in rel.components() {
            match component {
                Component::Normal(part) => {
                    current.push(part);
                    if current.exists() {
                        let meta = fs::symlink_metadata(&current)?;
                        if meta.file_type().is_symlink() {
                            return Err(StorageError::SandboxEscape {
                                path: current.display().to_string(),
                            });
                        }
                    }
                }
                Component::CurDir => {}
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(StorageError::SandboxEscape {
                        path: rel.display().to_string(),
                    });
                }
            }
        }

        // If target already exists, double-check canonical containment.
        if current.exists() {
            let canonical_target = fs::canonicalize(&current)?;
            if !canonical_target.starts_with(&profile_root) {
                return Err(StorageError::SandboxEscape {
                    path: canonical_target.display().to_string(),
                });
            }
        }

        Ok(current)
    }

    /// Removes a profile's sandbox directory if it exists.
    pub fn remove_profile_dir(&self, profile_id: Uuid) -> Result<(), StorageError> {
        let dir = self.profiles_root.join(profile_id.to_string());
        if !dir.exists() {
            return Ok(());
        }
        let meta = fs::symlink_metadata(&dir)?;
        if meta.file_type().is_symlink() {
            return Err(StorageError::SandboxEscape {
                path: dir.display().to_string(),
            });
        }
        fs::remove_dir_all(&dir)?;
        Ok(())
    }

    /// Recursively verifies that no symlink exists anywhere inside `root`.
    pub fn verify_tree_no_escapes(root: &Path) -> Result<(), StorageError> {
        let canonical_root = fs::canonicalize(root)?;
        walk_and_verify(&canonical_root, &canonical_root)
    }
}

fn walk_and_verify(root: &Path, current: &Path) -> Result<(), StorageError> {
    let meta = fs::symlink_metadata(current)?;
    if meta.file_type().is_symlink() {
        return Err(StorageError::SandboxEscape {
            path: current.display().to_string(),
        });
    }
    let canonical = fs::canonicalize(current)?;
    if !canonical.starts_with(root) {
        return Err(StorageError::SandboxEscape {
            path: canonical.display().to_string(),
        });
    }

    if meta.is_dir() {
        for entry in fs::read_dir(current)? {
            let entry = entry?;
            walk_and_verify(root, &entry.path())?;
        }
    }
    Ok(())
}

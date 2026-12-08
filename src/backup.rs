use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{bail, Context, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::auth::secure_store;
use crate::config::{AuthMethod, ConfigStore, CredentialBackend, ProfileMeta};
use crate::profile::ProfileStore;
use crate::types::Tool;

const BACKUPS_DIR: &str = "backups";
const METADATA_FILE: &str = ".aisw-backup.json";
const STAGING_PREFIX: &str = ".staging-";
static BACKUP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone)]
pub struct BackupEntry {
    pub backup_id: String,
    pub tool: Tool,
    pub profile: String,
}

pub struct BackupManager {
    home: PathBuf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BackupScope {
    Switch,
    Full,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BackupProfileMetadata {
    profile_meta: ProfileMeta,
}

impl BackupManager {
    pub fn new(home: &Path) -> Self {
        Self {
            home: home.to_owned(),
        }
    }

    pub fn backups_dir(&self) -> PathBuf {
        self.home.join(BACKUPS_DIR)
    }

    /// Snapshot credential and top-level profile metadata files in `profile_dir`
    /// into a uniquely identified backup directory. For Claude and Codex, skips
    /// subdirectories and transient runtime/SQLite files because non-destructive
    /// profile switches do not delete `profile_dir` and `restore` overlays files
    /// without removing existing subdirectories. Removes the partial directory
    /// and any staged keyring secret if snapshotting fails.
    pub fn snapshot(
        &self,
        tool: Tool,
        name: &str,
        profile_dir: &Path,
        profile_meta: &ProfileMeta,
    ) -> Result<PathBuf> {
        self.snapshot_with_scope(tool, name, profile_dir, profile_meta, BackupScope::Switch)
    }

    /// Snapshot the full `profile_dir` tree (including all nested subdirectories
    /// and persistent data files such as SQLite databases) before a destructive
    /// operation such as `remove`. Still tolerates `NotFound` on vanished
    /// non-credential files while failing closed on core credentials.
    pub fn snapshot_full(
        &self,
        tool: Tool,
        name: &str,
        profile_dir: &Path,
        profile_meta: &ProfileMeta,
    ) -> Result<PathBuf> {
        self.snapshot_with_scope(tool, name, profile_dir, profile_meta, BackupScope::Full)
    }

    fn snapshot_with_scope(
        &self,
        tool: Tool,
        name: &str,
        profile_dir: &Path,
        profile_meta: &ProfileMeta,
        scope: BackupScope,
    ) -> Result<PathBuf> {
        profile_meta.credential_backend.validate_for_tool(tool)?;
        let (backup_id, staging_root, backup_root) = self.create_unique_staging_root()?;
        let staging_dest = staging_root.join(tool.dir_name()).join(name);
        let final_dest = backup_root.join(tool.dir_name()).join(name);

        let mut secret_snapshotted = false;
        let result = (|| -> Result<()> {
            fs::create_dir_all(&staging_dest).with_context(|| {
                format!(
                    "could not create backup directory {}",
                    staging_dest.display()
                )
            })?;

            if profile_meta.credential_backend == CredentialBackend::SystemKeyring {
                secure_store::snapshot_profile_secret(tool, name, &backup_id)?;
                secret_snapshotted = true;
            }

            copy_profile_tree(tool, profile_dir, &staging_dest, scope)?;

            write_metadata(
                &staging_dest.join(METADATA_FILE),
                &BackupProfileMetadata {
                    profile_meta: profile_meta.clone(),
                },
            )?;

            fs::rename(&staging_root, &backup_root).with_context(|| {
                format!(
                    "could not publish backup directory {}",
                    backup_root.display()
                )
            })
        })();

        if let Err(err) = result {
            if secret_snapshotted {
                let _ = secure_store::delete_backup_secret(tool, name, &backup_id);
            }
            let _ = fs::remove_dir_all(&staging_root);
            return Err(err);
        }

        Ok(final_dest)
    }

    fn create_unique_staging_root(&self) -> Result<(String, PathBuf, PathBuf)> {
        let base = self.backups_dir();
        fs::create_dir_all(&base)
            .with_context(|| format!("could not create backups dir {}", base.display()))?;
        for _ in 0..10_000 {
            let backup_id = backup_id_now();
            let final_root = base.join(&backup_id);
            if path_exists_no_follow(&final_root)? {
                continue;
            }
            let staging_root = base.join(format!("{STAGING_PREFIX}{backup_id}"));
            if claim_staging_root_after_precheck(&staging_root, &final_root)? {
                return Ok((backup_id, staging_root, final_root));
            }
        }
        bail!(
            "could not allocate a unique backup directory under {}",
            base.display()
        )
    }

    /// List all backup entries, sorted newest-first.
    pub fn list(&self) -> Result<Vec<BackupEntry>> {
        let base = self.backups_dir();
        if !base.exists() {
            return Ok(vec![]);
        }

        let mut entries = vec![];

        for ts_entry in fs::read_dir(&base)
            .with_context(|| format!("could not read backups dir {}", base.display()))?
        {
            let ts_entry = ts_entry?;
            let ts_path = ts_entry.path();
            if !ts_path.is_dir() || ts_path.is_symlink() {
                continue;
            }
            let backup_id = ts_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("")
                .to_owned();
            if backup_id.starts_with(STAGING_PREFIX) {
                continue;
            }

            for tool in Tool::ALL {
                let tool_path = ts_path.join(tool.dir_name());
                if !tool_path.is_dir() {
                    continue;
                }
                for profile_entry in fs::read_dir(&tool_path)? {
                    let profile_entry = profile_entry?;
                    let profile_path = profile_entry.path();
                    if !profile_path.is_dir() || profile_path.is_symlink() {
                        continue;
                    }
                    if let Some(profile) = profile_path.file_name().and_then(|n| n.to_str()) {
                        entries.push(BackupEntry {
                            backup_id: backup_id.clone(),
                            tool,
                            profile: profile.to_owned(),
                        });
                    }
                }
            }
        }

        // Sort newest-first (backup ids are lexicographically sortable).
        entries.sort_by(|a, b| b.backup_id.cmp(&a.backup_id));
        Ok(entries)
    }

    /// Restore files from the backup identified by `backup_id` back into the
    /// corresponding profile directory, enforcing 0600 on all restored files.
    pub fn restore(
        &self,
        backup_id: &str,
        profile_store: &ProfileStore,
        config_store: &ConfigStore,
    ) -> Result<()> {
        let backup_root = self.backups_dir().join(backup_id);
        if !backup_root.is_dir() {
            bail!("no backup found with id '{}'", backup_id);
        }

        let mut restored = 0usize;

        for tool in Tool::ALL {
            let tool_path = backup_root.join(tool.dir_name());
            if !tool_path.is_dir() {
                continue;
            }
            for profile_entry in fs::read_dir(&tool_path)? {
                let profile_entry = profile_entry?;
                let profile_path = profile_entry.path();
                if !profile_path.is_dir() || profile_path.is_symlink() {
                    continue;
                }
                let profile_name = match profile_path.file_name().and_then(|n| n.to_str()) {
                    Some(n) => n.to_owned(),
                    None => continue,
                };

                let dest_dir = profile_store.profile_dir(tool, &profile_name);
                fs::create_dir_all(&dest_dir).with_context(|| {
                    format!("could not create profile dir {}", dest_dir.display())
                })?;

                let profile_meta =
                    restore_profile_meta(config_store, tool, &profile_name, &profile_path)?;
                profile_meta.credential_backend.validate_for_tool(tool)?;
                config_store.upsert_profile(tool, &profile_name, profile_meta.clone())?;

                if profile_meta.credential_backend == CredentialBackend::SystemKeyring {
                    secure_store::restore_profile_secret(tool, &profile_name, backup_id)?;
                    restored += 1;
                }

                restored += restore_profile_tree(&profile_path, &dest_dir)?;
            }
        }

        if restored == 0 {
            bail!(
                "backup '{}' exists but contains no files to restore",
                backup_id
            );
        }

        Ok(())
    }

    /// Remove oldest complete managed timestamped backup directories beyond
    /// `max_backups` per `(tool, profile)`. Non-timestamped manual directories
    /// and incomplete snapshots (missing, unreadable, or malformed `.aisw-backup.json`) are never counted
    /// toward retention so an interrupted snapshot cannot evict the last
    /// complete restore point.
    pub fn prune(&self, max_backups: usize) -> Result<()> {
        self.prune_preserving(max_backups, None)
    }

    /// Same as [`Self::prune`], additionally guaranteeing `preserve_id` is not
    /// deleted (for example, the snapshot just created for the current switch
    /// or removal if the system clock jumped backward).
    pub fn prune_preserving(&self, max_backups: usize, preserve_id: Option<&str>) -> Result<()> {
        let base = self.backups_dir();
        if !base.exists() {
            return Ok(());
        }

        let mut by_target: HashMap<(Tool, String), Vec<String>> = HashMap::new();
        let mut managed_targets: HashMap<String, Vec<(Tool, String, CredentialBackend)>> =
            HashMap::new();

        for entry in fs::read_dir(&base)? {
            let entry = match entry {
                Ok(e) => e,
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(err) => return Err(err.into()),
            };
            let file_type = match entry.file_type() {
                Ok(ft) => ft,
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(err) => return Err(err.into()),
            };
            if !file_type.is_dir() || file_type.is_symlink() {
                continue;
            }
            let Ok(backup_id) = entry.file_name().into_string() else {
                continue;
            };
            if !is_managed_backup_id(&backup_id) {
                continue;
            }
            let targets = collect_complete_backup_targets(&entry.path())?;
            if targets.is_empty() {
                continue;
            }
            for (tool, profile_name, _) in &targets {
                by_target
                    .entry((*tool, profile_name.clone()))
                    .or_default()
                    .push(backup_id.clone());
            }
            managed_targets.insert(backup_id, targets);
        }

        let mut retained: HashSet<String> = HashSet::new();
        if let Some(id) = preserve_id {
            retained.insert(id.to_owned());
        }
        for ids in by_target.values_mut() {
            ids.sort_by(|a, b| b.cmp(a));
            for id in ids.iter().take(max_backups) {
                retained.insert(id.clone());
            }
        }

        let mut stale: Vec<String> = managed_targets
            .keys()
            .filter(|id| !retained.contains(*id))
            .cloned()
            .collect();
        stale.sort();

        let mut first_keyring_err: Option<anyhow::Error> = None;
        for old in stale {
            let mut keyring_failed = false;
            if let Some(targets) = managed_targets.get(&old) {
                for (tool, profile_name, backend) in targets {
                    if *backend == CredentialBackend::SystemKeyring {
                        if let Err(err) =
                            secure_store::delete_backup_secret(*tool, profile_name, &old)
                        {
                            keyring_failed = true;
                            if first_keyring_err.is_none() {
                                first_keyring_err = Some(err.context(format!(
                                    "could not remove keyring secret for backup {old} ({tool}/{profile_name})"
                                )));
                            }
                        }
                    }
                }
            }
            if keyring_failed {
                continue;
            }
            let path = base.join(&old);
            match fs::remove_dir_all(&path) {
                Ok(()) => {}
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => {
                    return Err(err).with_context(|| {
                        format!("could not remove old backup {}", path.display())
                    });
                }
            }
        }

        if let Some(err) = first_keyring_err {
            return Err(err);
        }

        Ok(())
    }
}

pub(crate) fn backup_id_from_snapshot_path(backup_path: &Path) -> Option<String> {
    backup_path
        .ancestors()
        .nth(2)
        .and_then(|path| path.file_name())
        .and_then(|name| name.to_str())
        .map(str::to_owned)
}

fn collect_complete_backup_targets(
    backup_root: &Path,
) -> Result<Vec<(Tool, String, CredentialBackend)>> {
    let mut targets = Vec::new();
    for tool in Tool::ALL {
        let tool_path = backup_root.join(tool.dir_name());
        let meta = match fs::symlink_metadata(&tool_path) {
            Ok(m) => m,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err.into()),
        };
        if !meta.is_dir() || meta.file_type().is_symlink() {
            continue;
        }
        let entries = match fs::read_dir(&tool_path) {
            Ok(rd) => rd,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err.into()),
        };
        for profile_entry in entries {
            let profile_entry = match profile_entry {
                Ok(e) => e,
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(err) => return Err(err.into()),
            };
            let ft = match profile_entry.file_type() {
                Ok(ft) => ft,
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(err) => return Err(err.into()),
            };
            if !ft.is_dir() || ft.is_symlink() {
                continue;
            }
            let metadata_path = profile_entry.path().join(METADATA_FILE);
            let metadata_meta = match fs::symlink_metadata(&metadata_path) {
                Ok(m) => m,
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(err) => return Err(err.into()),
            };
            if !metadata_meta.is_file() || metadata_meta.file_type().is_symlink() {
                continue;
            }
            let backend = match read_metadata(&metadata_path) {
                Ok(m) => m.profile_meta.credential_backend,
                Err(_) => return Ok(Vec::new()),
            };
            if let Some(profile_name) = profile_entry.file_name().to_str() {
                targets.push((tool, profile_name.to_owned(), backend));
            }
        }
    }
    Ok(targets)
}

fn is_managed_backup_id(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.len() < 20 {
        return false;
    }
    let digits_at = |range: std::ops::Range<usize>| bytes[range].iter().all(|b| b.is_ascii_digit());
    if !digits_at(0..4)
        || bytes[4] != b'-'
        || !digits_at(5..7)
        || bytes[7] != b'-'
        || !digits_at(8..10)
        || bytes[10] != b'T'
        || !digits_at(11..13)
        || bytes[13] != b'-'
        || !digits_at(14..16)
        || bytes[16] != b'-'
        || !digits_at(17..19)
    {
        return false;
    }
    let rest = &name[19..];
    let after_z = if let Some(s) = rest.strip_prefix('Z') {
        s
    } else if let Some(s) = rest.strip_prefix('.') {
        if s.len() < 4 || !s.as_bytes()[..3].iter().all(|b| b.is_ascii_digit()) {
            return false;
        }
        match s[3..].strip_prefix('Z') {
            Some(tail) => tail,
            None => return false,
        }
    } else {
        return false;
    };
    if after_z.is_empty() {
        return true;
    }
    match after_z.strip_prefix('-') {
        Some(seq) => !seq.is_empty() && seq.as_bytes().iter().all(|b| b.is_ascii_digit()),
        None => false,
    }
}

fn recurse_subdirs_for_backup(tool: Tool) -> bool {
    !matches!(tool, Tool::Claude | Tool::Codex)
}

fn is_transient_runtime_file(tool: Tool, name: &str) -> bool {
    match tool {
        Tool::Claude => name.ends_with(".lock") || name.ends_with(".tmp") || name.contains(".tmp."),
        Tool::Codex => {
            name.ends_with(".lock")
                || name.ends_with(".tmp")
                || name.contains(".tmp.")
                || name.ends_with(".sqlite")
                || name.ends_with(".sqlite-wal")
                || name.ends_with(".sqlite-shm")
                || name.starts_with(".auth-canary.")
        }
        Tool::Gemini | Tool::Antigravity => false,
    }
}

fn is_core_credential_file(tool: Tool, relative: &Path) -> bool {
    match tool {
        Tool::Claude => relative == Path::new(".credentials.json"),
        Tool::Codex => relative == Path::new("auth.json"),
        Tool::Gemini => {
            relative == Path::new("oauth_creds.json")
                || relative == Path::new("gemini-credentials.json")
                || relative == Path::new(".env")
        }
        Tool::Antigravity => {
            relative == Path::new("keyring-secret.json")
                || relative == Path::new("app/antigravity-oauth-token")
        }
    }
}

fn may_contain_core_credential(tool: Tool, relative_dir: &Path) -> bool {
    matches!(tool, Tool::Antigravity) && relative_dir == Path::new("app")
}

fn path_exists_no_follow(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err).with_context(|| format!("could not inspect {}", path.display())),
    }
}

/// Atomically claim `staging_root` and re-check `final_root` afterwards so a
/// concurrent process that published `.staging-<id> -> <id>` after our initial
/// existence check cannot share `<id>` (or its keyring backup secret key).
fn claim_staging_root_after_precheck(staging_root: &Path, final_root: &Path) -> Result<bool> {
    match fs::create_dir(staging_root) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => return Ok(false),
        Err(err) => {
            return Err(err).with_context(|| {
                format!(
                    "could not create staging backup directory {}",
                    staging_root.display()
                )
            });
        }
    }
    match path_exists_no_follow(final_root) {
        Ok(false) => Ok(true),
        Ok(true) => {
            let _ = fs::remove_dir(staging_root);
            Ok(false)
        }
        Err(err) => {
            let _ = fs::remove_dir(staging_root);
            Err(err)
        }
    }
}

fn copy_profile_tree(
    tool: Tool,
    src_root: &Path,
    dest_root: &Path,
    scope: BackupScope,
) -> Result<()> {
    let meta =
        fs::metadata(src_root).with_context(|| format!("could not read {}", src_root.display()))?;
    if !meta.is_dir() {
        bail!("profile path is not a directory: {}", src_root.display());
    }
    copy_profile_dir(tool, src_root, src_root, dest_root, scope)
}

fn copy_profile_dir(
    tool: Tool,
    src_root: &Path,
    current_src: &Path,
    dest_root: &Path,
    scope: BackupScope,
) -> Result<()> {
    let current_rel = current_src
        .strip_prefix(src_root)
        .with_context(|| format!("could not relativize {}", current_src.display()))?;
    let entries = match fs::read_dir(current_src) {
        Ok(rd) => rd,
        Err(err)
            if err.kind() == io::ErrorKind::NotFound
                && current_src != src_root
                && !may_contain_core_credential(tool, current_rel) =>
        {
            return Ok(());
        }
        Err(err) => {
            return Err(err).with_context(|| format!("could not read {}", current_src.display()));
        }
    };

    for entry in entries {
        let entry = match entry {
            Ok(e) => e,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(err)
                    .with_context(|| format!("could not read {}", current_src.display()));
            }
        };
        let entry_path = entry.path();
        let entry_rel = entry_path
            .strip_prefix(src_root)
            .with_context(|| format!("could not relativize {}", entry_path.display()))?;
        let file_type = match entry.file_type() {
            Ok(ft) => ft,
            Err(err)
                if err.kind() == io::ErrorKind::NotFound
                    && !is_core_credential_file(tool, entry_rel)
                    && !may_contain_core_credential(tool, entry_rel) =>
            {
                continue;
            }
            Err(err) => {
                return Err(err)
                    .with_context(|| format!("could not inspect {}", entry_path.display()));
            }
        };
        if file_type.is_symlink() {
            continue;
        }
        let path = entry.path();
        if file_type.is_dir() {
            if scope == BackupScope::Full || recurse_subdirs_for_backup(tool) {
                copy_profile_dir(tool, src_root, &path, dest_root, scope)?;
            }
            continue;
        }
        if !file_type.is_file() {
            continue;
        }
        let file_name = entry.file_name();
        if scope == BackupScope::Switch
            && is_transient_runtime_file(tool, &file_name.to_string_lossy())
        {
            continue;
        }
        let relative = path
            .strip_prefix(src_root)
            .with_context(|| format!("could not relativize {}", path.display()))?;
        let dst = dest_root.join(relative);
        copy_file_with_600(tool, relative, &path, &dst)?;
    }

    Ok(())
}

fn copy_file_with_600(tool: Tool, relative: &Path, src: &Path, dst: &Path) -> Result<bool> {
    let mut reader = match fs::File::open(src) {
        Ok(file) => file,
        Err(err)
            if err.kind() == io::ErrorKind::NotFound
                && !is_core_credential_file(tool, relative) =>
        {
            return Ok(false);
        }
        Err(err) => {
            return Err(err)
                .with_context(|| format!("could not copy {} to {}", src.display(), dst.display()));
        }
    };
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("could not create {}", parent.display()))?;
    }
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut writer = opts
        .open(dst)
        .with_context(|| format!("could not copy {} to {}", src.display(), dst.display()))?;
    io::copy(&mut reader, &mut writer)
        .with_context(|| format!("could not copy {} to {}", src.display(), dst.display()))?;
    set_permissions_600(dst)?;
    Ok(true)
}

fn restore_profile_tree(src_root: &Path, dest_root: &Path) -> Result<usize> {
    let mut restored = 0usize;
    for file in crate::auth::files::list_regular_files_recursive(src_root)? {
        if file.file_name == METADATA_FILE {
            continue;
        }
        let relative = file.file_name.to_string_lossy().into_owned();
        let dst = dest_root.join(&relative);
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("could not create {}", parent.display()))?;
        }
        fs::copy(&file.path, &dst).with_context(|| {
            format!(
                "could not restore {} to {}",
                file.path.display(),
                dst.display()
            )
        })?;
        set_permissions_600(&dst)?;
        restored += 1;
    }
    Ok(restored)
}

fn backup_id_now() -> String {
    // Filesystem-safe, lexicographically sortable, and unique even when multiple
    // snapshots are created within the same wall-clock tick in one process.
    let seq = BACKUP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    format!(
        "{}-{:04}",
        Utc::now().format("%Y-%m-%dT%H-%M-%S%.3fZ"),
        seq % 10_000
    )
}

fn write_metadata(path: &Path, metadata: &BackupProfileMetadata) -> Result<()> {
    let json =
        serde_json::to_vec_pretty(metadata).context("could not serialize backup metadata")?;
    fs::write(path, json)
        .with_context(|| format!("could not write backup metadata {}", path.display()))?;
    set_permissions_600(path)
}

fn read_metadata(path: &Path) -> Result<BackupProfileMetadata> {
    let bytes = fs::read(path).with_context(|| {
        format!(
            "backup is missing required metadata file {}",
            path.display()
        )
    })?;
    serde_json::from_slice(&bytes)
        .with_context(|| format!("could not parse backup metadata file {}", path.display()))
}

fn restore_profile_meta(
    config_store: &ConfigStore,
    tool: Tool,
    profile_name: &str,
    profile_path: &Path,
) -> Result<ProfileMeta> {
    let metadata_path = profile_path.join(METADATA_FILE);
    if metadata_path.is_file() {
        return Ok(read_metadata(&metadata_path)?.profile_meta);
    }

    if let Some(existing) = existing_profile_meta(config_store, tool, profile_name)? {
        return Ok(existing);
    }

    Ok(ProfileMeta {
        added_at: Utc::now(),
        auth_method: infer_auth_method(tool, profile_path)?,
        credential_backend: CredentialBackend::File,
        label: None,
    })
}

fn existing_profile_meta(
    config_store: &ConfigStore,
    tool: Tool,
    profile_name: &str,
) -> Result<Option<ProfileMeta>> {
    let config = config_store.load()?;
    let existing = config.profiles_for(tool).get(profile_name);
    Ok(existing.cloned())
}

fn infer_auth_method(tool: Tool, profile_path: &Path) -> Result<AuthMethod> {
    match tool {
        Tool::Claude => infer_json_field_auth_method(
            &profile_path.join(".credentials.json"),
            "apiKey",
            AuthMethod::ApiKey,
            AuthMethod::OAuth,
        ),
        Tool::Codex => infer_json_field_auth_method(
            &profile_path.join("auth.json"),
            "token",
            AuthMethod::ApiKey,
            AuthMethod::OAuth,
        ),
        Tool::Gemini => {
            if profile_path.join(".env").is_file() {
                Ok(AuthMethod::ApiKey)
            } else {
                Ok(AuthMethod::OAuth)
            }
        }
        Tool::Antigravity => Ok(AuthMethod::OAuth),
    }
}

fn infer_json_field_auth_method(
    path: &Path,
    api_field: &str,
    api_method: AuthMethod,
    fallback_method: AuthMethod,
) -> Result<AuthMethod> {
    let bytes = fs::read(path)
        .with_context(|| format!("could not read legacy backup file {}", path.display()))?;
    let json: serde_json::Value = serde_json::from_slice(&bytes)
        .with_context(|| format!("could not parse legacy backup file {}", path.display()))?;
    Ok(if json.get(api_field).and_then(|v| v.as_str()).is_some() {
        api_method
    } else {
        fallback_method
    })
}

#[cfg(unix)]
fn set_permissions_600(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .with_context(|| format!("could not set permissions on {}", path.display()))
}

#[cfg(not(unix))]
fn set_permissions_600(_path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::fs;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    use tempfile::tempdir;

    use super::*;
    use crate::auth::secure_store;

    fn manager(dir: &Path) -> BackupManager {
        BackupManager::new(dir)
    }

    fn profile_store(dir: &Path) -> ProfileStore {
        ProfileStore::new(dir)
    }

    fn make_profile(dir: &Path, tool: Tool, name: &str, files: &[(&str, &[u8])]) -> PathBuf {
        let store = profile_store(dir);
        store.create(tool, name).unwrap();
        for (filename, contents) in files {
            store.write_file(tool, name, filename, contents).unwrap();
        }
        store.profile_dir(tool, name)
    }

    fn profile_meta() -> ProfileMeta {
        ProfileMeta {
            added_at: Utc::now(),
            auth_method: crate::config::AuthMethod::ApiKey,
            credential_backend: CredentialBackend::File,
            label: Some("Test".to_owned()),
        }
    }

    struct EnvVarGuard {
        key: &'static str,
        previous: Option<OsString>,
    }

    impl EnvVarGuard {
        fn set(key: &'static str, value: impl AsRef<std::ffi::OsStr>) -> Self {
            let previous = std::env::var_os(key);
            unsafe {
                std::env::set_var(key, value);
            }
            Self { key, previous }
        }
    }

    impl Drop for EnvVarGuard {
        fn drop(&mut self) {
            match &self.previous {
                Some(value) => unsafe { std::env::set_var(self.key, value) },
                None => unsafe { std::env::remove_var(self.key) },
            }
        }
    }

    fn write_security_mock(bin: &Path) {
        fs::write(
            bin,
            "#!/bin/sh\n\
             cmd=\"$1\"\n\
             shift\n\
             case \"$cmd\" in\n\
               find-generic-password)\n\
                 service=''\n\
                 account=''\n\
                 while [ \"$#\" -gt 0 ]; do\n\
                   case \"$1\" in\n\
                     -s) shift; service=\"$1\" ;;\n\
                     -a) shift; account=\"$1\" ;;\n\
                   esac\n\
                   shift\n\
                 done\n\
                 key=$(printf '%s' \"$service-$account\" | tr ' /:' '___')\n\
                 store=\"$HOME/$key.json\"\n\
                 if [ -f \"$store\" ]; then cat \"$store\"; exit 0; fi\n\
                 echo 'security: SecKeychainSearchCopyNext: The specified item could not be found in the keychain.' >&2\n\
                 exit 44\n\
                 ;;\n\
               add-generic-password)\n\
                 service=''\n\
                 account=''\n\
                 secret=''\n\
                 while [ \"$#\" -gt 0 ]; do\n\
                   case \"$1\" in\n\
                     -s) shift; service=\"$1\" ;;\n\
                     -a) shift; account=\"$1\" ;;\n\
                     -w)\n\
                       shift\n\
                       if [ \"$#\" -gt 0 ] && [ \"${1#-}\" = \"$1\" ]; then\n\
                         secret=\"$1\"\n\
                       else\n\
                         IFS= read -r secret || true\n\
                         continue\n\
                       fi\n\
                       ;;\n\
                   esac\n\
                   shift\n\
                 done\n\
                 key=$(printf '%s' \"$service-$account\" | tr ' /:' '___')\n\
                 printf '%s' \"$secret\" > \"$HOME/$key.json\"\n\
                 exit 0\n\
                 ;;\n\
               delete-generic-password)\n\
                 service=''\n\
                 account=''\n\
                 while [ \"$#\" -gt 0 ]; do\n\
                   case \"$1\" in\n\
                     -s) shift; service=\"$1\" ;;\n\
                     -a) shift; account=\"$1\" ;;\n\
                   esac\n\
                   shift\n\
                 done\n\
                 key=$(printf '%s' \"$service-$account\" | tr ' /:' '___')\n\
                 rm -f \"$HOME/$key.json\"\n\
                 exit 0\n\
                 ;;\n\
             esac\n\
             exit 1\n",
        )
        .unwrap();
        #[cfg(unix)]
        fs::set_permissions(bin, fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn write_legacy_backup(
        dir: &Path,
        backup_id: &str,
        tool: Tool,
        name: &str,
        files: &[(&str, &[u8])],
    ) -> PathBuf {
        let backup_dir = dir
            .join(BACKUPS_DIR)
            .join(backup_id)
            .join(tool.dir_name())
            .join(name);
        fs::create_dir_all(&backup_dir).unwrap();
        for (filename, contents) in files {
            fs::write(backup_dir.join(filename), contents).unwrap();
        }
        backup_dir
    }

    #[test]
    fn list_empty_when_no_backups_dir() {
        let dir = tempdir().unwrap();
        let m = manager(dir.path());
        let entries = m.list().unwrap();
        assert!(entries.is_empty());
    }

    #[test]
    fn snapshot_creates_backup_with_files() {
        let dir = tempdir().unwrap();
        let profile_dir = make_profile(
            dir.path(),
            Tool::Claude,
            "work",
            &[(".credentials.json", b"{\"apiKey\":\"sk-ant-test\"}")],
        );

        let m = manager(dir.path());
        let backup_path = m
            .snapshot(Tool::Claude, "work", &profile_dir, &profile_meta())
            .unwrap();

        assert!(backup_path.is_dir());
        assert!(backup_path.join(".credentials.json").exists());
        assert!(backup_path.join(METADATA_FILE).exists());
    }

    #[test]
    #[cfg(unix)]
    fn snapshot_enforces_600_on_backup_files() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempdir().unwrap();
        let profile_dir = make_profile(
            dir.path(),
            Tool::Claude,
            "work",
            &[("secret.json", b"data")],
        );

        let m = manager(dir.path());
        let backup_path = m
            .snapshot(Tool::Claude, "work", &profile_dir, &profile_meta())
            .unwrap();

        let mode = fs::metadata(backup_path.join("secret.json"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn snapshot_skips_symlinks() {
        let dir = tempdir().unwrap();
        let profile_dir = make_profile(dir.path(), Tool::Claude, "work", &[("real.json", b"data")]);

        // Create a symlink inside the profile dir.
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(
                profile_dir.join("real.json"),
                profile_dir.join("link.json"),
            )
            .unwrap();
        }

        let m = manager(dir.path());
        let backup_path = m
            .snapshot(Tool::Claude, "work", &profile_dir, &profile_meta())
            .unwrap();

        assert!(backup_path.join("real.json").exists());
        assert!(!backup_path.join("link.json").exists());
    }

    #[test]
    fn list_returns_entries_newest_first() {
        let dir = tempdir().unwrap();
        let profile_dir = make_profile(dir.path(), Tool::Claude, "work", &[("f.json", b"x")]);

        let m = manager(dir.path());
        // Back-to-back snapshots still get distinct, sortable ids.
        m.snapshot(Tool::Claude, "work", &profile_dir, &profile_meta())
            .unwrap();
        m.snapshot(Tool::Claude, "work", &profile_dir, &profile_meta())
            .unwrap();

        let entries = m.list().unwrap();
        assert_eq!(entries.len(), 2);
        assert!(
            entries[0].backup_id > entries[1].backup_id,
            "should be newest-first"
        );
    }

    #[test]
    fn list_covers_all_tools() {
        let dir = tempdir().unwrap();
        let claude_dir = make_profile(dir.path(), Tool::Claude, "work", &[("c.json", b"c")]);
        let codex_dir = make_profile(dir.path(), Tool::Codex, "main", &[("a.json", b"a")]);

        let m = manager(dir.path());
        m.snapshot(Tool::Claude, "work", &claude_dir, &profile_meta())
            .unwrap();
        m.snapshot(Tool::Codex, "main", &codex_dir, &profile_meta())
            .unwrap();

        let entries = m.list().unwrap();
        assert_eq!(entries.len(), 2);
        let tools: Vec<Tool> = entries.iter().map(|e| e.tool).collect();
        assert!(tools.contains(&Tool::Claude));
        assert!(tools.contains(&Tool::Codex));
    }

    #[test]
    fn restore_missing_id_errors() {
        let dir = tempdir().unwrap();
        let m = manager(dir.path());
        let ps = profile_store(dir.path());
        let cs = ConfigStore::new(dir.path());
        let err = m
            .restore("2099-01-01T00-00-00.000Z-0000", &ps, &cs)
            .unwrap_err();
        assert!(err.to_string().contains("no backup found"));
    }

    #[test]
    fn restore_writes_files_into_profile_dir() {
        let dir = tempdir().unwrap();
        let profile_dir = make_profile(
            dir.path(),
            Tool::Claude,
            "work",
            &[(".credentials.json", b"{\"apiKey\":\"sk-ant-orig\"}")],
        );

        let m = manager(dir.path());
        m.snapshot(Tool::Claude, "work", &profile_dir, &profile_meta())
            .unwrap();

        // Overwrite the profile file to simulate a change.
        let ps = profile_store(dir.path());
        ps.write_file(Tool::Claude, "work", ".credentials.json", b"changed")
            .unwrap();

        let entries = m.list().unwrap();
        let cs = ConfigStore::new(dir.path());
        m.restore(&entries[0].backup_id, &ps, &cs).unwrap();

        let restored = ps
            .read_file(Tool::Claude, "work", ".credentials.json")
            .unwrap();
        assert_eq!(restored, b"{\"apiKey\":\"sk-ant-orig\"}");
    }

    #[test]
    fn restore_by_id_restores_only_one_backup_target() {
        let dir = tempdir().unwrap();
        let claude_dir = make_profile(dir.path(), Tool::Claude, "work", &[("c.json", b"claude")]);
        let codex_dir = make_profile(dir.path(), Tool::Codex, "main", &[("a.json", b"codex")]);

        let m = manager(dir.path());
        m.snapshot(Tool::Claude, "work", &claude_dir, &profile_meta())
            .unwrap();
        m.snapshot(Tool::Codex, "main", &codex_dir, &profile_meta())
            .unwrap();

        let ps = profile_store(dir.path());
        ps.write_file(Tool::Claude, "work", "c.json", b"changed-claude")
            .unwrap();
        ps.write_file(Tool::Codex, "main", "a.json", b"changed-codex")
            .unwrap();

        let entries = m.list().unwrap();
        let claude_id = entries
            .iter()
            .find(|e| e.tool == Tool::Claude && e.profile == "work")
            .unwrap()
            .backup_id
            .clone();

        let cs = ConfigStore::new(dir.path());
        m.restore(&claude_id, &ps, &cs).unwrap();

        assert_eq!(
            ps.read_file(Tool::Claude, "work", "c.json").unwrap(),
            b"claude"
        );
        assert_eq!(
            ps.read_file(Tool::Codex, "main", "a.json").unwrap(),
            b"changed-codex"
        );
    }

    #[test]
    fn prune_removes_oldest_entries() {
        let dir = tempdir().unwrap();
        let profile_dir = make_profile(dir.path(), Tool::Claude, "work", &[("f.json", b"x")]);
        let m = manager(dir.path());

        for _ in 0..3 {
            m.snapshot(Tool::Claude, "work", &profile_dir, &profile_meta())
                .unwrap();
        }

        let entries = m.list().unwrap();
        let unique_ids: std::collections::HashSet<_> =
            entries.iter().map(|e| e.backup_id.clone()).collect();
        assert_eq!(
            unique_ids.len(),
            3,
            "backup ids must be unique per snapshot"
        );

        assert_eq!(entries.len(), 3);
        m.prune(2).unwrap();
        assert_eq!(m.list().unwrap().len(), 2);
    }

    #[test]
    fn prune_noop_when_under_limit() {
        let dir = tempdir().unwrap();
        let profile_dir = make_profile(dir.path(), Tool::Claude, "work", &[("f.json", b"x")]);
        let m = manager(dir.path());
        m.snapshot(Tool::Claude, "work", &profile_dir, &profile_meta())
            .unwrap();

        m.prune(10).unwrap();
        assert_eq!(m.list().unwrap().len(), 1);
    }

    #[test]
    fn restore_recreates_missing_config_entry() {
        let dir = tempdir().unwrap();
        let meta = profile_meta();
        let profile_dir = make_profile(
            dir.path(),
            Tool::Claude,
            "work",
            &[(".credentials.json", b"{\"apiKey\":\"sk-ant-orig\"}")],
        );

        let m = manager(dir.path());
        m.snapshot(Tool::Claude, "work", &profile_dir, &meta)
            .unwrap();

        let ps = profile_store(dir.path());
        ps.delete(Tool::Claude, "work").unwrap();

        let cs = ConfigStore::new(dir.path());
        let backup_id = m.list().unwrap()[0].backup_id.clone();
        m.restore(&backup_id, &ps, &cs).unwrap();

        let config = cs.load().unwrap();
        let restored = &config.profiles_for(Tool::Claude)["work"];
        assert_eq!(restored.auth_method, meta.auth_method);
        assert_eq!(restored.label, meta.label);
    }

    #[test]
    fn restore_legacy_claude_backup_infers_api_key_profile() {
        let dir = tempdir().unwrap();
        write_legacy_backup(
            dir.path(),
            "legacy-claude",
            Tool::Claude,
            "work",
            &[(
                ".credentials.json",
                b"{\"apiKey\":\"sk-ant-api03-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"}",
            )],
        );

        let m = manager(dir.path());
        let ps = profile_store(dir.path());
        let cs = ConfigStore::new(dir.path());
        m.restore("legacy-claude", &ps, &cs).unwrap();

        let config = cs.load().unwrap();
        assert_eq!(
            config.profiles_for(Tool::Claude)["work"].auth_method,
            AuthMethod::ApiKey
        );
        assert_eq!(
            ps.read_file(Tool::Claude, "work", ".credentials.json")
                .unwrap(),
            b"{\"apiKey\":\"sk-ant-api03-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"}"
        );
    }

    #[test]
    fn restore_legacy_codex_backup_infers_api_key_profile() {
        let dir = tempdir().unwrap();
        write_legacy_backup(
            dir.path(),
            "legacy-codex",
            Tool::Codex,
            "main",
            &[
                ("auth.json", b"{\"token\":\"sk-codex-test-key-12345\"}"),
                ("config.toml", b"cli_auth_credentials_store = \"file\"\n"),
            ],
        );

        let m = manager(dir.path());
        let ps = profile_store(dir.path());
        let cs = ConfigStore::new(dir.path());
        m.restore("legacy-codex", &ps, &cs).unwrap();

        let config = cs.load().unwrap();
        assert_eq!(
            config.profiles_for(Tool::Codex)["main"].auth_method,
            AuthMethod::ApiKey
        );
        assert_eq!(
            ps.read_file(Tool::Codex, "main", "auth.json").unwrap(),
            b"{\"token\":\"sk-codex-test-key-12345\"}"
        );
    }

    #[test]
    fn restore_legacy_gemini_backup_infers_api_key_profile() {
        let dir = tempdir().unwrap();
        write_legacy_backup(
            dir.path(),
            "legacy-gemini",
            Tool::Gemini,
            "default",
            &[(".env", b"GEMINI_API_KEY=AIzaLegacy\n")],
        );

        let m = manager(dir.path());
        let ps = profile_store(dir.path());
        let cs = ConfigStore::new(dir.path());
        m.restore("legacy-gemini", &ps, &cs).unwrap();

        let config = cs.load().unwrap();
        assert_eq!(
            config.profiles_for(Tool::Gemini)["default"].auth_method,
            AuthMethod::ApiKey
        );
        assert_eq!(
            ps.read_file(Tool::Gemini, "default", ".env").unwrap(),
            b"GEMINI_API_KEY=AIzaLegacy\n"
        );
    }

    #[test]
    #[cfg(unix)]
    fn snapshot_and_restore_secure_profile_secret() {
        let _g = crate::SPAWN_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let dir = tempdir().unwrap();
        let bin_dir = dir.path().join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        let security_bin = bin_dir.join("security");
        write_security_mock(&security_bin);
        let _keyring = EnvVarGuard::set("AISW_KEYRING_TEST_DIR", dir.path().join("keychain"));
        let _security = EnvVarGuard::set(
            "AISW_SECURITY_BIN",
            security_bin
                .to_str()
                .expect("security path should be utf-8"),
        );

        let ps = profile_store(dir.path());
        let cs = ConfigStore::new(dir.path());
        ps.create(Tool::Claude, "work").unwrap();
        secure_store::write_profile_secret(Tool::Claude, "work", br#"{"token":"tok"}"#).unwrap();
        let meta = ProfileMeta {
            added_at: Utc::now(),
            auth_method: AuthMethod::OAuth,
            credential_backend: CredentialBackend::SystemKeyring,
            label: None,
        };
        cs.add_profile(Tool::Claude, "work", meta.clone()).unwrap();

        let profile_dir = ps.profile_dir(Tool::Claude, "work");
        let backup_path = manager(dir.path())
            .snapshot(Tool::Claude, "work", &profile_dir, &meta)
            .unwrap();
        let backup_id = backup_path
            .parent()
            .and_then(|p| p.parent())
            .and_then(|p| p.file_name())
            .and_then(|p| p.to_str())
            .unwrap()
            .to_owned();

        secure_store::delete_profile_secret(Tool::Claude, "work").unwrap();
        manager(dir.path()).restore(&backup_id, &ps, &cs).unwrap();

        assert_eq!(
            secure_store::read_profile_secret(Tool::Claude, "work")
                .unwrap()
                .as_deref(),
            Some(br#"{"token":"tok"}"#.as_slice())
        );
    }

    #[test]
    fn snapshot_claude_excludes_runtime_subdirs_and_transient_files() {
        let dir = tempdir().unwrap();
        let profile_dir = make_profile(
            dir.path(),
            Tool::Claude,
            "primary",
            &[
                (".credentials.json", br#"{"claudeAiOauth":{}}"#),
                ("oauth-account.json", br#"{"emailAddress":"a@b.c"}"#),
                ("settings.json", b"{}"),
                (".claude.json.tmp.485790.abc", b"tmp"),
                ("scratch.tmp", b"tmp"),
                ("state.lock", b""),
                ("sessions/1092165.deadbeef.key", b"ephemeral"),
                ("projects/demo/transcript.jsonl", b"{}"),
                ("session-env/s1/env", b"X=1"),
            ],
        );

        let backup_path = manager(dir.path())
            .snapshot(Tool::Claude, "primary", &profile_dir, &profile_meta())
            .unwrap();

        assert!(backup_path.join(".credentials.json").exists());
        assert!(backup_path.join("oauth-account.json").exists());
        assert!(backup_path.join("settings.json").exists());
        assert!(!backup_path.join(".claude.json.tmp.485790.abc").exists());
        assert!(!backup_path.join("scratch.tmp").exists());
        assert!(!backup_path.join("state.lock").exists());
        assert!(!backup_path.join("sessions").exists());
        assert!(!backup_path.join("projects").exists());
        assert!(!backup_path.join("session-env").exists());
    }

    #[test]
    fn snapshot_codex_excludes_runtime_subdirs_and_sqlite_files() {
        let dir = tempdir().unwrap();
        let profile_dir = make_profile(
            dir.path(),
            Tool::Codex,
            "primary",
            &[
                ("auth.json", br#"{"token":"x"}"#),
                ("config.toml", b"cli_auth_credentials_store = \"file\"\n"),
                ("thread_history_1.sqlite", b"bigdb"),
                ("logs_2.sqlite-wal", b"wal"),
                ("logs_2.sqlite-shm", b"shm"),
                ("auth.lock", b""),
                (".auth-canary.abc", b""),
                ("shell_snapshots/s.sh", b"echo hi"),
            ],
        );

        let backup_path = manager(dir.path())
            .snapshot(Tool::Codex, "primary", &profile_dir, &profile_meta())
            .unwrap();

        assert!(backup_path.join("auth.json").exists());
        assert!(backup_path.join("config.toml").exists());
        assert!(!backup_path.join("thread_history_1.sqlite").exists());
        assert!(!backup_path.join("logs_2.sqlite-wal").exists());
        assert!(!backup_path.join("logs_2.sqlite-shm").exists());
        assert!(!backup_path.join("auth.lock").exists());
        assert!(!backup_path.join(".auth-canary.abc").exists());
        assert!(!backup_path.join("shell_snapshots").exists());
    }

    #[test]
    fn snapshot_antigravity_preserves_nested_app_and_shared_files() {
        let dir = tempdir().unwrap();
        let profile_dir = make_profile(
            dir.path(),
            Tool::Antigravity,
            "primary",
            &[
                ("auth-source.json", b"{}"),
                ("app/antigravity-oauth-token", b"tok"),
                ("shared/project.json", b"{}"),
            ],
        );

        let backup_path = manager(dir.path())
            .snapshot(Tool::Antigravity, "primary", &profile_dir, &profile_meta())
            .unwrap();

        assert!(backup_path.join("auth-source.json").exists());
        assert!(backup_path.join("app/antigravity-oauth-token").exists());
        assert!(backup_path.join("shared/project.json").exists());
    }

    #[test]
    fn snapshot_failure_removes_incomplete_backup_directory() {
        let dir = tempdir().unwrap();
        let missing = dir.path().join("does-not-exist");
        let m = manager(dir.path());
        assert!(m
            .snapshot(Tool::Claude, "primary", &missing, &profile_meta())
            .is_err());

        let base = m.backups_dir();
        if base.exists() {
            let remaining: Vec<_> = fs::read_dir(&base).unwrap().collect();
            assert!(remaining.is_empty(), "incomplete backup dir left behind");
        }
    }

    #[test]
    fn prune_keeps_newest_per_tool_profile_and_preserves_manual_dirs() {
        let dir = tempdir().unwrap();
        let claude_dir = make_profile(dir.path(), Tool::Claude, "primary", &[("c.json", b"c")]);
        let agy_dir = make_profile(
            dir.path(),
            Tool::Antigravity,
            "primary",
            &[("a.json", b"a")],
        );
        let m = manager(dir.path());

        let agy_backup = m
            .snapshot(Tool::Antigravity, "primary", &agy_dir, &profile_meta())
            .unwrap();
        for _ in 0..4 {
            m.snapshot(Tool::Claude, "primary", &claude_dir, &profile_meta())
                .unwrap();
        }
        let manual_dir = m.backups_dir().join("incident-20260723-predeploy");
        fs::create_dir_all(&manual_dir).unwrap();
        fs::write(manual_dir.join("note.txt"), b"keep").unwrap();

        m.prune(2).unwrap();

        assert!(
            agy_backup.exists(),
            "older antigravity backup must survive claude churn"
        );
        assert!(
            manual_dir.exists(),
            "non-timestamped manual dir must be preserved"
        );
        let entries = m.list().unwrap();
        let claude_count = entries
            .iter()
            .filter(|e| e.tool == Tool::Claude && e.profile == "primary")
            .count();
        let agy_count = entries
            .iter()
            .filter(|e| e.tool == Tool::Antigravity && e.profile == "primary")
            .count();
        assert_eq!(claude_count, 2);
        assert_eq!(agy_count, 1);
    }

    #[test]
    fn copy_file_skips_vanished_ephemeral_but_errors_on_vanished_credential() {
        let dir = tempdir().unwrap();
        let missing_ephemeral = dir.path().join("ephemeral.key");
        let dst_ephemeral = dir.path().join("out/ephemeral.key");
        let copied = copy_file_with_600(
            Tool::Antigravity,
            Path::new("shared/ephemeral.key"),
            &missing_ephemeral,
            &dst_ephemeral,
        )
        .unwrap();
        assert!(!copied);
        assert!(!dst_ephemeral.exists());

        for (tool, rel) in [
            (Tool::Claude, ".credentials.json"),
            (Tool::Codex, "auth.json"),
            (Tool::Gemini, "oauth_creds.json"),
            (Tool::Antigravity, "app/antigravity-oauth-token"),
        ] {
            let missing_cred = dir.path().join("missing-cred");
            let dst_cred = dir.path().join("out/cred");
            assert!(
                copy_file_with_600(tool, Path::new(rel), &missing_cred, &dst_cred).is_err(),
                "vanished core credential {rel} for {tool:?} must fail"
            );
        }
    }

    #[test]
    fn managed_backup_id_validation_distinguishes_timestamps_from_manual_dirs() {
        assert!(is_managed_backup_id("2026-12-08T11-34-33.625Z-0000"));
        assert!(is_managed_backup_id("2026-01-01T00-00-00.000Z-0"));
        assert!(is_managed_backup_id("2026-12-08T11-34-33.625Z"));
        assert!(is_managed_backup_id("2026-12-08T11-34-33Z"));
        assert!(is_managed_backup_id("2026-12-08T11-34-33Z-12"));

        assert!(!is_managed_backup_id(""));
        assert!(!is_managed_backup_id(
            "incident-20260723-devtools-predeploy"
        ));
        assert!(!is_managed_backup_id(
            "agents-auto-adopt-20260719T102639Z-ApIJUL"
        ));
        assert!(!is_managed_backup_id("2026-12-08T11-34-33.625Z-manual"));
        assert!(!is_managed_backup_id("2026-12-08T11-34-33.62Z"));
        assert!(!is_managed_backup_id("2026-12-08T11-34-33X"));
        assert!(!is_managed_backup_id("2026-12-08T11-34-33.625X"));
    }

    #[test]
    fn prune_zero_removes_managed_backups_and_keeps_manual_dirs() {
        let dir = tempdir().unwrap();
        let profile_dir = make_profile(dir.path(), Tool::Claude, "work", &[("f.json", b"x")]);
        let m = manager(dir.path());
        m.snapshot(Tool::Claude, "work", &profile_dir, &profile_meta())
            .unwrap();
        let manual = m.backups_dir().join("code-baseline-20260803");
        fs::create_dir_all(&manual).unwrap();

        m.prune(0).unwrap();

        assert!(m.list().unwrap().is_empty());
        assert!(manual.exists());
    }

    #[test]
    fn incomplete_snapshot_does_not_evict_last_complete_backup() {
        let dir = tempdir().unwrap();
        let profile_dir = make_profile(
            dir.path(),
            Tool::Claude,
            "primary",
            &[(".credentials.json", b"good")],
        );
        let m = manager(dir.path());
        let complete = m
            .snapshot(Tool::Claude, "primary", &profile_dir, &profile_meta())
            .unwrap();

        // Simulate a newer interrupted snapshot with no .aisw-backup.json marker.
        let incomplete = m
            .backups_dir()
            .join("2099-01-01T00-00-00.000Z-0000")
            .join("claude")
            .join("primary");
        fs::create_dir_all(&incomplete).unwrap();

        // Simulate an in-flight staging directory hidden from list() and prune().
        let staging = m
            .backups_dir()
            .join(".staging-2099-01-01T00-00-01.000Z-0000")
            .join("claude")
            .join("primary");
        fs::create_dir_all(&staging).unwrap();

        m.prune(1).unwrap();

        assert!(
            complete.exists(),
            "incomplete newer snapshot must never evict the last complete backup"
        );
        assert!(
            m.list()
                .unwrap()
                .iter()
                .all(|e| !e.backup_id.starts_with(STAGING_PREFIX)),
            "staging directories must be hidden from list()"
        );
    }

    #[test]
    fn copy_profile_dir_rejects_vanished_credential_subtree_but_tolerates_ephemeral() {
        let dir = tempdir().unwrap();
        let src_root = dir.path().join("profile");
        let dst_root = dir.path().join("dest");
        fs::create_dir_all(&src_root).unwrap();
        fs::create_dir_all(&dst_root).unwrap();

        let missing_shared = src_root.join("shared");
        copy_profile_dir(
            Tool::Antigravity,
            &src_root,
            &missing_shared,
            &dst_root,
            BackupScope::Switch,
        )
        .unwrap();

        let missing_app = src_root.join("app");
        assert!(
            copy_profile_dir(
                Tool::Antigravity,
                &src_root,
                &missing_app,
                &dst_root,
                BackupScope::Switch
            )
            .is_err(),
            "vanished Antigravity app/ subtree may hold core credentials and must fail"
        );
    }

    #[test]
    fn prune_preserving_keeps_pinned_backup_even_under_clock_skew() {
        let dir = tempdir().unwrap();
        let profile_dir = make_profile(dir.path(), Tool::Claude, "work", &[("f.json", b"x")]);
        let m = manager(dir.path());

        let pinned_path = m
            .snapshot(Tool::Claude, "work", &profile_dir, &profile_meta())
            .unwrap();
        let pinned_id = backup_id_from_snapshot_path(&pinned_path).unwrap();

        // Create two snapshots sorting higher (as if taken before a backward clock jump).
        for _ in 0..2 {
            m.snapshot(Tool::Claude, "work", &profile_dir, &profile_meta())
                .unwrap();
        }

        m.prune_preserving(1, Some(&pinned_id)).unwrap();

        assert!(
            pinned_path.exists(),
            "pinned snapshot must not be evicted by higher-sorting backup IDs"
        );
        assert_eq!(m.list().unwrap().len(), 2);
    }

    #[test]
    fn snapshot_full_preserves_nested_claude_and_codex_files_and_sqlite() {
        let dir = tempdir().unwrap();
        let claude_dir = make_profile(
            dir.path(),
            Tool::Claude,
            "primary",
            &[
                (".credentials.json", br#"{"claudeAiOauth":{}}"#),
                ("commands/deploy.md", b"# deploy"),
                ("skills/custom/SKILL.md", b"# skill"),
                ("plugins/ext.json", b"{}"),
                ("projects/demo/transcript.jsonl", b"{}"),
            ],
        );
        let codex_dir = make_profile(
            dir.path(),
            Tool::Codex,
            "primary",
            &[
                ("auth.json", br#"{"token":"x"}"#),
                ("rules/team.rules", b"allow"),
                ("skills/s/SKILL.md", b"# codex skill"),
                ("thread_history_1.sqlite", b"sqlite-bytes"),
            ],
        );

        let m = manager(dir.path());
        let claude_backup = m
            .snapshot_full(Tool::Claude, "primary", &claude_dir, &profile_meta())
            .unwrap();
        assert!(claude_backup.join(".credentials.json").exists());
        assert!(claude_backup.join("commands/deploy.md").exists());
        assert!(claude_backup.join("skills/custom/SKILL.md").exists());
        assert!(claude_backup.join("plugins/ext.json").exists());
        assert!(claude_backup
            .join("projects/demo/transcript.jsonl")
            .exists());

        let codex_backup = m
            .snapshot_full(Tool::Codex, "primary", &codex_dir, &profile_meta())
            .unwrap();
        assert!(codex_backup.join("auth.json").exists());
        assert!(codex_backup.join("rules/team.rules").exists());
        assert!(codex_backup.join("skills/s/SKILL.md").exists());
        assert!(codex_backup.join("thread_history_1.sqlite").exists());
    }

    #[test]
    fn prune_ignores_malformed_metadata_without_evicting_or_deleting() {
        let dir = tempdir().unwrap();
        let profile_dir = make_profile(
            dir.path(),
            Tool::Claude,
            "primary",
            &[(".credentials.json", br#"{"token":"ok"}"#)],
        );
        let m = manager(dir.path());
        let valid = m
            .snapshot(Tool::Claude, "primary", &profile_dir, &profile_meta())
            .unwrap();

        let corrupt_root = m.backups_dir().join("2099-01-01T00-00-00.000Z-0000");
        let corrupt_profile = corrupt_root.join("claude").join("primary");
        fs::create_dir_all(&corrupt_profile).unwrap();
        fs::write(corrupt_profile.join(METADATA_FILE), b"{truncated json").unwrap();

        m.prune(1).unwrap();

        assert!(
            valid.exists(),
            "backup with malformed metadata must not evict a valid backup"
        );
        assert!(
            corrupt_root.exists(),
            "backup with malformed metadata must not be deleted with unknown backend"
        );
    }

    #[test]
    fn claim_staging_root_rejects_id_published_after_precheck() {
        let dir = tempdir().unwrap();
        let base = dir.path().join("backups");
        fs::create_dir_all(&base).unwrap();
        let id = "2026-12-09T00-00-00.000Z-0000";
        let staging = base.join(format!("{STAGING_PREFIX}{id}"));
        let final_root = base.join(id);

        // Simulate peer process finishing rename(.staging-<id> -> <id>) after our precheck.
        fs::create_dir(&final_root).unwrap();
        let claimed = claim_staging_root_after_precheck(&staging, &final_root).unwrap();
        assert!(!claimed, "must reject ID already published after precheck");
        assert!(!staging.exists(), "must remove staging dir on collision");
        assert!(final_root.exists(), "must leave published backup untouched");

        // Fresh ID succeeds; duplicate claim while staging exists returns false.
        let id2 = "2026-12-09T00-00-00.000Z-0001";
        let staging2 = base.join(format!("{STAGING_PREFIX}{id2}"));
        let final_root2 = base.join(id2);
        assert!(claim_staging_root_after_precheck(&staging2, &final_root2).unwrap());
        assert!(!claim_staging_root_after_precheck(&staging2, &final_root2).unwrap());
        assert!(staging2.exists());
    }
}

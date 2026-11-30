//! Self-effect stamp persistence for lane-written workspace and
//! checkpoint mutations.
//!
//! The executor writes maintenance effects (prepare receipts, checkpoint
//! flushes, workspace bookkeeping) on an Execution's behalf. Each write
//! can be accompanied by a stamp minted with the installation-held
//! [`SelfEffectAuthority`]. Reading the stamp back proves the effect is
//! the lane's own; a foreign or missing stamp stays unverifiable and
//! fails closed in Core's provenance gate.

use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use workloop_core::domain::{ExecutionId, InvocationId, sha256_hex};
use workloop_core::provenance::{SelfEffectAuthority, SelfEffectStamp, checkpoint_effect_digest};

/// The default directory holding lane self-effect stamps.
pub const SELF_EFFECT_DIR: &str = ".self-effects";

/// A bounded self-effect stamp is a few hundred bytes; anything larger is
/// not a stamp this module wrote.
pub const MAX_SELF_EFFECT_STAMP_BYTES: u64 = 8 * 1024;

#[derive(Debug)]
pub enum SelfEffectError {
    Io(std::io::Error),
    Invalid(String),
}

impl std::fmt::Display for SelfEffectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(f, "{error}"),
            Self::Invalid(detail) => f.write_str(detail),
        }
    }
}

impl std::error::Error for SelfEffectError {}

impl From<std::io::Error> for SelfEffectError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

/// The installation-held self-effect key file. One key file exists per
/// lane component scope — the executor's state root, the workspace
/// lane's control area, or the remote endpoint's shared self-effects
/// directory — never inside a worker-writable path.
pub const SELF_EFFECT_KEY_FILE: &str = ".self-effect-key";

/// The authority one key file yields. The key id is a tagged
/// fingerprint of the key bytes — never a caller label — so every load
/// site of the same key file produces the same authority: a stamp
/// minted on one lane write path verifies under the same key loaded on
/// another, and no call-site label can split a shared key into
/// mismatched authorities.
fn authority_from_key(key: [u8; 32]) -> SelfEffectAuthority {
    SelfEffectAuthority::new(sha256_hex("self-effect-key-id-v1", &key), key)
}

/// An authority no persisted stamp can verify against — the stand-in a
/// read path uses when the component's key file is absent. The key is
/// minted fresh per call so a forgeable published-constant key (an
/// all-zero or labeled placeholder) can never satisfy `verify_mac`: an
/// absent key fails closed for real.
pub fn placeholder_authority() -> SelfEffectAuthority {
    let mut key = [0u8; 32];
    if std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut key))
        .is_err()
    {
        // No RNG — still never a published constant: mix in
        // process-unique material.
        let seed = sha256_hex(
            "self-effect-placeholder-v1",
            format!(
                "{}:{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0)
            )
            .as_bytes(),
        );
        key.copy_from_slice(&seed.as_bytes()[..32]);
    }
    authority_from_key(key)
}

/// Load the installation's self-effect key, creating it once (mode 0600)
/// when absent. `dir` is the component's self-effect key directory —
/// shared by every lane write path in that scope so a stamp minted on
/// one path verifies under the same authority on another. The key lives
/// in the lane-controlled directory, never in a worker-writable
/// workspace path.
pub fn load_or_create_authority(dir: &Path) -> Result<SelfEffectAuthority, SelfEffectError> {
    std::fs::create_dir_all(dir)?;
    let metadata = std::fs::symlink_metadata(dir)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(SelfEffectError::Invalid(
            "self-effect key directory is a symlink or not a directory".into(),
        ));
    }
    let path = dir.join(SELF_EFFECT_KEY_FILE);
    if let Some(key) = read_key(&path)? {
        return Ok(authority_from_key(key));
    }
    let mut key = [0u8; 32];
    {
        let mut random = std::fs::File::open("/dev/urandom")?;
        random.read_exact(&mut key)?;
    }
    static KEY_COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = dir.join(format!(
        ".self-effect-key-{}-{}.tmp",
        std::process::id(),
        KEY_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp)?;
        file.write_all(&key)?;
        file.sync_all()?;
    }
    match std::fs::hard_link(&tmp, &path) {
        Ok(()) => {
            let _ = std::fs::remove_file(&tmp);
            let _ = std::fs::File::open(dir).and_then(|handle| handle.sync_all());
            Ok(authority_from_key(key))
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            let _ = std::fs::remove_file(&tmp);
            let key = read_key(&path)?
                .ok_or_else(|| SelfEffectError::Invalid("self-effect key is absent".into()))?;
            Ok(authority_from_key(key))
        }
        Err(error) => {
            let _ = std::fs::remove_file(&tmp);
            Err(error.into())
        }
    }
}

/// Load the installation's self-effect key without minting one — the
/// read-path counterpart of [`load_or_create_authority`]. `None` only
/// when the component's key file is absent; a refused key file is an
/// error, never a silent `None`.
pub fn load_authority(dir: &Path) -> Result<Option<SelfEffectAuthority>, SelfEffectError> {
    let metadata = match std::fs::symlink_metadata(dir) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(SelfEffectError::Invalid(
            "self-effect key directory is a symlink or not a directory".into(),
        ));
    }
    Ok(read_key(&dir.join(SELF_EFFECT_KEY_FILE))?.map(authority_from_key))
}

fn read_key(path: &Path) -> Result<Option<[u8; 32]>, SelfEffectError> {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    if metadata.file_type().is_symlink() {
        return Err(SelfEffectError::Invalid(
            "self-effect key path is a symlink".into(),
        ));
    }
    if !metadata.is_file() || metadata.len() != 32 {
        return Err(SelfEffectError::Invalid(
            "self-effect key is not a 32-byte regular file".into(),
        ));
    }
    #[cfg(unix)]
    {
        // Secret material at rest follows the `file:` credential rule:
        // owned by the effective user with owner-only permissions.
        use std::os::unix::fs::MetadataExt;
        if metadata.mode() & 0o077 != 0 {
            return Err(SelfEffectError::Invalid(
                "self-effect key permissions are not owner-only".into(),
            ));
        }
        let euid = unsafe { libc::geteuid() };
        if metadata.uid() != euid {
            return Err(SelfEffectError::Invalid(
                "self-effect key is not owned by the effective user".into(),
            ));
        }
    }
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    let mut key = [0u8; 32];
    file.read_exact(&mut key)?;
    Ok(Some(key))
}

/// Remove one stamp (used when the lane releases the effect it stamped).
pub fn remove_stamp(dir: &Path, subject: &str) {
    let _ = std::fs::remove_file(stamp_path(dir, subject));
}

fn stamp_path(dir: &Path, subject: &str) -> PathBuf {
    let name = sha256_hex("self-effect-stamp-name-v1", subject.as_bytes());
    dir.join(format!("{name}.json"))
}

/// Write one stamp atomically: O_NOFOLLOW create of a private tmp file,
/// fsync, rename, directory fsync. The destination is never followed.
pub fn write_stamp(dir: &Path, stamp: &SelfEffectStamp) -> Result<PathBuf, SelfEffectError> {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    std::fs::create_dir_all(dir)?;
    let metadata = std::fs::symlink_metadata(dir)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(SelfEffectError::Invalid(
            "self-effect stamp directory is a symlink or not a directory".into(),
        ));
    }
    let tmp = dir.join(format!(
        ".stamp-{}-{}.tmp",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let bytes = serde_json::to_vec(stamp)
        .map_err(|error| SelfEffectError::Invalid(format!("stamp serializes: {error}")))?;
    if bytes.len() as u64 > MAX_SELF_EFFECT_STAMP_BYTES {
        return Err(SelfEffectError::Invalid(
            "self-effect stamp exceeds its byte bound".into(),
        ));
    }
    {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
    }
    let destination = stamp_path(dir, &stamp.subject);
    if let Err(error) = std::fs::rename(&tmp, &destination) {
        let _ = std::fs::remove_file(&tmp);
        return Err(error.into());
    }
    let _ = std::fs::File::open(dir).and_then(|handle| handle.sync_all());
    Ok(destination)
}

/// Mint and persist a stamp for one lane-written effect.
pub fn stamp_effect(
    dir: &Path,
    authority: &SelfEffectAuthority,
    execution_id: &ExecutionId,
    invocation_id: &InvocationId,
    subject: &str,
    effect_digest: &str,
) -> Result<SelfEffectStamp, SelfEffectError> {
    let stamp = authority.stamp(execution_id, invocation_id, subject, effect_digest);
    write_stamp(dir, &stamp)?;
    Ok(stamp)
}

/// Read one stamp under the same symlink-refusal and byte bounds the
/// workspace readers use.
pub fn read_stamp(dir: &Path, subject: &str) -> Result<Option<SelfEffectStamp>, SelfEffectError> {
    let path = stamp_path(dir, subject);
    let metadata = match std::fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    if metadata.file_type().is_symlink() {
        return Err(SelfEffectError::Invalid(
            "self-effect stamp path is a symlink".into(),
        ));
    }
    if !metadata.is_file() {
        return Err(SelfEffectError::Invalid(
            "self-effect stamp is not a regular file".into(),
        ));
    }
    if metadata.len() > MAX_SELF_EFFECT_STAMP_BYTES {
        return Err(SelfEffectError::Invalid(
            "self-effect stamp exceeds its byte bound".into(),
        ));
    }
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&path)?;
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    Read::by_ref(&mut file)
        .take(MAX_SELF_EFFECT_STAMP_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_SELF_EFFECT_STAMP_BYTES {
        return Err(SelfEffectError::Invalid(
            "self-effect stamp exceeds its byte bound".into(),
        ));
    }
    let stamp = serde_json::from_slice(&bytes).map_err(|error| {
        SelfEffectError::Invalid(format!("self-effect stamp is corrupt: {error}"))
    })?;
    Ok(Some(stamp))
}

/// Read and verify a stamp against the exact observed effect.
pub fn verify_effect(
    dir: &Path,
    authority: &SelfEffectAuthority,
    execution_id: &ExecutionId,
    invocation_id: &InvocationId,
    subject: &str,
    effect_digest: &str,
) -> Result<SelfEffectStamp, SelfEffectError> {
    let stamp = read_stamp(dir, subject)?
        .ok_or_else(|| SelfEffectError::Invalid("self-effect stamp is absent".into()))?;
    authority
        .verify_stamp(&stamp, execution_id, invocation_id, subject, effect_digest)
        .map_err(|error| SelfEffectError::Invalid(error.to_string()))?;
    Ok(stamp)
}

/// Stamp a checkpoint flush. The digest binds the exact checkpoint bytes
/// the lane wrote, so a later copy of the stamp cannot authenticate a
/// different checkpoint payload.
pub fn stamp_checkpoint(
    dir: &Path,
    authority: &SelfEffectAuthority,
    execution_id: &ExecutionId,
    invocation_id: &InvocationId,
    checkpoint_id: &str,
    bytes: &[u8],
) -> Result<SelfEffectStamp, SelfEffectError> {
    let subject = format!("checkpoint:{checkpoint_id}");
    stamp_effect(
        dir,
        authority,
        execution_id,
        invocation_id,
        &subject,
        &checkpoint_effect_digest(bytes),
    )
}

/// Verify the stamp that must bind one checkpoint flush.
pub fn verify_checkpoint(
    dir: &Path,
    authority: &SelfEffectAuthority,
    execution_id: &ExecutionId,
    invocation_id: &InvocationId,
    checkpoint_id: &str,
    bytes: &[u8],
) -> Result<SelfEffectStamp, SelfEffectError> {
    let subject = format!("checkpoint:{checkpoint_id}");
    verify_effect(
        dir,
        authority,
        execution_id,
        invocation_id,
        &subject,
        &checkpoint_effect_digest(bytes),
    )
}

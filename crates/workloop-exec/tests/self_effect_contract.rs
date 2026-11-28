//! Self-effect stamp contract: lane maintenance writes and checkpoint
//! flushes carry a verifiable marker, and a stamp cannot authenticate a
//! different payload or be read through a planted symlink.

use std::path::{Path, PathBuf};

use workloop_core::domain::{ExecutionId, InvocationId};
use workloop_core::provenance::{SelfEffectAuthority, checkpoint_effect_digest};
use workloop_exec::self_effect::{
    SELF_EFFECT_KEY_FILE, load_authority, load_or_create_authority, read_stamp, stamp_checkpoint,
    stamp_effect, verify_checkpoint, verify_effect,
};

fn tmp_root(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "workloop-self-effect-{}-{}-{}",
        tag,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir.canonicalize().unwrap()
}

fn authority() -> SelfEffectAuthority {
    SelfEffectAuthority::from_secret("install-key-1", b"installation secret")
}

fn execution() -> ExecutionId {
    ExecutionId("e-1".into())
}

fn invocation() -> InvocationId {
    InvocationId("inv-1".into())
}

#[test]
fn workspace_self_effect_stamp_is_verifiable_and_detects_tampering() {
    let root = tmp_root("workspace");
    let authority = authority();
    let subject = "workspace:ws-w-1/receipt";
    let digest = "receipt-digest";
    let stamp = stamp_effect(
        &root,
        &authority,
        &execution(),
        &invocation(),
        subject,
        digest,
    )
    .unwrap();
    assert_eq!(stamp.subject, subject);
    assert_eq!(read_stamp(&root, subject).unwrap().unwrap(), stamp);
    verify_effect(
        &root,
        &authority,
        &execution(),
        &invocation(),
        subject,
        digest,
    )
    .unwrap();
    assert!(
        verify_effect(
            &root,
            &authority,
            &execution(),
            &invocation(),
            subject,
            "different-digest",
        )
        .is_err(),
        "a stamp cannot authenticate a different observed effect"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn checkpoint_flush_stamp_binds_the_written_bytes() {
    let root = tmp_root("checkpoint");
    let authority = authority();
    let bytes = br#"{"stage":"settle","checkpoint":42}"#;
    let stamp = stamp_checkpoint(
        &root,
        &authority,
        &execution(),
        &invocation(),
        "settle",
        bytes,
    )
    .unwrap();
    assert_eq!(stamp.effect_digest, checkpoint_effect_digest(bytes));
    verify_checkpoint(
        &root,
        &authority,
        &execution(),
        &invocation(),
        "settle",
        bytes,
    )
    .unwrap();
    assert!(
        verify_checkpoint(
            &root,
            &authority,
            &execution(),
            &invocation(),
            "settle",
            br#"{"stage":"settle","checkpoint":43}"#,
        )
        .is_err(),
        "a copied checkpoint stamp must not verify different bytes"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn self_effect_stamp_symlink_slot_is_refused_on_read_and_replaced_on_write() {
    let root = tmp_root("symlink");
    let authority = authority();
    let subject = "workspace:ws-w-1/receipt";
    let digest = "receipt-digest";
    stamp_effect(
        &root,
        &authority,
        &execution(),
        &invocation(),
        subject,
        digest,
    )
    .unwrap();
    let path = first_stamp_path(&root);
    let outside = root.join("outside.json");
    std::fs::write(&outside, b"{}").unwrap();
    std::fs::remove_file(&path).unwrap();
    std::os::unix::fs::symlink(&outside, &path).unwrap();
    assert!(
        read_stamp(&root, subject).is_err(),
        "a symlink at the stamp path is refused, never followed"
    );
    // The write side does not refuse the slot: the atomic rename
    // replaces the planted link with the real stamp — the target is
    // never written through and the outside file is untouched.
    stamp_effect(
        &root,
        &authority,
        &execution(),
        &invocation(),
        subject,
        digest,
    )
    .unwrap();
    assert!(
        !std::fs::symlink_metadata(&path)
            .unwrap()
            .file_type()
            .is_symlink(),
        "the rename replaces the planted symlink with a regular stamp"
    );
    assert_eq!(std::fs::read(&outside).unwrap(), b"{}");
    assert_eq!(
        read_stamp(&root, subject).unwrap().unwrap().subject,
        subject
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn self_effect_stamp_read_refuses_an_oversized_file() {
    let root = tmp_root("oversize");
    let authority = authority();
    let subject = "workspace:ws-w-1/receipt";
    stamp_effect(
        &root,
        &authority,
        &execution(),
        &invocation(),
        subject,
        "receipt-digest",
    )
    .unwrap();
    let path = first_stamp_path(&root);
    std::fs::write(
        &path,
        vec![b'x'; workloop_exec::self_effect::MAX_SELF_EFFECT_STAMP_BYTES as usize + 1],
    )
    .unwrap();
    assert!(
        read_stamp(&root, subject).is_err(),
        "an oversized stamp is refused before parsing"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn self_effect_key_refuses_non_owner_only_modes() {
    let root = tmp_root("key-mode");
    let key_dir = root.join("keys");
    std::fs::create_dir_all(&key_dir).unwrap();
    let key_path = key_dir.join(SELF_EFFECT_KEY_FILE);
    std::fs::write(&key_path, [7u8; 32]).unwrap();
    std::fs::set_permissions(
        &key_path,
        std::os::unix::fs::PermissionsExt::from_mode(0o644),
    )
    .unwrap();
    assert!(
        load_authority(&key_dir).is_err(),
        "a group/world-readable key file is refused, never accepted"
    );
    assert!(
        load_or_create_authority(&key_dir).is_err(),
        "a weak-mode key is refused, not silently replaced"
    );
    // The owner-only file the lane mints still loads.
    std::fs::set_permissions(
        &key_path,
        std::os::unix::fs::PermissionsExt::from_mode(0o600),
    )
    .unwrap();
    assert!(load_authority(&key_dir).unwrap().is_some());
    let _ = std::fs::remove_dir_all(&root);
}

/// The `file:` credential rule also demands the key be owned by the
/// effective user — proving it takes a file owned by another uid,
/// which only root can stage. Run explicitly as root:
/// `cargo test -p workloop-exec self_effect_key_refuses_a_non_owner_owned_file -- --ignored`.
#[test]
#[ignore = "requires root to chown the key file"]
fn self_effect_key_refuses_a_non_owner_owned_file() {
    assert_eq!(unsafe { libc::geteuid() }, 0, "must run as root");
    let root = tmp_root("key-owner");
    let key_dir = root.join("keys");
    std::fs::create_dir_all(&key_dir).unwrap();
    let key_path = key_dir.join(SELF_EFFECT_KEY_FILE);
    std::fs::write(&key_path, [7u8; 32]).unwrap();
    std::fs::set_permissions(
        &key_path,
        std::os::unix::fs::PermissionsExt::from_mode(0o600),
    )
    .unwrap();
    // Any uid other than 0 (the test's euid) is a foreign owner.
    nix_chown(&key_path, 65534);
    assert!(
        load_authority(&key_dir).is_err(),
        "a key owned by another uid is refused"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(unix)]
fn nix_chown(path: &Path, uid: u32) {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::chown(c.as_ptr(), uid, u32::MAX) }, 0);
}

#[test]
fn load_authority_never_mints_a_key() {
    let root = tmp_root("load-only");
    let key_dir = root.join("keys");
    // Read path on a missing directory: no key materializes.
    assert!(load_authority(&key_dir).unwrap().is_none());
    assert!(!key_dir.join(SELF_EFFECT_KEY_FILE).exists());
    // Same for an existing but empty key directory.
    std::fs::create_dir_all(&key_dir).unwrap();
    assert!(load_authority(&key_dir).unwrap().is_none());
    assert!(!key_dir.join(SELF_EFFECT_KEY_FILE).exists());
    let _ = std::fs::remove_dir_all(&root);
}

fn first_stamp_path(dir: &Path) -> PathBuf {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| path.extension().is_some_and(|ext| ext == "json"))
        .expect("one stamp file")
}

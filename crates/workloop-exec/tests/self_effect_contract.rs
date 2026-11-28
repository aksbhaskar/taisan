//! Self-effect stamp contract: lane maintenance writes and checkpoint
//! flushes carry a verifiable marker, and a stamp cannot authenticate a
//! different payload or be read through a planted symlink.

use std::path::{Path, PathBuf};

use workloop_core::domain::{ExecutionId, InvocationId};
use workloop_core::provenance::{SelfEffectAuthority, checkpoint_effect_digest};
use workloop_exec::self_effect::{
    read_stamp, stamp_checkpoint, stamp_effect, verify_checkpoint, verify_effect,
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
fn self_effect_stamp_write_refuses_a_symlink_slot() {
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

fn first_stamp_path(dir: &Path) -> PathBuf {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| path.extension().is_some_and(|ext| ext == "json"))
        .expect("one stamp file")
}

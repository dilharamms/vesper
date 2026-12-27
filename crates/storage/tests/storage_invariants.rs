#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::io::{self, Write};
use std::sync::{Arc, Mutex};
use tempfile::TempDir;
use tracing_subscriber::fmt::MakeWriter;
use vesper_domain::{EngineFamily, OsFamily, Profile, ProfileState, ProxyGeo, SnapshotMode};
use vesper_storage::{
    redact_sensitive_text, ControlPlaneStore, MasterKey, ProfileSandbox, RedactingMakeWriter,
    SecretString, SnapshotManager, StaticMasterKeyProvider, VaultCipher,
};

#[derive(Clone, Default)]
struct SharedBuffer(Arc<Mutex<Vec<u8>>>);

impl SharedBuffer {
    fn contents(&self) -> String {
        let guard = self.0.lock().expect("lock buffer");
        String::from_utf8_lossy(&guard).into_owned()
    }
}

struct BufferWriter(Arc<Mutex<Vec<u8>>>);

impl Write for BufferWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut guard = self.0.lock().expect("lock buffer");
        guard.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for SharedBuffer {
    type Writer = BufferWriter;

    fn make_writer(&'a self) -> Self::Writer {
        BufferWriter(Arc::clone(&self.0))
    }
}

#[test]
fn sqlite_enforces_wal_and_foreign_keys_and_event_sourced_fsm() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("control.db");
    let key_provider = StaticMasterKeyProvider::new(MasterKey::generate());
    let mut store = ControlPlaneStore::open(&db_path, &key_provider).expect("open db");

    let (journal_mode, fk_enabled) = store.pragma_status().expect("pragma status");
    assert_eq!(journal_mode.to_ascii_lowercase(), "wal");
    assert!(fk_enabled, "PRAGMA foreign_keys must be ON");

    let geo = ProxyGeo {
        country_code: "US".to_owned(),
        region: Some("CA".to_owned()),
        city: Some("San Jose".to_owned()),
        expected_timezone: "America/Los_Angeles".to_owned(),
        expected_locale: "en-US".to_owned(),
        expected_accept_language: "en-US,en;q=0.9".to_owned(),
    };
    let profile = Profile::create(
        "agent-alpha",
        EngineFamily::Chromium,
        OsFamily::Windows,
        1337,
        Some(geo),
    )
    .expect("create profile");

    store.insert_profile(&profile).expect("insert profile");
    let fetched = store
        .get_profile_by_id(profile.profile_id)
        .expect("fetch by id");
    assert_eq!(fetched.persona_hash, profile.persona_hash);
    assert_eq!(fetched.state, ProfileState::Created);

    // Invalid jump must fail without mutating DB state.
    assert!(store
        .transition_profile(profile.profile_id, ProfileState::Running, "bad jump")
        .is_err());
    assert_eq!(
        store
            .get_profile_by_id(profile.profile_id)
            .expect("fetch")
            .state,
        ProfileState::Created
    );

    // Legal transitions produce an event-sourced audit log.
    store
        .transition_profile(
            profile.profile_id,
            ProfileState::ValidatingProxy,
            "start proxy probe",
        )
        .expect("to validating");
    store
        .transition_profile(
            profile.profile_id,
            ProfileState::ProvisioningStorage,
            "proxy healthy",
        )
        .expect("to provisioning");

    // Deleting an active profile must be rejected.
    assert!(store.delete_profile(profile.profile_id).is_err());

    let events = store
        .list_profile_events(profile.profile_id)
        .expect("list events");
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].from, ProfileState::Created);
    assert_eq!(events[0].to, ProfileState::ValidatingProxy);
    assert_eq!(events[1].to, ProfileState::ProvisioningStorage);
}

#[test]
fn aes_256_gcm_vault_round_trip_unique_nonces_and_tamper_rejection() {
    let key1 = MasterKey::generate();
    let key2 = MasterKey::generate();
    let cipher1 = VaultCipher::new(key1.clone());
    let cipher2 = VaultCipher::new(key2);

    let secret = SecretString::new("socks5://user_alpha:SuperSecretPass99!@10.0.0.5:1080");
    assert_eq!(format!("{secret}"), "[REDACTED]");
    assert_eq!(format!("{secret:?}"), "[REDACTED]");

    let aad = b"secret-1:proxy_cred:v1";
    let blob_a = cipher1.encrypt(aad, &secret).expect("encrypt A");
    let blob_b = cipher1.encrypt(aad, &secret).expect("encrypt B");

    // Per-record random nonces guarantee semantic security (different ciphertexts).
    assert_ne!(blob_a.nonce, blob_b.nonce);
    assert_ne!(blob_a.ciphertext, blob_b.ciphertext);

    let decrypted = cipher1.decrypt(aad, &blob_a).expect("decrypt A");
    assert_eq!(decrypted.expose_secret(), secret.expose_secret());

    // Wrong key fails closed.
    assert!(cipher2.decrypt(aad, &blob_a).is_err());

    // Wrong AAD fails closed.
    assert!(cipher1.decrypt(b"wrong-aad", &blob_a).is_err());

    // Tampered ciphertext fails closed.
    let mut tampered = blob_a;
    tampered.ciphertext[0] ^= 0xFF;
    assert!(cipher1.decrypt(aad, &tampered).is_err());

    // End-to-end DB vault round-trip.
    let key_provider = StaticMasterKeyProvider::new(key1);
    let mut store = ControlPlaneStore::open_in_memory(&key_provider).expect("in-memory db");
    store
        .put_secret("proxy-us-east", None, &secret)
        .expect("store secret");
    let restored = store.get_secret("proxy-us-east").expect("read secret");
    assert_eq!(restored.expose_secret(), secret.expose_secret());

    let meta_list = store.list_secrets().expect("list secrets");
    assert_eq!(meta_list.len(), 1);
    assert_eq!(meta_list[0].name, "proxy-us-east");
}

#[test]
fn structured_tracing_redacts_tokens_passwords_proxies_and_cookies() {
    let buffer = SharedBuffer::default();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(RedactingMakeWriter::new(buffer.clone()))
        .finish();

    let raw_secret = SecretString::new("MY_TOP_SECRET_VALUE_9876");
    tracing::subscriber::with_default(subscriber, || {
        tracing::info!(
            secret = %raw_secret,
            proxy = "socks5://alice:Hunter2Password@proxy.example.com:1080/path",
            auth = "Bearer eyJhbGciOiJIUzI1NiJ9.supersecretpayload.sig",
            cookie = "Cookie: session_id=abc123xyz987; csrftoken=deadbeef",
            "password=InlinePassword123 token=tok_live_secret999"
        );
    });

    let logs = buffer.contents();
    assert!(!logs.contains("MY_TOP_SECRET_VALUE_9876"));
    assert!(!logs.contains("Hunter2Password"));
    assert!(!logs.contains("supersecretpayload"));
    assert!(!logs.contains("abc123xyz987"));
    assert!(!logs.contains("InlinePassword123"));
    assert!(!logs.contains("tok_live_secret999"));
    assert!(logs.contains("[REDACTED]"));

    let direct = redact_sensitive_text("Set-Cookie: sid=secretcookie123");
    assert!(!direct.contains("secretcookie123"));
}

#[test]
fn profile_sandbox_rejects_traversal_and_atomic_snapshot_restore_preserves_hashes() {
    let tmp = TempDir::new().expect("tempdir");
    let sandbox = ProfileSandbox::new(tmp.path()).expect("sandbox");
    let snapshots = SnapshotManager::new(tmp.path()).expect("snapshots");
    let profile = Profile::create("snap-01", EngineFamily::Gecko, OsFamily::Linux, 777, None)
        .expect("profile");

    // Traversal and absolute paths MUST be rejected.
    assert!(sandbox
        .resolve_safe_path(profile.profile_id, "../escape.txt")
        .is_err());
    assert!(sandbox
        .resolve_safe_path(profile.profile_id, "sub/../../escape.txt")
        .is_err());

    // Populate legitimate sandbox files.
    let prefs_path = sandbox
        .resolve_safe_path(profile.profile_id, "prefs.js")
        .expect("safe prefs");
    fs::write(
        &prefs_path,
        b"user_pref(\"intl.locale.requested\", \"en-US\");",
    )
    .expect("write");

    let nested_path = sandbox
        .resolve_safe_path(profile.profile_id, "storage/default/state.json")
        .expect("safe nested");
    fs::create_dir_all(nested_path.parent().expect("parent")).expect("mkdir");
    fs::write(&nested_path, b"{\"warmed\":true}").expect("write nested");

    let profile_dir = sandbox
        .ensure_profile_dir(profile.profile_id)
        .expect("profile dir");
    let pre_snapshot_hash =
        SnapshotManager::compute_directory_digest(&profile_dir).expect("pre digest");

    let (manifest, snap_dir) = snapshots
        .create_snapshot(profile.profile_id, SnapshotMode::Persist, &sandbox)
        .expect("create snapshot");
    assert_eq!(manifest.file_count, 2);
    assert_eq!(manifest.manifest_sha256, pre_snapshot_hash);

    // Mutate live profile dir drastically.
    fs::write(&prefs_path, b"MUTATED_BY_SESSION").expect("mutate");
    fs::remove_file(&nested_path).expect("delete nested");
    let mutated_hash =
        SnapshotManager::compute_directory_digest(&profile_dir).expect("mutated digest");
    assert_ne!(mutated_hash, pre_snapshot_hash);

    // Restore snapshot -> post-restore digest MUST equal pre-snapshot digest.
    snapshots
        .restore_snapshot(profile.profile_id, &snap_dir, &sandbox)
        .expect("restore snapshot");
    let post_restore_hash =
        SnapshotManager::compute_directory_digest(&profile_dir).expect("post restore digest");
    assert_eq!(post_restore_hash, pre_snapshot_hash);

    // Tamper with a snapshot file -> verification & restore MUST fail closed!
    fs::write(snap_dir.join("files").join("prefs.js"), b"TAMPERED").expect("tamper");
    assert!(snapshots.verify_snapshot(&snap_dir).is_err());
    assert!(snapshots
        .restore_snapshot(profile.profile_id, &snap_dir, &sandbox)
        .is_err());
}

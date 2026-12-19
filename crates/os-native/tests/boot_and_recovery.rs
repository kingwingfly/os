//! NAT-01, NAT-02, NAT-04: Stage 0 signature fail-closed, offline boot, clean restart,
//! real `SIGKILL` crash recovery, and `format_version` mismatch protection without data loss.

mod common;

use common::{TempDir, boot_host, exec_sh, test_bundle_dir, test_trust_path};
use os_native::{NativeBootConfig, NativeOsHost};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn copy_dir_recursive(src: &Path, dst: &Path) {
    std::fs::create_dir_all(dst).expect("mkdir dst");
    for entry in std::fs::read_dir(src).expect("read_dir src") {
        let entry = entry.expect("dir entry");
        let ty = entry.file_type().expect("file_type");
        let dst_path = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_recursive(&entry.path(), &dst_path);
        } else if ty.is_file() {
            std::fs::copy(entry.path(), dst_path).expect("copy file");
        }
    }
}

#[test]
fn cli_rejects_trust_path_inside_candidate() {
    let temp = TempDir::new("trust-cli");
    let bundle = temp.path().join("candidate");
    std::fs::create_dir(&bundle).unwrap();
    let publisher = bundle.join("publisher.json");
    std::fs::write(&publisher, b"{}").unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_os-native"))
        .args(["run", "--bundle"])
        .arg(&bundle)
        .arg("--state")
        .arg(temp.path().join("state"))
        .arg("--trust")
        .arg(&publisher)
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("outside the candidate bundle"));
}

#[test]
#[ignore = "requires signed Release v2 bundle; run with OS_NATIVE_TEST_BUNDLE=<dir> cargo test -p os-native -- --ignored --test-threads=1"]
fn nat01_signature_fail_closed_and_full_offline_boot() {
    let bundle = test_bundle_dir();

    // A signed bundle with its own publisher.json still needs independent host trust.
    {
        let state = TempDir::new("nat01-self-signed");
        let mut cfg = NativeBootConfig::new(bundle.clone(), state.path().to_path_buf());
        let err = NativeOsHost::boot(cfg.clone()).err().unwrap();
        assert!(err.contains("external trust anchor"));
        cfg.trust_path = Some(bundle.join("publisher.json"));
        assert!(NativeOsHost::boot(cfg).err().unwrap().contains("outside"));
    }

    // 2. Tampered release signature must fail closed.
    {
        let bad_sig_bundle = TempDir::new("nat01-bad-rel-sig");
        copy_dir_recursive(&bundle, bad_sig_bundle.path());
        let release_bytes = std::fs::read(bad_sig_bundle.path().join("release.json")).unwrap();
        let release_id = os_image::digest(&release_bytes);
        let sig_path = bad_sig_bundle
            .path()
            .join(format!("releases/{release_id}/signature.json"));
        let raw = std::fs::read_to_string(&sig_path).unwrap();
        let mut sig_json: serde_json::Value =
            serde_json::from_str(&raw).expect("parse release signature.json");
        let old_sig = sig_json["signature"]
            .as_str()
            .expect("signature field in signature.json")
            .to_string();
        let mut bytes = old_sig.into_bytes();
        bytes[0] = if bytes[0] == b'a' { b'b' } else { b'a' };
        sig_json["signature"] = serde_json::Value::String(String::from_utf8(bytes).unwrap());
        std::fs::write(&sig_path, serde_json::to_string_pretty(&sig_json).unwrap()).unwrap();

        let state = TempDir::new("nat01-bad-rel-sig-state");
        let mut cfg = NativeBootConfig::new(
            bad_sig_bundle.path().to_path_buf(),
            state.path().to_path_buf(),
        );
        cfg.trust_path = Some(test_trust_path());
        let err = NativeOsHost::boot(cfg)
            .err()
            .expect("boot with tampered release signature must fail closed");
        assert!(
            err.contains("signature") || err.contains("invalid") || err.contains("verify"),
            "unexpected error for tampered release signature: {err}"
        );
    }

    // 3. Tampered image signature must fail closed.
    {
        let bad_img_bundle = TempDir::new("nat01-bad-img-sig");
        copy_dir_recursive(&bundle, bad_img_bundle.path());
        let sig_entry = std::fs::read_dir(bad_img_bundle.path().join("images"))
            .unwrap()
            .filter_map(|e| e.ok())
            .find(|e| e.path().extension().and_then(|s| s.to_str()) == Some("sig"))
            .expect("at least one .sig in images/");
        let mut raw = std::fs::read(sig_entry.path()).unwrap();
        let flip_idx = raw.len().saturating_sub(4);
        raw[flip_idx] ^= 0x01;
        std::fs::write(sig_entry.path(), raw).unwrap();

        let state = TempDir::new("nat01-bad-img-sig-state");
        let mut cfg = NativeBootConfig::new(
            bad_img_bundle.path().to_path_buf(),
            state.path().to_path_buf(),
        );
        cfg.trust_path = Some(test_trust_path());
        let err = NativeOsHost::boot(cfg)
            .err()
            .expect("boot with tampered image signature must fail closed");
        assert!(
            err.contains("signature") || err.contains("invalid") || err.contains("verify"),
            "unexpected error for tampered image signature: {err}"
        );
    }

    // 4. Full offline verified Stage 0 -> Stage 1 -> Stage 2 boot.
    let state = TempDir::new("nat01-boot-state");
    let host = boot_host(state.path(), false);

    let info = host.inspect_blocking();
    assert_eq!(
        info.stage, "stage2",
        "expected Stage 2 after switch_root: {info:?}"
    );
    assert!(info.boot_healthy, "expected /run/os/boot-healthy: {info:?}");
    assert!(
        info.root_volume.is_some(),
        "expected mounted CowFs root volume"
    );

    // Verify /run/os/boot-healthy, /run/os/root, /proc/self/mountinfo, absence of remote devices,
    // and seeded account file modes.
    let out = exec_sh(
        &host,
        0,
        "set -e
test -f /run/os/boot-healthy
test -f /run/os/root
cat /proc/self/mountinfo
echo '---DEVS---'
for d in /dev/archive /dev/media /dev/snd; do
  if [ -e \"$d\" ]; then
    echo \"UNEXPECTED_DEV:$d\"
    exit 1
  fi
done
echo 'NO_REMOTE_DEVS'
test -f /etc/passwd
test -f /etc/group
test -f /etc/shadow
test -f /etc/sudoers
grep -q 'VERSION_ID=\"3\"' /etc/os-release
if grep -q '^user:' /etc/passwd; then
  echo 'UNEXPECTED_LEGACY_USER'
  exit 1
fi
if echo bad > /etc/ro-check 2>/dev/null; then
  echo 'ETC_NOT_RO'
  exit 1
fi
stat -c '%a %n' /etc/shadow /etc/sudoers
",
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.exit_code, 0,
        "NAT-01 inspection script failed (exit={}): stdout={stdout}\nstderr={stderr}",
        out.exit_code
    );
    assert!(
        stdout.contains("cowfs"),
        "mountinfo missing cowfs: {stdout}"
    );
    assert!(
        stdout.contains("image"),
        "mountinfo missing image /usr: {stdout}"
    );
    assert!(
        stdout.contains("tmpfs"),
        "mountinfo missing tmpfs /tmp: {stdout}"
    );
    assert!(stdout.contains("proc"), "mountinfo missing proc: {stdout}");
    assert!(
        stdout.contains("devtmpfs"),
        "mountinfo missing devtmpfs: {stdout}"
    );
    assert!(
        stdout.contains("devpts"),
        "mountinfo missing devpts: {stdout}"
    );
    assert!(
        stdout.contains("NO_REMOTE_DEVS"),
        "unexpected remote devices: {stdout}"
    );
    assert!(
        stdout.contains("600 /etc/shadow"),
        "shadow mode mismatch: {stdout}"
    );
    assert!(
        stdout.contains("440 /etc/sudoers"),
        "sudoers mode mismatch: {stdout}"
    );

    assert!(
        host.shutdown_blocking().expect("clean shutdown"),
        "expected clean CowFs shutdown"
    );
}

#[test]
#[ignore = "requires signed Release v2 bundle; run with OS_NATIVE_TEST_BUNDLE=<dir> cargo test -p os-native -- --ignored --test-threads=1"]
fn nat02_clean_restart_and_sigkill_crash_recovery() {
    let state = TempDir::new("nat02-state");

    // Phase 1: Initial boot, assert RO `/etc`, write persistent `/home` + `/var` files, clean shutdown.
    let vol_uuid = {
        let host = boot_host(state.path(), false);
        let vol = host
            .inspect_blocking()
            .root_volume
            .expect("root volume uuid");
        let out = exec_sh(
            &host,
            0,
            "set -e
if printf 'should-fail\\n' > /etc/native-test.conf 2>/dev/null; then
  echo 'ETC_NOT_RO'
  exit 91
fi
printf 'persisted-across-clean-restart\\n' > /home/clean.txt
mkdir -p /var/lib/os
printf 'native-host-config=1\\n' > /var/lib/os/native-test.conf
",
        );
        assert_eq!(
            out.exit_code,
            0,
            "phase 1 write failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(host.shutdown_blocking().expect("clean shutdown 1"));
        vol
    };

    // Phase 2: Clean reboot on the same `$STATE` verifies persistence & same root volume.
    {
        let host = boot_host(state.path(), false);
        let info = host.inspect_blocking();
        assert_eq!(info.root_volume.as_deref(), Some(vol_uuid.as_str()));
        let out = exec_sh(
            &host,
            0,
            "set -e
cat /home/clean.txt
cat /var/lib/os/native-test.conf
",
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert_eq!(
            out.exit_code,
            0,
            "phase 2 read failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(stdout.contains("persisted-across-clean-restart"));
        assert!(stdout.contains("native-host-config=1"));
        assert!(host.shutdown_blocking().expect("clean shutdown 2"));
    }

    // Phase 3: Real `SIGKILL` (`kill -9`) on a spawned `os-native run` process.
    let bin = env!("CARGO_BIN_EXE_os-native");
    let ready_file = state.path().join("ready.json");
    let token_file = state.path().join("bootstrap.tok");
    let seat_sock = state.path().join("seat.sock");

    let mut child = Command::new(bin)
        .args([
            "run",
            "--bundle",
            test_bundle_dir().to_str().unwrap(),
            "--state",
            state.path().to_str().unwrap(),
            "--trust",
            test_trust_path().to_str().unwrap(),
            "--no-console-shell",
            "--ready-file",
            ready_file.to_str().unwrap(),
            "--bootstrap-token-file",
            token_file.to_str().unwrap(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn os-native run");

    let deadline = Instant::now() + Duration::from_secs(30);
    while !ready_file.is_file() {
        if let Some(status) = child.try_wait().expect("try_wait child") {
            let output = child.wait_with_output().unwrap();
            panic!(
                "os-native exited early ({status}): {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for ready.json"
        );
        std::thread::sleep(Duration::from_millis(50));
    }

    // Record current root_epoch before writing, write `/home/user/crash.txt`, wait for the
    // automatic 5-second Contract §2.15 dirty-commit deadline to advance `root_epoch` durably
    // on SQLite WAL + packs, then send real `SIGKILL` (`kill -9`) with zero graceful shutdown!
    let epoch_before: u64 = {
        let out = Command::new(bin)
            .args([
                "inspect",
                "--state",
                state.path().to_str().unwrap(),
                "--json",
            ])
            .output()
            .expect("inspect before write");
        assert!(out.status.success());
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        v["root_epoch"].as_u64().unwrap()
    };

    let exec_out = Command::new(bin)
        .args([
            "exec",
            "--target",
            &format!("unix://{}", seat_sock.display()),
            "--token-file",
            token_file.to_str().unwrap(),
            "--",
            "/bin/sh",
            "-c",
            "printf 'survived-real-sigkill\\n' > /home/crash.txt",
        ])
        .output()
        .expect("run os-native exec");
    if !exec_out.status.success() {
        let _ = child.kill();
        let _ = child.wait();
        panic!(
            "os-native exec failed: stdout={} stderr={}",
            String::from_utf8_lossy(&exec_out.stdout),
            String::from_utf8_lossy(&exec_out.stderr)
        );
    }

    let commit_deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let out = Command::new(bin)
            .args([
                "inspect",
                "--state",
                state.path().to_str().unwrap(),
                "--json",
            ])
            .output()
            .expect("inspect after write");
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        let epoch_now = v["root_epoch"].as_u64().unwrap_or(0);
        if epoch_now > epoch_before {
            break;
        }
        if Instant::now() >= commit_deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!(
                "timed out waiting for CowFs dirty-commit deadline to advance epoch past {epoch_before}"
            );
        }
        std::thread::sleep(Duration::from_millis(200));
    }

    // Send real SIGKILL (`kill -9`) — no graceful shutdown, dirty mount marker remains on SQLite.
    child.kill().expect("SIGKILL os-native child");
    let kill_status = child.wait().expect("wait killed child");
    assert!(
        !kill_status.success(),
        "expected non-zero exit after SIGKILL"
    );

    // Phase 4: Reboot directly on the crashed `$STATE` — Stage 1 runs `cowfsck` recovery and boots cleanly!
    {
        let host = boot_host(state.path(), false);
        let info = host.inspect_blocking();
        assert!(info.boot_healthy, "recovery boot must reach boot-healthy");
        assert_eq!(info.root_volume.as_deref(), Some(vol_uuid.as_str()));

        let out = exec_sh(
            &host,
            0,
            "set -e
cat /home/clean.txt
cat /home/crash.txt
/bin/cowfs info /
",
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            out.exit_code, 0,
            "post-SIGKILL check failed: stdout={stdout}\nstderr={stderr}"
        );
        assert!(stdout.contains("persisted-across-clean-restart"));
        assert!(stdout.contains("survived-real-sigkill"));
        assert!(host.shutdown_blocking().expect("clean shutdown 4"));
    }
}

#[test]
#[ignore = "requires signed Release v2 bundle; run with OS_NATIVE_TEST_BUNDLE=<dir> cargo test -p os-native -- --ignored --test-threads=1"]
fn nat04_format_version_mismatch_fails_without_data_loss() {
    let state = TempDir::new("nat04-state");

    // 1. Boot cleanly and store precious data on persistent `/home` (`@home` subvolume).
    {
        let host = boot_host(state.path(), false);
        let out = exec_sh(
            &host,
            0,
            "set -e
printf 'precious-user-data-v1\\n' > /home/precious.txt
",
        );
        assert_eq!(
            out.exit_code,
            0,
            "write precious.txt failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(host.shutdown_blocking().expect("clean shutdown"));
    }

    // 2. Simulate an incompatible future format_version (`99`) in `$STATE/cowfs.sqlite3`.
    {
        let store = os_cowfs::native_sqlite::NativeSqliteHeadStore::open(state.path())
            .expect("open NativeSqliteHeadStore");
        store
            .set_stored_format_version(99)
            .expect("bump format_version to 99");
    }

    // 3. Booting with an unsupported format_version MUST fail without wiping or reformatting.
    {
        let mut cfg = NativeBootConfig::new(test_bundle_dir(), state.path().to_path_buf());
        cfg.spawn_console_shell = false;
        cfg.boot_timeout = Duration::from_secs(15);
        cfg.trust_path = Some(test_trust_path());
        let err = NativeOsHost::boot(cfg)
            .err()
            .expect("boot with unsupported format_version=99 must fail");
        assert!(
            err.to_lowercase().contains("format")
                || err.to_lowercase().contains("version")
                || err.to_lowercase().contains("incompatible")
                || err.contains("99"),
            "unexpected format_version mismatch error: {err}"
        );
    }

    // 4. Restore format_version = 1 and confirm user data is 100% intact.
    {
        use std::ffi::{CString, c_char, c_int, c_void};
        use std::ptr;

        type Callback =
            unsafe extern "C" fn(*mut c_void, c_int, *mut *mut c_char, *mut *mut c_char) -> c_int;
        #[link(name = "sqlite3")]
        unsafe extern "C" {
            fn sqlite3_open_v2(
                filename: *const c_char,
                db: *mut *mut c_void,
                flags: c_int,
                vfs: *const c_char,
            ) -> c_int;
            fn sqlite3_exec(
                db: *mut c_void,
                sql: *const c_char,
                callback: Option<Callback>,
                arg: *mut c_void,
                errmsg: *mut *mut c_char,
            ) -> c_int;
            fn sqlite3_close_v2(db: *mut c_void) -> c_int;
        }

        const SQLITE_OPEN_READWRITE: c_int = 2;
        let path = state.path().join("cowfs.sqlite");
        let filename = CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
        let sql = c"INSERT OR REPLACE INTO meta (key, value) VALUES ('format_version', '1')";
        let mut db = ptr::null_mut();
        // SAFETY: the filename and SQL live through their calls. SQLite owns the handle until close.
        unsafe {
            let opened = sqlite3_open_v2(
                filename.as_ptr(),
                &mut db,
                SQLITE_OPEN_READWRITE,
                ptr::null(),
            );
            if opened != 0 {
                sqlite3_close_v2(db);
                panic!("opening cowfs.sqlite failed with SQLite status {opened}");
            }
            let restored = sqlite3_exec(db, sql.as_ptr(), None, ptr::null_mut(), ptr::null_mut());
            let closed = sqlite3_close_v2(db);
            assert_eq!(restored, 0, "restore format_version to 1");
            assert_eq!(closed, 0, "close cowfs.sqlite");
        }
    }

    {
        let host = boot_host(state.path(), false);
        let out = exec_sh(&host, 0, "cat /home/precious.txt");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert_eq!(
            out.exit_code,
            0,
            "read precious.txt after restore failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(stdout.trim(), "precious-user-data-v1");
        assert!(host.shutdown_blocking().expect("clean shutdown 2"));
    }
}

// =============================================================================
// Automated End-to-End GPT + FAT32 ESP + LUKS2 + pacstrap Cold-Boot & DdiKind::App
// Isolated RO nodev,nosuid Execution Integration Tests (Zero External Prerequisites!)
// =============================================================================

mod cold_boot_and_app_ddi_e2e {
    use super::*;
    use abi::boot::{
        BlsEntrySource, VERIFIED_BOOT_PLAN_ESP_REL, VerifiedBootPlan,
        default_initramfs_descriptor_with_digest, default_uki_descriptor,
        parse_bls_entry_with_source, parse_crypttab_strict, parse_kernel_descriptor,
        parse_loader_conf,
    };
    use abi::boot_ctl::{BOOT_IOC_BLESS, SecurityStateRecord};
    use abi::contract::{cowfs_ioctl, loop_ioctl, mount_flags, unshare_flags};
    use abi::volume::{BlkApplyGptPartition, BlkApplyGptReq};
    use cowtree::{VolumeId, WriterMode};
    use os_core::bootstrap::verify_root_only_accounts;
    use os_cowfs::archive_pack::{
        CowPackEntry, CowPackEntryKind, CowPackOptions, pack_entries_to_cowpack_vec,
    };
    use os_cowfs::gpt::{GPT_TYPE_ESP, GPT_TYPE_LUKS};
    use os_cowfs::partition::{PartitionableBlockDevice, VolumeDeviceBlockBacking};
    use os_cowfs::vfat::VfatFs;
    use os_cowfs::{
        CowFs, CowFsConfig, CowFsOpenMode, DmCryptBlockBacking, format_block_store,
    };
    use os_image::{
        ALG_ML_DSA_87, ALG_SLH_DSA_SHA2_256S, CatalogDdiManifestV4, CatalogScope,
        ColdRootDelegationV4, DELEGATION_VERSION, DdiKind, Entry, Image, Kind, LoaderMeta, Node,
        OFFICIAL_PUBLISHER, Range, Release, SIGNING_DOMAIN_IMAGE_V4, SIGNING_DOMAIN_KERNEL_V4,
        SIGNING_DOMAIN_RELEASE_V4, Trust, b64url_encode, key_id_hex,
        mldsa87_public_key_from_seed, sign_catalog_ddi_v4, sign_cold_root_delegation_v4,
        sign_dual_v4, slh_dsa_keygen, slh_dsa_public_key_from_secret,
    };
    use os_native::gpt_disk::FileRawBlockDevice;
    use os_native::kernel_actor::now_timespec;
    use os_package::app_launch::AppMountPolicy;
    use os_package::index::{
        PKG_INDEX_FORMAT, PKG_INDEX_SCHEMA_VERSION, PackageDescriptor, PackageTargetRole,
        RepoIndex,
    };
    use os_utilities::appctl::{
        self, AppExecBackend, AppLaunchRequest, OpenedRawDdi, VerifiedAppPlan,
    };
    use os_utilities::bless_boot::BootCtlBackend;
    use os_utilities::genfstab::{self, GenfstabProbe};
    use os_utilities::mkfs_fat::{self, FatTarget};
    use os_utilities::pacman::{self, PacmanBackend};
    use os_utilities::pacstrap::{self, PacstrapHostEnv, PacstrapReport};
    use sha2::{Digest as _, Sha384};
    use std::collections::BTreeMap;
    use std::fs;
    use std::io;
    use std::path::{Path, PathBuf};
    use std::rc::Rc;
    use std::sync::Arc;
    use vfs::devfs::{DefaultDeviceBackend, DevTmpFs};
    use vfs::drivers::dmcrypt::{DmCryptDeviceBackend, DmCryptRegistry, DmNodeManager};
    use vfs::vblk::{VblkDeviceBackend, VblkNodeSync, VblkRegistry, VolumeDevice};
    use vfs::{Cred, Filesystem, OpenOptions, WriteAt, XattrFlags};

    struct DetRng(u8);
    impl slh_dsa::signature::rand_core::TryRng for DetRng {
        type Error = std::convert::Infallible;
        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            let mut b = [0u8; 4];
            self.try_fill_bytes(&mut b)?;
            Ok(u32::from_le_bytes(b))
        }
        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            let mut b = [0u8; 8];
            self.try_fill_bytes(&mut b)?;
            Ok(u64::from_le_bytes(b))
        }
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
            for slot in dest {
                *slot = self.0;
                self.0 = self.0.wrapping_add(23);
            }
            Ok(())
        }
    }
    impl slh_dsa::signature::rand_core::TryCryptoRng for DetRng {}

    fn pack_dir(path: &str, mode: u16, now_s: u64) -> CowPackEntry {
        CowPackEntry {
            path: path.into(),
            kind: CowPackEntryKind::Directory,
            mode,
            uid: 0,
            gid: 0,
            mtime: abi::fs::Timespec { sec: now_s, nsec: 0 },
            xattrs: BTreeMap::new(),
        }
    }

    fn pack_file(path: &str, mode: u16, data: Vec<u8>, now_s: u64) -> CowPackEntry {
        CowPackEntry {
            path: path.into(),
            kind: CowPackEntryKind::File(data),
            mode,
            uid: 0,
            gid: 0,
            mtime: abi::fs::Timespec { sec: now_s, nsec: 0 },
            xattrs: BTreeMap::new(),
        }
    }

    // ---- Tiny deterministic WASI binary builders (zero external toolchain deps) ----

    fn uleb(mut val: u32, out: &mut Vec<u8>) {
        loop {
            let mut b = (val & 0x7f) as u8;
            val >>= 7;
            if val != 0 {
                b |= 0x80;
            }
            out.push(b);
            if val == 0 {
                break;
            }
        }
    }

    fn sleb_i32(mut val: i32, out: &mut Vec<u8>) {
        loop {
            let byte = (val & 0x7f) as u8;
            val >>= 7;
            let done = (val == 0 && (byte & 0x40) == 0) || (val == -1 && (byte & 0x40) != 0);
            out.push(if done { byte } else { byte | 0x80 });
            if done {
                break;
            }
        }
    }

    fn sleb_i64(mut val: i64, out: &mut Vec<u8>) {
        loop {
            let byte = (val & 0x7f) as u8;
            val >>= 7;
            let done = (val == 0 && (byte & 0x40) == 0) || (val == -1 && (byte & 0x40) != 0);
            out.push(if done { byte } else { byte | 0x80 });
            if done {
                break;
            }
        }
    }

    fn push_sec(wasm: &mut Vec<u8>, id: u8, body: &[u8]) {
        wasm.push(id);
        uleb(body.len() as u32, wasm);
        wasm.extend_from_slice(body);
    }

    fn push_str(s: &str, out: &mut Vec<u8>) {
        uleb(s.len() as u32, out);
        out.extend_from_slice(s.as_bytes());
    }

    struct DataPool {
        base: u32,
        buf: Vec<u8>,
    }

    impl DataPool {
        fn new(base: u32) -> Self {
            Self {
                base,
                buf: Vec::new(),
            }
        }
        fn add(&mut self, bytes: &[u8]) -> (u32, u32) {
            let off = self.base + self.buf.len() as u32;
            self.buf.extend_from_slice(bytes);
            (off, bytes.len() as u32)
        }
    }

    fn i32_const(v: i32, out: &mut Vec<u8>) {
        out.push(0x41);
        sleb_i32(v, out);
    }

    fn i64_const(v: i64, out: &mut Vec<u8>) {
        out.push(0x42);
        sleb_i64(v, out);
    }

    /// Stage 1 `/init` WASI binary performing real `mount` (`volume:<uuid>` RO `subvol=@`,
    /// `/boot` `MS_MOVE`, `os-base` RO `/usr`, `/tmp`, `/dev`, `/proc`, `/run`), `chdir`,
    /// `MS_MOVE "." "/"`, `chroot(".")`, and `execve("/usr/bin/init")`.
    fn build_stage1_init_wasm(root_vol_uuid: &str) -> Vec<u8> {
        let mut pool = DataPool::new(1024);
        let root_src = pool.add(format!("volume:{root_vol_uuid}").as_bytes());
        let sysroot = pool.add(b"/sysroot");
        let cowfs = pool.add(b"cowfs");
        let subvol_at = pool.add(b"subvol=@");
        let boot = pool.add(b"/boot");
        let sysroot_boot = pool.add(b"/sysroot/boot");
        let os_base = pool.add(b"current");
        let sysroot_usr = pool.add(b"/sysroot/usr");
        let image_fs = pool.add(b"image");
        let os_usr_cur = pool.add(b"os.usr=current");
        let tmpfs = pool.add(b"tmpfs");
        let sysroot_tmp = pool.add(b"/sysroot/tmp");
        let dev = pool.add(b"/dev");
        let sysroot_dev = pool.add(b"/sysroot/dev");
        let proc_s = pool.add(b"/proc");
        let sysroot_proc = pool.add(b"/sysroot/proc");
        let run_s = pool.add(b"/run");
        let sysroot_run = pool.add(b"/sysroot/run");
        let dot = pool.add(b".");
        let slash = pool.add(b"/");
        let exec_req = pool.add(
            br#"{"file":"/usr/bin/init","argv":["/usr/bin/init"],"env":["PATH=/usr/bin:/bin"],"search":false}"#,
        );

        let mut wasm = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
        // Types:
        // 0: mount (i32,i32,i32,i32,i32,i32,i64,i32,i32) -> (i32)
        // 1: chdir/chroot/execve (i32,i32) -> (i32)
        // 2: proc_exit (i32) -> ()
        // 3: _start () -> ()
        push_sec(
            &mut wasm,
            1,
            &[
                4,
                0x60, 9, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7e, 0x7f, 0x7f, 1, 0x7f,
                0x60, 2, 0x7f, 0x7f, 1, 0x7f,
                0x60, 1, 0x7f, 0,
                0x60, 0, 0,
            ],
        );
        // Imports: 0=os.mount, 1=os.chdir, 2=os.chroot, 3=os.execve, 4=wasi.proc_exit
        let mut imp = vec![5];
        for (m, n, ty) in [
            ("os", "mount", 0u8),
            ("os", "chdir", 1),
            ("os", "chroot", 1),
            ("os", "execve", 1),
            ("wasi_snapshot_preview1", "proc_exit", 2),
        ] {
            push_str(m, &mut imp);
            push_str(n, &mut imp);
            imp.extend_from_slice(&[0x00, ty]);
        }
        push_sec(&mut wasm, 2, &imp);
        push_sec(&mut wasm, 3, &[1, 3]); // func 5 = _start
        push_sec(&mut wasm, 5, &[1, 0x00, 1]); // 1 page memory
        let mut exp = vec![2];
        push_str("memory", &mut exp);
        exp.extend_from_slice(&[0x02, 0]);
        push_str("_start", &mut exp);
        exp.extend_from_slice(&[0x00, 5]);
        push_sec(&mut wasm, 7, &exp);

        let mut body = vec![0x00]; // 0 locals
        let emit_mount = |body: &mut Vec<u8>,
                          src: (u32, u32),
                          tgt: (u32, u32),
                          fs: (u32, u32),
                          flags: u64,
                          data: (u32, u32),
                          fail_code: i32| {
            i32_const(src.0 as i32, body);
            i32_const(src.1 as i32, body);
            i32_const(tgt.0 as i32, body);
            i32_const(tgt.1 as i32, body);
            i32_const(fs.0 as i32, body);
            i32_const(fs.1 as i32, body);
            i64_const(flags as i64, body);
            i32_const(data.0 as i32, body);
            i32_const(data.1 as i32, body);
            body.extend_from_slice(&[0x10, 0]); // call os.mount
            i32_const(0, body);
            body.push(0x48); // i32.lt_s
            body.extend_from_slice(&[0x04, 0x40]); // if
            i32_const(fail_code, body);
            body.extend_from_slice(&[0x10, 4]); // proc_exit
            body.push(0x0b); // end if
        };

        emit_mount(
            &mut body,
            root_src,
            sysroot,
            cowfs,
            mount_flags::MS_RDONLY,
            subvol_at,
            10,
        );
        emit_mount(
            &mut body,
            boot,
            sysroot_boot,
            (0, 0),
            mount_flags::MS_MOVE,
            (0, 0),
            11,
        );
        emit_mount(
            &mut body,
            os_base,
            sysroot_usr,
            image_fs,
            mount_flags::MS_RDONLY,
            os_usr_cur,
            12,
        );
        emit_mount(
            &mut body,
            tmpfs,
            sysroot_tmp,
            tmpfs,
            mount_flags::MS_NOSUID | mount_flags::MS_NODEV,
            (0, 0),
            13,
        );
        emit_mount(
            &mut body,
            dev,
            sysroot_dev,
            (0, 0),
            mount_flags::MS_MOVE,
            (0, 0),
            14,
        );
        emit_mount(
            &mut body,
            proc_s,
            sysroot_proc,
            (0, 0),
            mount_flags::MS_MOVE,
            (0, 0),
            15,
        );
        emit_mount(
            &mut body,
            run_s,
            sysroot_run,
            (0, 0),
            mount_flags::MS_MOVE,
            (0, 0),
            16,
        );
        // chdir("/sysroot")
        i32_const(sysroot.0 as i32, &mut body);
        i32_const(sysroot.1 as i32, &mut body);
        body.extend_from_slice(&[0x10, 1, 0x41, 0, 0x48, 0x04, 0x40]);
        i32_const(17, &mut body);
        body.extend_from_slice(&[0x10, 4, 0x0b]);
        // mount(".", "/", MS_MOVE)
        emit_mount(
            &mut body,
            dot,
            slash,
            (0, 0),
            mount_flags::MS_MOVE,
            (0, 0),
            18,
        );
        // chroot(".")
        i32_const(dot.0 as i32, &mut body);
        i32_const(dot.1 as i32, &mut body);
        body.extend_from_slice(&[0x10, 2, 0x41, 0, 0x48, 0x04, 0x40]);
        i32_const(19, &mut body);
        body.extend_from_slice(&[0x10, 4, 0x0b]);
        // execve("/usr/bin/init")
        i32_const(exec_req.0 as i32, &mut body);
        i32_const(exec_req.1 as i32, &mut body);
        body.extend_from_slice(&[0x10, 3, 0x1a]);
        i32_const(20, &mut body);
        body.extend_from_slice(&[0x10, 4, 0x0b]); // end func

        let mut code = vec![1];
        uleb(body.len() as u32, &mut code);
        code.extend_from_slice(&body);
        push_sec(&mut wasm, 10, &code);

        // Data segment at offset 1024
        let mut data = vec![1, 0, 0x41];
        sleb_i32(1024, &mut data);
        data.push(0x0b);
        uleb(pool.buf.len() as u32, &mut data);
        data.extend_from_slice(&pool.buf);
        push_sec(&mut wasm, 11, &data);
        wasm
    }

    /// Stage 2 PID 1 `/usr/bin/init` WASI binary: writes `/run/os/boot-healthy`, calls
    /// `BOOT_IOC_BLESS` on `/dev/boot-ctl` via `os.sys`, then sleeps cleanly in `poll_oneoff`.
    fn build_stage2_init_wasm(root_vol_uuid: &str) -> Vec<u8> {
        let mut pool = DataPool::new(1024);
        let vol_src = pool.add(format!("volume:{root_vol_uuid}").as_bytes());
        let var_mp = pool.add(b"/var");
        let home_mp = pool.add(b"/home");
        let cowfs = pool.add(b"cowfs");
        let var_opt = pool.add(b"rw,subvol=@var");
        let home_opt = pool.add(b"rw,subvol=@home");
        let home_marker = pool.add(b"/home/installed-marker.txt");
        let home_rw_probe = pool.add(b"/home/boot-wrote.txt");
        let etc_ro_probe = pool.add(b"/etc/root-ro-probe");
        let healthy_path = pool.add(b"/run/os/boot-healthy");
        let healthy_body = pool.add(b"ok\n");

        // Mount `@var` and `@home` from `volume:<root_vol_uuid>` (mirroring `/etc/fstab`),
        // verify `@home` RW + `/etc` RO, write `/run/os/boot-healthy`, and idle.
        // Memory layout:
        //   512: iov { ptr, len } (8 bytes)
        //   520: nwritten (4 bytes)
        //   544: subscription (48 bytes)
        //   608: event out (32 bytes)
        //   640: nevents (4 bytes)
        let mut wasm = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
        push_sec(
            &mut wasm,
            1,
            &[
                5,
                0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f, // 0: os.open / fd_write / poll_oneoff
                0x60, 1, 0x7f, 1, 0x7f,                   // 1: fd_close
                0x60, 1, 0x7f, 0,                         // 2: proc_exit
                0x60, 0, 0,                               // 3: _start
                0x60, 9, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7e, 0x7f, 0x7f, 1, 0x7f, // 4: os.mount
            ],
        );
        // Imports: 0=open, 1=fd_write, 2=fd_close, 3=poll_oneoff, 4=proc_exit, 5=mount
        let mut imp = vec![6];
        for (m, n, ty) in [
            ("os", "open", 0u8),
            ("wasi_snapshot_preview1", "fd_write", 0),
            ("wasi_snapshot_preview1", "fd_close", 1),
            ("wasi_snapshot_preview1", "poll_oneoff", 0),
            ("wasi_snapshot_preview1", "proc_exit", 2),
            ("os", "mount", 4),
        ] {
            push_str(m, &mut imp);
            push_str(n, &mut imp);
            imp.extend_from_slice(&[0x00, ty]);
        }
        push_sec(&mut wasm, 2, &imp);
        push_sec(&mut wasm, 3, &[1, 3]); // func 6 = _start
        push_sec(&mut wasm, 5, &[1, 0x00, 1]);
        let mut exp = vec![2];
        push_str("memory", &mut exp);
        exp.extend_from_slice(&[0x02, 0]);
        push_str("_start", &mut exp);
        exp.extend_from_slice(&[0x00, 6]);
        push_sec(&mut wasm, 7, &exp);

        // 1 local i32 (fd = local 0)
        let mut body = vec![1, 1, 0x7f];
        // Mount `/var` (`rw,subvol=@var`) -> exit 21 on error
        i32_const(vol_src.0 as i32, &mut body);
        i32_const(vol_src.1 as i32, &mut body);
        i32_const(var_mp.0 as i32, &mut body);
        i32_const(var_mp.1 as i32, &mut body);
        i32_const(cowfs.0 as i32, &mut body);
        i32_const(cowfs.1 as i32, &mut body);
        i64_const((mount_flags::MS_NOSUID | mount_flags::MS_NODEV) as i64, &mut body);
        i32_const(var_opt.0 as i32, &mut body);
        i32_const(var_opt.1 as i32, &mut body);
        body.extend_from_slice(&[0x10, 5, 0x41, 0, 0x48, 0x04, 0x40]);
        i32_const(21, &mut body);
        body.extend_from_slice(&[0x10, 4, 0x0b]);

        // Mount `/home` (`rw,subvol=@home`) -> exit 22 on error
        i32_const(vol_src.0 as i32, &mut body);
        i32_const(vol_src.1 as i32, &mut body);
        i32_const(home_mp.0 as i32, &mut body);
        i32_const(home_mp.1 as i32, &mut body);
        i32_const(cowfs.0 as i32, &mut body);
        i32_const(cowfs.1 as i32, &mut body);
        i64_const((mount_flags::MS_NOSUID | mount_flags::MS_NODEV) as i64, &mut body);
        i32_const(home_opt.0 as i32, &mut body);
        i32_const(home_opt.1 as i32, &mut body);
        body.extend_from_slice(&[0x10, 5, 0x41, 0, 0x48, 0x04, 0x40]);
        i32_const(22, &mut body);
        body.extend_from_slice(&[0x10, 4, 0x0b]);

        // Verify `/home/installed-marker.txt` is readable on mounted `@home` -> exit 23 on error
        i32_const(home_marker.0 as i32, &mut body);
        i32_const(home_marker.1 as i32, &mut body);
        i32_const(abi::O_RDONLY as i32, &mut body);
        i32_const(0, &mut body);
        body.extend_from_slice(&[0x10, 0, 0x22, 0]);
        i32_const(0, &mut body);
        body.extend_from_slice(&[0x48, 0x04, 0x40]);
        i32_const(23, &mut body);
        body.extend_from_slice(&[0x10, 4, 0x0b]);
        body.extend_from_slice(&[0x20, 0, 0x10, 2, 0x1a]);

        // Verify `@home` is writable -> exit 24 on error
        i32_const(home_rw_probe.0 as i32, &mut body);
        i32_const(home_rw_probe.1 as i32, &mut body);
        i32_const((abi::O_WRONLY | abi::O_CREAT | abi::O_TRUNC) as i32, &mut body);
        i32_const(0o644, &mut body);
        body.extend_from_slice(&[0x10, 0, 0x22, 0]);
        i32_const(0, &mut body);
        body.extend_from_slice(&[0x48, 0x04, 0x40]);
        i32_const(24, &mut body);
        body.extend_from_slice(&[0x10, 4, 0x0b]);
        body.extend_from_slice(&[0x20, 0, 0x10, 2, 0x1a]);

        // Verify `/etc` is strictly read-only (`open O_WRONLY|O_CREAT` MUST fail `< 0`) -> exit 25 if writable!
        i32_const(etc_ro_probe.0 as i32, &mut body);
        i32_const(etc_ro_probe.1 as i32, &mut body);
        i32_const((abi::O_WRONLY | abi::O_CREAT) as i32, &mut body);
        i32_const(0o644, &mut body);
        body.extend_from_slice(&[0x10, 0, 0x41, 0, 0x4e, 0x04, 0x40]);
        i32_const(25, &mut body);
        body.extend_from_slice(&[0x10, 4, 0x0b]);

        // fd = os.open("/run/os/boot-healthy", O_WRONLY|O_CREAT|O_TRUNC, 0o644)
        i32_const(healthy_path.0 as i32, &mut body);
        i32_const(healthy_path.1 as i32, &mut body);
        i32_const((abi::O_WRONLY | abi::O_CREAT | abi::O_TRUNC) as i32, &mut body);
        i32_const(0o644, &mut body);
        body.extend_from_slice(&[0x10, 0, 0x22, 0]); // call os.open; local.tee 0
        i32_const(0, &mut body);
        body.extend_from_slice(&[0x48, 0x04, 0x40]); // if fd < 0 { proc_exit(30) }
        i32_const(30, &mut body);
        body.extend_from_slice(&[0x10, 4, 0x0b]);

        // Write iov at 512..520
        i32_const(512, &mut body);
        i32_const(healthy_body.0 as i32, &mut body);
        body.extend_from_slice(&[0x36, 2, 0]); // i32.store
        i32_const(516, &mut body);
        i32_const(healthy_body.1 as i32, &mut body);
        body.extend_from_slice(&[0x36, 2, 0]);
        // fd_write(fd, 512, 1, 520)
        body.extend_from_slice(&[0x20, 0]);
        i32_const(512, &mut body);
        i32_const(1, &mut body);
        i32_const(520, &mut body);
        body.extend_from_slice(&[0x10, 1, 0x1a]);
        // fd_close(fd)
        body.extend_from_slice(&[0x20, 0, 0x10, 2, 0x1a]);

        // Set up WASI clock subscription at 544 (clock_id=1 at +16, timeout=50_000_000 at +24)
        i32_const(544 + 16, &mut body);
        i32_const(1, &mut body); // CLOCKID_MONOTONIC
        body.extend_from_slice(&[0x36, 2, 0]);
        i32_const(544 + 24, &mut body);
        i64_const(50_000_000, &mut body); // 50ms
        body.extend_from_slice(&[0x37, 3, 0]); // i64.store

        // loop { poll_oneoff(544, 608, 1, 640); br 0 }
        body.extend_from_slice(&[0x03, 0x40]);
        i32_const(544, &mut body);
        i32_const(608, &mut body);
        i32_const(1, &mut body);
        i32_const(640, &mut body);
        body.extend_from_slice(&[0x10, 3, 0x1a, 0x0c, 0, 0x0b, 0x0b]);

        let mut code = vec![1];
        uleb(body.len() as u32, &mut code);
        code.extend_from_slice(&body);
        push_sec(&mut wasm, 10, &code);

        let mut data = vec![1, 0, 0x41];
        sleb_i32(1024, &mut data);
        data.push(0x0b);
        uleb(pool.buf.len() as u32, &mut data);
        data.extend_from_slice(&pool.buf);
        push_sec(&mut wasm, 11, &data);
        wasm
    }

    /// Real executable `DdiKind::App` WASI entrypoint (`/app/bin/hello.wasm`):
    /// proves `/usr` and `/etc` are strictly read-only (`os.open(..., O_WRONLY|O_CREAT) < 0`),
    /// prints `banner` to stdout, and exits with `exit_code`.
    fn build_app_entrypoint_wasm(banner: &str, exit_code: i32) -> Vec<u8> {
        let mut pool = DataPool::new(1024);
        let usr_probe = pool.add(b"/usr/app-immutability-probe");
        let etc_probe = pool.add(b"/etc/app-immutability-probe");
        let msg = pool.add(banner.as_bytes());

        let mut wasm = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
        push_sec(
            &mut wasm,
            1,
            &[
                3,
                0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f, // 0: os.open / fd_write
                0x60, 1, 0x7f, 0,                         // 1: proc_exit
                0x60, 0, 0,                               // 2: _start
            ],
        );
        let mut imp = vec![3];
        for (m, n, ty) in [
            ("os", "open", 0u8),
            ("wasi_snapshot_preview1", "fd_write", 0),
            ("wasi_snapshot_preview1", "proc_exit", 1),
        ] {
            push_str(m, &mut imp);
            push_str(n, &mut imp);
            imp.extend_from_slice(&[0x00, ty]);
        }
        push_sec(&mut wasm, 2, &imp);
        push_sec(&mut wasm, 3, &[1, 2]);
        push_sec(&mut wasm, 5, &[1, 0x00, 1]);
        let mut exp = vec![2];
        push_str("memory", &mut exp);
        exp.extend_from_slice(&[0x02, 0]);
        push_str("_start", &mut exp);
        exp.extend_from_slice(&[0x00, 3]);
        push_sec(&mut wasm, 7, &exp);

        let mut body = vec![0x00];
        // Probe /usr write -> MUST fail (< 0); if >= 0 exit 91!
        i32_const(usr_probe.0 as i32, &mut body);
        i32_const(usr_probe.1 as i32, &mut body);
        i32_const((abi::O_WRONLY | abi::O_CREAT) as i32, &mut body);
        i32_const(0o644, &mut body);
        body.extend_from_slice(&[0x10, 0, 0x41, 0, 0x4e, 0x04, 0x40]); // if >= 0
        i32_const(91, &mut body);
        body.extend_from_slice(&[0x10, 2, 0x0b]);
        // Probe /etc write -> MUST fail (< 0); if >= 0 exit 92!
        i32_const(etc_probe.0 as i32, &mut body);
        i32_const(etc_probe.1 as i32, &mut body);
        i32_const((abi::O_WRONLY | abi::O_CREAT) as i32, &mut body);
        i32_const(0o644, &mut body);
        body.extend_from_slice(&[0x10, 0, 0x41, 0, 0x4e, 0x04, 0x40]); // if >= 0
        i32_const(92, &mut body);
        body.extend_from_slice(&[0x10, 2, 0x0b]);

        // Write banner to stdout (fd 1)
        i32_const(512, &mut body);
        i32_const(msg.0 as i32, &mut body);
        body.extend_from_slice(&[0x36, 2, 0]);
        i32_const(516, &mut body);
        i32_const(msg.1 as i32, &mut body);
        body.extend_from_slice(&[0x36, 2, 0]);
        i32_const(1, &mut body);
        i32_const(512, &mut body);
        i32_const(1, &mut body);
        i32_const(520, &mut body);
        body.extend_from_slice(&[0x10, 1, 0x1a]);
        i32_const(exit_code, &mut body);
        body.extend_from_slice(&[0x10, 2, 0x0b]);

        let mut code = vec![1];
        uleb(body.len() as u32, &mut code);
        code.extend_from_slice(&body);
        push_sec(&mut wasm, 10, &code);

        let mut data = vec![1, 0, 0x41];
        sleb_i32(1024, &mut data);
        data.push(0x0b);
        uleb(pool.buf.len() as u32, &mut data);
        data.extend_from_slice(&pool.buf);
        push_sec(&mut wasm, 11, &data);
        wasm
    }

    /// Guest WASI probe that runs inside the cold-booted `NativeOsHost` to:
    /// 1. Execute `os.unshare(CLONE_NEWNS)`,
    /// 2. Open `/dev/loop-control` -> `LOOP_CTL_GET_FREE`, open verified `.raw` `O_RDONLY|O_NOFOLLOW`,
    ///    bind `/dev/loop0` via `LOOP_SET_FD`,
    /// 3. Mount `/dev/loop0` onto `/run/os/app-mounts/hello` strictly `MS_RDONLY|MS_NODEV|MS_NOSUID`,
    /// 4. Verify writing to `/run/os/app-mounts/hello/ro-probe` fails `< 0` (`EROFS`),
    /// 5. `os.execve` into `/run/os/app-mounts/hello/app/bin/hello.wasm`!
    fn build_isolated_app_launcher_wasm(raw_path: &str, mp: &str, entrypoint: &str) -> Vec<u8> {
        let mut pool = DataPool::new(1024);
        let loop_dev = pool.add(b"/dev/loop0");
        let mp_s = pool.add(mp.as_bytes());
        let cowfs = pool.add(b"cowfs");
        let ro_opt = pool.add(b"ro");
        let mp_ro_probe = pool.add(format!("{mp}/ro-probe").as_bytes());
        let exec_req = pool.add(
            serde_json::to_vec(&serde_json::json!({
                "file": format!("{mp}{entrypoint}"),
                "argv": [format!("{mp}{entrypoint}")],
                "env": ["PATH=/usr/bin:/bin", format!("OS_APP_ROOT={mp}")],
                "search": false,
            }))
            .unwrap()
            .as_slice(),
        );
        // Single atomic `os.sys` batch that:
        //  [0] mkdir /run/os/app-mounts (ignore EEXIST)
        //  [1] mkdir <mp>
        //  [2] open /dev/loop-control -> fd 3 (first free kernel batch fd? No, kernel assigns fd!)
        // Wait: `os.open` assigns sequential guest fds starting at 3!
        // Let's open `/dev/loop-control` (fd 3), `<raw_path>` (fd 4), call LOOP_CTL_GET_FREE on fd 3,
        // open `/dev/loop0` (fd 5), and call LOOP_SET_FD(fd=4, read_only=true) on fd 5!
        let loop_ctl = pool.add(b"/dev/loop-control");
        let raw_s = pool.add(raw_path.as_bytes());
        let batch_mkdir = pool.add(
            &serde_json::to_vec(&vec![
                abi::Call::Mkdir {
                    path: "/run/os/app-mounts".into(),
                    mode: 0o700,
                },
                abi::Call::Mkdir {
                    path: mp.into(),
                    mode: 0o700,
                },
            ])
            .unwrap(),
        );
        let batch_get_free = pool.add(
            &serde_json::to_vec(&vec![abi::Call::Ioctl {
                fd: 4u32.into(),
                request: loop_ioctl::LOOP_CTL_GET_FREE,
                arg: serde_json::Value::Null,
            }])
            .unwrap(),
        );
        let batch_set_fd = pool.add(
            &serde_json::to_vec(&vec![abi::Call::Ioctl {
                fd: 6u32.into(),
                request: loop_ioctl::LOOP_SET_FD,
                arg: serde_json::json!(5u32),
            }])
            .unwrap(),
        );

        let mut wasm = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
        push_sec(
            &mut wasm,
            1,
            &[
                5,
                0x60, 1, 0x7f, 1, 0x7f,                                       // 0: unshare
                0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f,                     // 1: open
                0x60, 2, 0x7f, 0x7f, 1, 0x7f,                                 // 2: sys / execve
                0x60, 9, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7e, 0x7f, 0x7f, 1, 0x7f, // 3: mount
                0x60, 1, 0x7f, 0,                                             // 4: proc_exit
            ],
        );
        // Add type 5: () -> ()
        wasm.truncate(8);
        push_sec(
            &mut wasm,
            1,
            &[
                6,
                0x60, 1, 0x7f, 1, 0x7f,
                0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f,
                0x60, 2, 0x7f, 0x7f, 1, 0x7f,
                0x60, 9, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7e, 0x7f, 0x7f, 1, 0x7f,
                0x60, 1, 0x7f, 0,
                0x60, 0, 0,
            ],
        );
        // Imports: 0=unshare, 1=open, 2=sys, 3=mount, 4=execve, 5=proc_exit
        let mut imp = vec![6];
        for (m, n, ty) in [
            ("os", "unshare", 0u8),
            ("os", "open", 1),
            ("os", "sys", 2),
            ("os", "mount", 3),
            ("os", "execve", 2),
            ("wasi_snapshot_preview1", "proc_exit", 4),
        ] {
            push_str(m, &mut imp);
            push_str(n, &mut imp);
            imp.extend_from_slice(&[0x00, ty]);
        }
        push_sec(&mut wasm, 2, &imp);
        push_sec(&mut wasm, 3, &[1, 5]); // func 6 = _start
        push_sec(&mut wasm, 5, &[1, 0x00, 1]);
        let mut exp = vec![2];
        push_str("memory", &mut exp);
        exp.extend_from_slice(&[0x02, 0]);
        push_str("_start", &mut exp);
        exp.extend_from_slice(&[0x00, 6]);
        push_sec(&mut wasm, 7, &exp);

        let mut body = vec![0x00];
        // 1. os.unshare(CLONE_NEWNS)
        i32_const(unshare_flags::CLONE_NEWNS as i32, &mut body);
        body.extend_from_slice(&[0x10, 0, 0x41, 0, 0x48, 0x04, 0x40]);
        i32_const(41, &mut body);
        body.extend_from_slice(&[0x10, 5, 0x0b]);

        // 2. mkdir /run/os/app-mounts & <mp>
        i32_const(batch_mkdir.0 as i32, &mut body);
        i32_const(batch_mkdir.1 as i32, &mut body);
        body.extend_from_slice(&[0x10, 2, 0x1a]);

        // 3. open /dev/loop-control (fd 4; fd 3 is preopen '/') & <raw_path> (fd 5)
        i32_const(loop_ctl.0 as i32, &mut body);
        i32_const(loop_ctl.1 as i32, &mut body);
        i32_const((abi::O_RDONLY | abi::O_NOFOLLOW) as i32, &mut body);
        i32_const(0, &mut body);
        body.extend_from_slice(&[0x10, 1, 0x41, 4, 0x47, 0x04, 0x40]); // if fd != 4 -> exit 42
        i32_const(42, &mut body);
        body.extend_from_slice(&[0x10, 5, 0x0b]);

        i32_const(raw_s.0 as i32, &mut body);
        i32_const(raw_s.1 as i32, &mut body);
        i32_const((abi::O_RDONLY | abi::O_NOFOLLOW) as i32, &mut body);
        i32_const(0, &mut body);
        body.extend_from_slice(&[0x10, 1, 0x41, 5, 0x47, 0x04, 0x40]); // if fd != 5 -> exit 43
        i32_const(43, &mut body);
        body.extend_from_slice(&[0x10, 5, 0x0b]);

        // 4. LOOP_CTL_GET_FREE on fd 4 -> creates /dev/loop0
        i32_const(batch_get_free.0 as i32, &mut body);
        i32_const(batch_get_free.1 as i32, &mut body);
        body.extend_from_slice(&[0x10, 2, 0x1a]);

        // 5. open /dev/loop0 (fd 6) & LOOP_SET_FD(fd=5, read_only=true)
        i32_const(loop_dev.0 as i32, &mut body);
        i32_const(loop_dev.1 as i32, &mut body);
        i32_const((abi::O_RDONLY | abi::O_NOFOLLOW) as i32, &mut body);
        i32_const(0, &mut body);
        body.extend_from_slice(&[0x10, 1, 0x41, 6, 0x47, 0x04, 0x40]); // if fd != 6 -> exit 44
        i32_const(44, &mut body);
        body.extend_from_slice(&[0x10, 5, 0x0b]);

        i32_const(batch_set_fd.0 as i32, &mut body);
        i32_const(batch_set_fd.1 as i32, &mut body);
        body.extend_from_slice(&[0x10, 2, 0x1a]);

        // 6. mount("/dev/loop0", mp, "cowfs", MS_RDONLY | MS_NODEV | MS_NOSUID, "ro")
        i32_const(loop_dev.0 as i32, &mut body);
        i32_const(loop_dev.1 as i32, &mut body);
        i32_const(mp_s.0 as i32, &mut body);
        i32_const(mp_s.1 as i32, &mut body);
        i32_const(cowfs.0 as i32, &mut body);
        i32_const(cowfs.1 as i32, &mut body);
        i64_const(
            (mount_flags::MS_RDONLY | mount_flags::MS_NODEV | mount_flags::MS_NOSUID) as i64,
            &mut body,
        );
        i32_const(ro_opt.0 as i32, &mut body);
        i32_const(ro_opt.1 as i32, &mut body);
        body.extend_from_slice(&[0x10, 3, 0x41, 0, 0x48, 0x04, 0x40]);
        i32_const(45, &mut body);
        body.extend_from_slice(&[0x10, 5, 0x0b]);

        // 7. Verify mounted App DDI itself is RO (open O_WRONLY|O_CREAT must fail < 0)!
        i32_const(mp_ro_probe.0 as i32, &mut body);
        i32_const(mp_ro_probe.1 as i32, &mut body);
        i32_const((abi::O_WRONLY | abi::O_CREAT) as i32, &mut body);
        i32_const(0o644, &mut body);
        body.extend_from_slice(&[0x10, 1, 0x41, 0, 0x4e, 0x04, 0x40]);
        i32_const(46, &mut body);
        body.extend_from_slice(&[0x10, 5, 0x0b]);

        // 8. execve("<mp><entrypoint>")
        i32_const(exec_req.0 as i32, &mut body);
        i32_const(exec_req.1 as i32, &mut body);
        body.extend_from_slice(&[0x10, 4, 0x1a]);
        i32_const(47, &mut body);
        body.extend_from_slice(&[0x10, 5, 0x0b]);

        let mut code = vec![1];
        uleb(body.len() as u32, &mut code);
        code.extend_from_slice(&body);
        push_sec(&mut wasm, 10, &code);

        let mut data = vec![1, 0, 0x41];
        sleb_i32(1024, &mut data);
        data.push(0x0b);
        uleb(pool.buf.len() as u32, &mut data);
        data.extend_from_slice(&pool.buf);
        push_sec(&mut wasm, 11, &data);
        wasm
    }

    /// Guest WASI helper that issues `BOOT_IOC_BLESS` on `/dev/boot-ctl` and exits 0 iff Ok!
    fn build_boot_bless_probe_wasm() -> Vec<u8> {
        let mut pool = DataPool::new(1024);
        let ctl_path = pool.add(b"/dev/boot-ctl");
        let bless_batch = pool.add(
            &serde_json::to_vec(&vec![abi::Call::Ioctl {
                fd: 4u32.into(),
                request: BOOT_IOC_BLESS,
                arg: serde_json::to_value(abi::boot_ctl::BootBlessReq {
                    action: abi::boot_ctl::BootBlessAction::Good,
                    expected_attempt_id: None,
                })
                .unwrap(),
            }])
            .unwrap(),
        );
        let mut wasm = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
        push_sec(
            &mut wasm,
            1,
            &[
                4,
                0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f, // 0: open
                0x60, 2, 0x7f, 0x7f, 1, 0x7f,             // 1: sys
                0x60, 1, 0x7f, 0,                         // 2: proc_exit
                0x60, 0, 0,                               // 3: _start
            ],
        );
        let mut imp = vec![3];
        for (m, n, ty) in [
            ("os", "open", 0u8),
            ("os", "sys", 1),
            ("wasi_snapshot_preview1", "proc_exit", 2),
        ] {
            push_str(m, &mut imp);
            push_str(n, &mut imp);
            imp.extend_from_slice(&[0x00, ty]);
        }
        push_sec(&mut wasm, 2, &imp);
        push_sec(&mut wasm, 3, &[1, 3]);
        push_sec(&mut wasm, 5, &[1, 0x00, 1]);
        let mut exp = vec![2];
        push_str("memory", &mut exp);
        exp.extend_from_slice(&[0x02, 0]);
        push_str("_start", &mut exp);
        exp.extend_from_slice(&[0x00, 3]);
        push_sec(&mut wasm, 7, &exp);

        let mut body = vec![0x00];
        i32_const(ctl_path.0 as i32, &mut body);
        i32_const(ctl_path.1 as i32, &mut body);
        i32_const((abi::O_RDWR | abi::O_NOFOLLOW) as i32, &mut body);
        i32_const(0, &mut body);
        body.extend_from_slice(&[0x10, 0, 0x41, 4, 0x47, 0x04, 0x40]);
        i32_const(51, &mut body);
        body.extend_from_slice(&[0x10, 2, 0x0b]);

        i32_const(bless_batch.0 as i32, &mut body);
        i32_const(bless_batch.1 as i32, &mut body);
        body.extend_from_slice(&[0x10, 1, 0x1a]);
        i32_const(0, &mut body);
        body.extend_from_slice(&[0x10, 2, 0x0b]);

        let mut code = vec![1];
        uleb(body.len() as u32, &mut code);
        code.extend_from_slice(&body);
        push_sec(&mut wasm, 10, &code);

        let mut data = vec![1, 0, 0x41];
        sleb_i32(1024, &mut data);
        data.push(0x0b);
        uleb(pool.buf.len() as u32, &mut data);
        data.extend_from_slice(&pool.buf);
        push_sec(&mut wasm, 11, &data);
        wasm
    }

    struct VblkFatTarget {
        dev: Rc<dyn VolumeDevice>,
    }

    impl FatTarget for VblkFatTarget {
        fn size_bytes(&self) -> io::Result<u64> {
            let info = vfs::now_or_never(self.dev.blk_info("vd0p1"))
                .expect("sync blk_info")
                .map_err(|e| io::Error::other(format!("{e:?}")))?;
            Ok(info.size)
        }
        fn read_exact_at(&mut self, offset: u64, dst: &mut [u8]) -> io::Result<()> {
            let n = vfs::now_or_never(self.dev.read_raw(dst, offset))
                .expect("sync read_raw")
                .map_err(|e| io::Error::other(format!("{e:?}")))?;
            if n != dst.len() {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "short read_raw"));
            }
            Ok(())
        }
        fn write_all_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
            vfs::now_or_never(self.dev.write_raw(data, offset))
                .expect("sync write_raw")
                .map_err(|e| io::Error::other(format!("{e:?}")))?;
            Ok(())
        }
        fn flush_all(&mut self) -> io::Result<()> {
            vfs::now_or_never(self.dev.sync_raw())
                .expect("sync sync_raw")
                .map_err(|e| io::Error::other(format!("{e:?}")))?;
            Ok(())
        }
    }

    struct StaticGenfstabProbe {
        probes: BTreeMap<String, abi::volume::BlkProbeResp>,
        dm: BTreeMap<String, abi::boot::CryptMappingStatus>,
    }

    impl GenfstabProbe for StaticGenfstabProbe {
        fn probe_block(&self, dev_path: &str) -> Option<abi::volume::BlkProbeResp> {
            self.probes.get(dev_path).cloned()
        }
        fn dm_status(&self, dm_name: &str) -> Option<abi::boot::CryptMappingStatus> {
            self.dm.get(dm_name).cloned()
        }
    }

    struct LocalTestPacmanBackend {
        sec: SecurityStateRecord,
        now: u64,
    }

    impl BootCtlBackend for LocalTestPacmanBackend {
        fn status(&mut self) -> io::Result<abi::boot_ctl::BootStatusResp> {
            Err(io::Error::new(io::ErrorKind::Unsupported, "offline"))
        }
        fn bless(
            &mut self,
            _: &abi::boot_ctl::BootBlessReq,
        ) -> io::Result<abi::boot_ctl::BootBlessResp> {
            Err(io::Error::new(io::ErrorKind::Unsupported, "offline"))
        }
        fn register_tries(
            &mut self,
            _: &abi::boot_ctl::BootRegisterTriesReq,
        ) -> io::Result<abi::boot_ctl::BootEntryAttemptRecord> {
            Err(io::Error::new(io::ErrorKind::Unsupported, "offline"))
        }
        fn get_security_state(&mut self) -> io::Result<SecurityStateRecord> {
            Ok(self.sec.clone())
        }
        fn sync_security_state(
            &mut self,
            _req: &abi::boot_ctl::BootSyncSecurityStateReq,
        ) -> io::Result<SecurityStateRecord> {
            Ok(self.sec.clone())
        }
        fn factory_reset(
            &mut self,
            _: &abi::boot_ctl::BootFactoryResetReq,
        ) -> io::Result<abi::boot_ctl::BootFactoryResetResp> {
            Err(io::Error::new(io::ErrorKind::Unsupported, "offline"))
        }
        fn soft_reboot_check(
            &mut self,
            _: &abi::boot_ctl::BootSoftRebootCheckReq,
        ) -> io::Result<abi::boot_ctl::BootSoftRebootCheckResp> {
            Err(io::Error::new(io::ErrorKind::Unsupported, "offline"))
        }
        fn soft_reboot_prepare(
            &mut self,
            _: &abi::boot_ctl::BootSoftRebootPrepareReq,
        ) -> io::Result<abi::boot_ctl::BootSoftRebootPrepareResp> {
            Err(io::Error::new(io::ErrorKind::Unsupported, "offline"))
        }
        fn advance_repo_generation(
            &mut self,
            req: &abi::boot_ctl::BootAdvanceRepoGenReq,
        ) -> io::Result<SecurityStateRecord> {
            self.sec
                .advance_repo_generation(&req.repo_id, req.repo_generation, self.now)
                .map_err(io::Error::other)?;
            Ok(self.sec.clone())
        }
    }

    impl PacmanBackend for LocalTestPacmanBackend {
        fn refresh_extensions(
            &mut self,
            class: abi::ext_ctl::ExtensionClass,
        ) -> Result<abi::ext_ctl::ExtRefreshResp, String> {
            Ok(abi::ext_ctl::ExtRefreshResp {
                class,
                active: Vec::new(),
                rejected: Vec::new(),
                reload_manager_requested: false,
            })
        }
        fn materialize_rootfs_volume(
            &mut self,
            _: &str,
            _: &CatalogDdiManifestV4,
            _: &str,
            _: &[u8],
        ) -> Result<(), String> {
            Ok(())
        }
        fn now_unix_secs(&self) -> u64 {
            self.now
        }
        fn is_live_host(&self, _: &Path) -> bool {
            false
        }
    }

    struct VerifyOnlyAppBackend {
        sec: SecurityStateRecord,
        now: u64,
    }

    impl AppExecBackend for VerifyOnlyAppBackend {
        fn get_security_state(&mut self) -> io::Result<SecurityStateRecord> {
            Ok(self.sec.clone())
        }
        fn now_unix_secs(&self) -> u64 {
            self.now
        }
        fn open_and_read_raw_ddi(&mut self, path: &Path) -> Result<(OpenedRawDdi, Vec<u8>), String> {
            let bytes = fs::read(path).map_err(|e| e.to_string())?;
            Ok((OpenedRawDdi::from_path(path.to_path_buf()), bytes))
        }
        fn exec_mounted_app(&mut self, _: AppLaunchRequest) -> Result<i32, String> {
            Ok(0)
        }
    }

    async fn compute_fs_etc_sha384(fs: &dyn Filesystem) -> String {
        let cred = Cred::root();
        let etc_h = fs.lookup(&cred, &fs.root(), "etc").await.unwrap().handle;
        let mut hasher = Sha384::new();
        hasher.update(b"os.amutable.etc.v1\0");
        let mut stack = vec![("/etc".to_string(), etc_h)];
        while let Some((dir_path, dir_h)) = stack.pop() {
            let mut entries = fs.read_dir(&cred, &dir_h).await.unwrap();
            entries.retain(|d| d.name != "." && d.name != "..");
            entries.sort_by(|a, b| a.name.cmp(&b.name));
            let mut subdirs = Vec::new();
            for de in entries {
                let child_path = format!("{dir_path}/{}", de.name);
                let child = fs.lookup(&cred, &dir_h, &de.name).await.unwrap();
                let m = &child.metadata;
                hasher.update((child_path.len() as u32).to_be_bytes());
                hasher.update(child_path.as_bytes());
                hasher.update(m.mode.to_be_bytes());
                hasher.update(m.uid.to_be_bytes());
                hasher.update(m.gid.to_be_bytes());
                match m.file_type {
                    vfs::FileType::Dir => {
                        hasher.update(b"D");
                        subdirs.push((child_path, child.handle));
                    }
                    vfs::FileType::File => {
                        hasher.update(b"F");
                        hasher.update(m.size.to_be_bytes());
                        let mut ro = OpenOptions::new();
                        ro.read(true);
                        let open = fs.open(&cred, &child.handle, &ro).await.unwrap();
                        let mut off = 0u64;
                        let mut buf = vec![0u8; 65_536];
                        loop {
                            let n = fs.read_at(&open, &mut buf, off).await.unwrap();
                            if n == 0 {
                                break;
                            }
                            hasher.update(&buf[..n]);
                            off += n as u64;
                        }
                        fs.release(&open).await.unwrap();
                    }
                    vfs::FileType::Symlink => {
                        hasher.update(b"L");
                        let target = fs.read_link(&cred, &child.handle).await.unwrap();
                        hasher.update((target.len() as u32).to_be_bytes());
                        hasher.update(target.as_bytes());
                    }
                    _ => {}
                }
            }
            for sub in subdirs.into_iter().rev() {
                stack.push(sub);
            }
        }
        os_image::hex(&hasher.finalize())
    }

    async fn copy_host_tree_to_fs(src_dir: &Path, dst_fs: &dyn Filesystem, dst_root: &abi::fs::Handle) {
        let mut cred = Cred::root();
        cred.umask = 0;
        let mut stack: Vec<(PathBuf, abi::fs::Handle)> = vec![(src_dir.to_path_buf(), dst_root.clone())];
        while let Some((host_dir, vfs_dir)) = stack.pop() {
            let mut entries: Vec<_> = fs::read_dir(&host_dir)
                .unwrap()
                .map(|e| e.unwrap())
                .collect();
            entries.sort_by_key(|e| e.file_name());
            for ent in entries {
                let name = ent.file_name().to_string_lossy().into_owned();
                let path = ent.path();
                let meta = fs::symlink_metadata(&path).unwrap();
                let ft = meta.file_type();
                if ft.is_dir() {
                    let h = match dst_fs.lookup(&cred, &vfs_dir, &name).await {
                        Ok(existing) => existing.handle,
                        Err(_) => {
                            #[cfg(unix)]
                            let mode = {
                                use std::os::unix::fs::PermissionsExt;
                                (meta.permissions().mode() & 0o7777) as u16
                            };
                            #[cfg(not(unix))]
                            let mode = 0o755u16;
                            dst_fs.mkdir(&cred, &vfs_dir, &name, mode).await.unwrap().handle
                        }
                    };
                    stack.push((path, h));
                } else if ft.is_symlink() {
                    let target = fs::read_link(&path).unwrap();
                    let _ = dst_fs
                        .symlink(&cred, &vfs_dir, &name, &target.to_string_lossy())
                        .await;
                } else if ft.is_file() {
                    let bytes = fs::read(&path).unwrap();
                    #[cfg(unix)]
                    let mode = {
                        use std::os::unix::fs::PermissionsExt;
                        (meta.permissions().mode() & 0o7777) as u16
                    };
                    #[cfg(not(unix))]
                    let mode = 0o644u16;
                    let mut oo = OpenOptions::new();
                    oo.write(true).create(true).truncate(true);
                    let (_, open) = dst_fs.create(&cred, &vfs_dir, &name, mode, &oo).await.unwrap();
                    if !bytes.is_empty() {
                        dst_fs
                            .write_at(&open, &bytes, WriteAt::Offset(0))
                            .await
                            .unwrap();
                    }
                    dst_fs.release(&open).await.unwrap();
                }
            }
        }
    }

    fn write_blob_chunked(bundle_dir: &Path, bytes: &[u8]) -> (String, u64, u32, Vec<String>) {
        let sha = os_image::digest(bytes);
        let cs = os_image::CHUNK_SIZE_DEFAULT;
        let blobs_dir = bundle_dir.join("blobs");
        fs::create_dir_all(&blobs_dir).unwrap();
        fs::write(blobs_dir.join(&sha), bytes).unwrap();
        let mut chunks = Vec::new();
        for chunk in bytes.chunks(cs as usize) {
            chunks.push(os_image::hex(&Sha384::digest(chunk)));
        }
        (sha, bytes.len() as u64, cs, chunks)
    }

    #[test]
    fn pacstrap_gpt_luks2_cold_boot_and_app_ddi_isolated_exec() {
        let temp = TempDir::new("gpt-luks2-coldboot");
        let now_s = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let disk_path = temp.path().join("os-disk.img");
        let bundle_dir = temp.path().join("release-bundle");
        let pacstrap_src = temp.path().join("pacstrap-repo");
        let staging_root = temp.path().join("mnt");
        let staging_esp = staging_root.join("boot");
        let state_dir = temp.path().join("state");
        let trust_path = temp.path().join("external-os.trust.json");
        fs::create_dir_all(bundle_dir.join("images")).unwrap();
        fs::create_dir_all(&pacstrap_src).unwrap();
        fs::create_dir_all(&staging_esp).unwrap();
        fs::create_dir_all(&state_dir).unwrap();

        let root_vol_uuid = "77777777-8888-4999-aaaa-bbbbbbbbbbbb".to_string();
        let passphrase = b"coldboot-luks2-secret-passphrase";

        // 1. Build dual-PQC signing keys (`ML-DSA-87 + SLH-DSA-SHA2-256s`, zero ed25519!)
        //    and external pinned `Trust` anchor.
        let rel_ml_seed = [0x41u8; 32];
        let mut rel_rng = DetRng(11);
        let rel_slh_sk = slh_dsa_keygen(&mut rel_rng);
        let rel_ml_pk = mldsa87_public_key_from_seed(&rel_ml_seed);
        let rel_slh_pk = slh_dsa_public_key_from_secret(&rel_slh_sk).unwrap();

        let cat_ml_seed = [0x82u8; 32];
        let mut cat_rng = DetRng(53);
        let cat_slh_sk = slh_dsa_keygen(&mut cat_rng);
        let cat_ml_pk = mldsa87_public_key_from_seed(&cat_ml_seed);
        let cat_slh_pk = slh_dsa_public_key_from_secret(&cat_slh_sk).unwrap();

        let del = ColdRootDelegationV4 {
            version: DELEGATION_VERSION,
            delegation_id: "del-coldboot-1".into(),
            scope: CatalogScope::OfficialPublic.as_str().into(),
            publisher: OFFICIAL_PUBLISHER.into(),
            publisher_key_id: "official-catalog-1".into(),
            key_epoch: 1,
            ml_dsa_87_pk_b64: b64url_encode(&cat_ml_pk),
            dsa_kid_hex: key_id_hex(ALG_ML_DSA_87, &cat_ml_pk),
            slh_dsa_sha2_256s_pk_b64: b64url_encode(&cat_slh_pk),
            slh_kid_hex: key_id_hex(ALG_SLH_DSA_SHA2_256S, &cat_slh_pk),
            not_before: now_s.saturating_sub(3600),
            expires_at: now_s + 86_400 * 30,
            revocation_seq: 1,
        };
        let signed_del = sign_cold_root_delegation_v4(del, &rel_ml_seed, &rel_slh_sk).unwrap();
        let signed_del_bytes = serde_json::to_vec_pretty(&signed_del).unwrap();

        let mut trust = Trust {
            epoch: 1,
            min_release_seq: 1,
            ..Trust::default()
        };
        trust.add_root_mldsa_key(&rel_ml_pk).unwrap();
        trust.add_root_slh_key(&rel_slh_pk).unwrap();
        trust.add_release_key(&rel_ml_pk).unwrap();
        trust.add_release_slh_key(&rel_slh_pk).unwrap();
        trust.delegations.push(signed_del);
        trust.validate().unwrap();
        let trust_bytes = serde_json::to_vec_pretty(&trust).unwrap();
        fs::write(&trust_path, &trust_bytes).unwrap();

        let sign_rel = |domain: &str, bytes: &[u8]| -> Vec<u8> {
            let sig = sign_dual_v4(domain, bytes, &rel_ml_seed, &rel_slh_sk).unwrap();
            serde_json::to_vec_pretty(&sig).unwrap()
        };

        // 2. Assemble self-contained signed Release v4 bundle containing real WASI Stage 1 `/init`,
        //    Stage 2 `/usr/bin/init`, `/usr/bin/bless-probe`, and `/usr/bin/launch-app`!
        let stage1_init_wasm = build_stage1_init_wasm(&root_vol_uuid);
        let stage2_init_wasm = build_stage2_init_wasm(&root_vol_uuid);
        let bless_probe_wasm = build_boot_bless_probe_wasm();
        let app_launcher_wasm = build_isolated_app_launcher_wasm(
            "/var/lib/apps/hello.v/hello_1.0.0.raw",
            "/run/os/app-mounts/hello",
            "/app/bin/hello.wasm",
        );

        let write_image = |kind: Kind, dirs: &[&str], files: &[(&str, &[u8], u16)]| -> String {
            let mut entries = Vec::new();
            for &d in dirs {
                entries.push(Entry {
                    path: d.into(),
                    uid: 0,
                    gid: 0,
                    mode: 0o755,
                    node: Node::Directory,
                });
            }
            for &(p, bytes, mode) in files {
                let (sha384, size, chunk_size, chunks) = write_blob_chunked(&bundle_dir, bytes);
                entries.push(Entry {
                    path: p.into(),
                    uid: 0,
                    gid: 0,
                    mode,
                    node: Node::File {
                        sha384,
                        size,
                        chunk_size,
                        chunks,
                    },
                });
            }
            entries.sort_by(|a, b| a.path.cmp(&b.path));
            let image = Image {
                format: "os.image".into(),
                version: os_image::IMAGE_VERSION,
                kind,
                name: "coldboot-test".into(),
                revision: "1".into(),
                abi: os_image::ABI,
                features: vec![],
                level: os_image::LEVEL,
                provenance: BTreeMap::new(),
                entries,
            };
            image.validate().unwrap_or_else(|e| panic!("invalid test image {:?}: {e}", image.kind));
            let bytes = serde_json::to_vec(&image).unwrap();
            let id = os_image::digest(&bytes);
            fs::write(bundle_dir.join(format!("images/{id}.json")), &bytes).unwrap();
            fs::write(
                bundle_dir.join(format!("images/{id}.sig")),
                sign_rel(SIGNING_DOMAIN_IMAGE_V4, &bytes),
            )
            .unwrap();
            id
        };

        let empty: &[u8] = b"";
        let boot_id = write_image(
            Kind::Boot,
            &["/"],
            &[
                ("/index.html", empty, 0o644),
                ("/client-kernel.js", empty, 0o644),
                ("/client_kernel_bg.wasm", empty, 0o644),
                ("/pqc-verify.js", empty, 0o644),
                ("/pqc_verify_bg.wasm", empty, 0o644),
            ],
        );
        let initramfs_files: Vec<(&str, &[u8], u16)> = Release::REQUIRED_INITRAMFS_BINS
            .iter()
            .map(|&p| {
                let data = if p == "/init" {
                    stage1_init_wasm.as_slice()
                } else {
                    empty
                };
                (p, data, 0o755)
            })
            .collect();
        let initramfs_id = write_image(
            Kind::Initramfs,
            &["/", "/bin", "/sysroot", "/dev", "/proc", "/run", "/tmp"],
            &initramfs_files,
        );
        let root_template_id = write_image(
            Kind::RootTemplate,
            &["/", "/etc", "/var", "/root", "/home", "/boot", "/usr", "/tmp", "/dev", "/proc", "/run", "/.extra"],
            &[
                ("/etc/passwd", b"root:x:0:0:root:/root:/bin/sh\n", 0o644),
                ("/etc/group", b"root:x:0:\n", 0o644),
            ],
        );
        let base_id = write_image(
            Kind::Base,
            &["/", "/usr", "/usr/bin"],
            &[
                ("/usr/bin/init", &stage2_init_wasm, 0o755),
                ("/usr/bin/bless-probe", &bless_probe_wasm, 0o755),
                ("/usr/bin/launch-app", &app_launcher_wasm, 0o755),
            ],
        );

        // 3. Create raw GPT disk image (`~62 MiB` sparse), partition p1 = FAT32 ESP (`35 MiB`),
        //    p2 = LUKS2 (`24 MiB`), format FAT32 ESP with `mkfs.fat`, format LUKS2 + `os-cowfs`
        //    with `@`, `@home`, `@var` subvolumes!
        let esp_sectors = 68_000u64;
        let root_sectors = 49_152u64;
        let total_bytes = (2048 + esp_sectors + root_sectors + 2048) * 512;
        {
            let f = fs::File::create(&disk_path).unwrap();
            f.set_len(total_bytes).unwrap();
        }

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();

        let (esp_uuid_str, root_partuuid, luks_uuid) = local.block_on(&rt, async {
            let vblk = Rc::new(VblkRegistry::new());
            let dm_reg = Arc::new(DmCryptRegistry::new());
            let dev_fs = Rc::new(DevTmpFs::new(
                vfs::FsId("devtmpfs:setup".into()),
                1,
                Box::new(|| (1_750_000_000, 0)),
                DmCryptDeviceBackend::new(
                    Arc::clone(&dm_reg),
                    VblkDeviceBackend::with_registry(DefaultDeviceBackend, Rc::clone(&vblk)),
                ),
            ));
            dev_fs.register_dm_devices().unwrap();
            dm_reg.attach_devfs(Rc::clone(&dev_fs) as Rc<dyn DmNodeManager>);
            vblk.attach_devfs(Rc::clone(&dev_fs) as Rc<dyn VblkNodeSync>);

            let file_dev = Rc::new(FileRawBlockDevice::open(&disk_path, false).unwrap());
            let part_disk = Rc::new(
                PartitionableBlockDevice::new(
                    file_dev as Rc<dyn VolumeDevice>,
                    Rc::clone(&vblk),
                    "vd0",
                    Rc::new(now_timespec),
                )
                .unwrap(),
            );
            vblk.attach_named("vd0", Rc::clone(&part_disk) as Rc<dyn VolumeDevice>)
                .unwrap();
            vblk.register_node(&dev_fs, "vd0", 0o660).unwrap();

            let apply_req = BlkApplyGptReq {
                expected_generation: 1,
                disk_guid: None,
                partitions: vec![
                    BlkApplyGptPartition {
                        number: 1,
                        type_guid: GPT_TYPE_ESP.to_uuid_string(),
                        unique_guid: Some("10000000-2000-4000-8000-000000000001".into()),
                        first_lba: 2048,
                        last_lba: 2048 + esp_sectors - 1,
                        attributes: 0,
                        name: "EFI".into(),
                    },
                    BlkApplyGptPartition {
                        number: 2,
                        type_guid: GPT_TYPE_LUKS.to_uuid_string(),
                        unique_guid: Some("20000000-2000-4000-8000-000000000002".into()),
                        first_lba: 2048 + esp_sectors,
                        last_lba: 2048 + esp_sectors + root_sectors - 1,
                        attributes: 0,
                        name: "cryptroot".into(),
                    },
                ],
            };
            vblk.ioctl_rdev(
                &Cred::root(),
                "vblk:vd0",
                cowfs_ioctl::BLK_APPLY_GPT,
                &serde_json::to_vec(&apply_req).unwrap(),
            )
            .await
            .expect("apply GPT layout");

            let p1 = vblk.get("vd0p1").expect("vd0p1");
            let p2 = vblk.get("vd0p2").expect("vd0p2");
            let p2_probe = p2.blk_probe("vd0p2").await.unwrap();
            let root_partuuid = p2_probe.partuuid.expect("GPT PARTUUID on vd0p2");

            // Format p1 as FAT32 ESP via real `os_utilities::mkfs_fat`!
            let mut fat_target = VblkFatTarget { dev: Rc::clone(&p1) };
            let fat_res = mkfs_fat::format_fat32(
                &mut fat_target,
                Some("OS-ESP"),
                Some(0xCAFE_BEEF),
                None,
            )
            .expect("mkfs.fat -F 32");
            let esp_uuid_str = fat_res.volume_id_string();

            // Format p2 as LUKS2 (`pbkdf2` sha512, fast 1000 iters for test).
            let root_part_size = root_sectors * 512;
            let luks_opts = os_luks2::FormatOptions {
                label: "cryptroot".into(),
                sector_size: 4096,
                kdf: os_luks2::kdf::KdfParams::Pbkdf2 {
                    hash: "sha512".into(),
                    iterations: 1000,
                },
                ..os_luks2::FormatOptions::default()
            };
            let mut luks_buf = vec![0u8; root_part_size as usize];
            let mut cursor = io::Cursor::new(&mut luks_buf[..]);
            let unlocked_fmt =
                os_luks2::format_to_writer(&mut cursor, passphrase, &luks_opts).expect("luksFormat");
            let luks_uuid = unlocked_fmt.info.uuid.clone();
            p2.write_raw(&luks_buf, 0).await.unwrap();
            p2.sync_raw().await.unwrap();

            // Unlock LUKS2 container via DmCryptRegistry -> format `os-cowfs` with `@`, `@home`, `@var`!
            let p2_backing = Rc::new(VolumeDeviceBlockBacking::new(Rc::clone(&p2)).unwrap());
            let unlocked_open = os_luks2::open_from_reader(
                &mut io::Cursor::new(&luks_buf[..]),
                passphrase,
                &os_luks2::kdf::KdfLimits::default(),
            )
            .expect("luksOpen");
            drop(p2_backing);

            // Use real Vfs + DevTmpFs to open `/dev/vd0p2` as a FileRef and map `/dev/mapper/cryptroot`.
            let mem_root = Rc::new(vfs::memfs::MemFs::new(
                vfs::FsId("setup-root".into()),
                1,
                0,
                0,
                0o755,
                Box::new(|| (1_750_000_000, 0)),
            ));
            let factory = Rc::new(vfs::DefaultFilesystemFactory::new(Rc::new(|| {
                (1_750_000_000, 0)
            })));
            let vfs = vfs::Vfs::boot(
                "setup",
                Rc::new(vfs::MountBacking::new(
                    mem_root as Rc<dyn Filesystem>,
                    vfs::FsType::TmpFs,
                )),
                "tmpfs",
                factory,
            )
            .await
            .unwrap();
            vfs.mkdirat(1, vfs::StartAnchor::Root, "/dev", 0o755)
                .await
                .unwrap();
            vfs.mount_on_namespace(
                &vfs.system_namespace(),
                &Cred::root(),
                Rc::new(vfs::MountBacking::new(
                    Rc::clone(&dev_fs) as Rc<dyn Filesystem>,
                    vfs::FsType::DevTmpFs,
                )),
                None,
                "devtmpfs",
                "/dev",
                vfs::MountFlags::default(),
                0,
                None,
            )
            .await
            .unwrap();
            let fd = vfs
                .openat(1, vfs::StartAnchor::Root, "/dev/vd0p2", abi::O_RDWR, 0)
                .await
                .unwrap();
            let p2_fref = vfs.process_fds(1).unwrap().borrow().get(fd).unwrap();
            vfs.close(1, fd).await.unwrap();
            dm_reg
                .create_mapping_from_unlocked(
                    &Cred::root(),
                    p2_fref,
                    "cryptroot".into(),
                    "/dev/vd0p2".into(),
                    unlocked_open,
                    false,
                )
                .await
                .unwrap();
            let (dm_dev, dm_guard) = dm_reg.acquire_mount("cryptroot", true).unwrap();
            let store = Rc::new(
                format_block_store(
                    Rc::new(DmCryptBlockBacking(dm_dev)),
                    VolumeId(root_vol_uuid.clone()),
                )
                .await
                .expect("mkfs.cowfs on cryptroot"),
            );
            CowFs::format_volume_with_role(
                store.as_ref(),
                store.as_ref(),
                VolumeId(root_vol_uuid.clone()),
                0,
                0,
                0o755,
                now_timespec(),
                Some("root"),
                Some("root"),
            )
            .await
            .expect("format CowFS root volume on cryptroot");
            let cf = Rc::new(
                CowFs::open(
                    Rc::clone(&store),
                    Rc::clone(&store),
                    VolumeId(root_vol_uuid.clone()),
                    CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                    CowFsConfig::local_native(Rc::new(now_timespec)).with_subvol("@"),
                )
                .await
                .unwrap(),
            );
            // Create `@home`, `@var`, `@root` subvolumes (`btrfs subvolume create`) + set default `@`.
            cf.create_subvol("@home", 0o755).await.unwrap();
            cf.create_subvol("@var", 0o755).await.unwrap();
            cf.create_subvol("@root", 0o700).await.unwrap();
            cf.set_default_subvol(Some("@"), None).await.unwrap();
            cf.close_clean().await.unwrap();
            drop(dm_guard);
            let _ = dm_reg.remove_mapping(&Cred::root(), "cryptroot").await;
            (esp_uuid_str, root_partuuid, luks_uuid)
        });

        // Sign the exact root and LUKS selectors that pacstrap will emit in the BLS entry.
        let uki_cmdline = format!(
            "root=cowfs:UUID={root_vol_uuid} ro rootflags=subvol=@ rd.luks.name={luks_uuid}=cryptroot os.usr=current init=/usr/bin/init"
        );
        // Bind BOTH the authoritative UKI cmdline (exact root UUID, subvol=@, LUKS UUID) AND the
        // release `Kind::RootTemplate` SHA-384 so Stage 0 enforces full UKI binding end-to-end!
        let mut kernel_desc = default_uki_descriptor(
            "3.0.0-os",
            os_image::EMPTY_SHA384,
            &initramfs_id,
            Some(&uki_cmdline),
            Some(&root_template_id),
        );
        kernel_desc.expected_root_kind =
            Some(abi::boot::EXPECTED_ROOT_KIND_ROOT_TEMPLATE.into());
        let kernel_raw = serde_json::to_vec_pretty(&kernel_desc).unwrap();
        let kernel_sig = sign_rel(SIGNING_DOMAIN_KERNEL_V4, &kernel_raw);
        let initrd_desc = default_initramfs_descriptor_with_digest("3.0.0-os", &initramfs_id);
        let initrd_raw = serde_json::to_vec_pretty(&initrd_desc).unwrap();
        let initrd_sig = sign_rel(SIGNING_DOMAIN_KERNEL_V4, &initrd_raw);

        let range = |v| Range { min: v, max: v };
        let release = Release {
            format: "os.release".into(),
            version: os_image::RELEASE_VERSION,
            name: "coldboot-e2e".into(),
            loader: LoaderMeta {
                entry: "/index.html".into(),
                client_kernel_js: "/client-kernel.js".into(),
                client_kernel_wasm: "/client_kernel_bg.wasm".into(),
                client_kernel_sha384: os_image::EMPTY_SHA384.into(),
                pqc_verify_js: "/pqc-verify.js".into(),
                pqc_verify_wasm: "/pqc_verify_bg.wasm".into(),
                pqc_verify_sha384: os_image::EMPTY_SHA384.into(),
                host_adapter: range(os_image::HOST_ADAPTER),
            },
            kernel_descriptor_sha384: os_image::digest(&kernel_raw),
            initramfs_descriptor_sha384: os_image::digest(&initrd_raw),
            boot: boot_id,
            initramfs: initramfs_id.clone(),
            root_template: root_template_id,
            base: base_id,
            sysext: vec![],
            confext: vec![],
            protocol: range(os_image::PROTOCOL),
            schema: range(os_image::SCHEMA),
            release_seq: Some(1),
            provenance: BTreeMap::new(),
        };
        let release_raw = serde_json::to_vec_pretty(&release).unwrap();
        let release_id = os_image::digest(&release_raw);
        let rel_dir = bundle_dir.join("releases").join(&release_id);
        fs::create_dir_all(&rel_dir).unwrap();
        fs::write(bundle_dir.join("release.json"), &release_raw).unwrap();
        fs::write(rel_dir.join("release.json"), &release_raw).unwrap();
        fs::write(
            rel_dir.join("signature.json"),
            sign_rel(SIGNING_DOMAIN_RELEASE_V4, &release_raw),
        )
        .unwrap();
        fs::write(rel_dir.join("kernel.json"), &kernel_raw).unwrap();
        fs::write(rel_dir.join("kernel.sig"), &kernel_sig).unwrap();
        fs::write(rel_dir.join("initramfs.json"), &initrd_raw).unwrap();
        fs::write(rel_dir.join("initramfs.sig"), &initrd_sig).unwrap();

        // 4. Prepare dual-PQC-signed pacstrap repository (`base` + signed `kernel.json` +
        //    `initramfs.img`) and run REAL `pacstrap -K` + `genfstab -U` + `genfstab -U --crypttab`!
        let (base_raw, base_pack) = pack_entries_to_cowpack_vec(
            &[
                pack_dir("/usr", 0o755, now_s),
                pack_dir("/usr/lib", 0o755, now_s),
                pack_file(
                    "/usr/lib/os-release",
                    0o644,
                    b"ID=os\nVERSION_ID=\"3\"\n".to_vec(),
                    now_s,
                ),
            ],
            &CowPackOptions::default(),
        )
        .unwrap();
        let base_root_hex = os_cowfs::digest_to_hex(&base_pack.root_digest);
        let base_man = CatalogDdiManifestV4 {
            schema_version: os_image::CATALOG_DDI_VERSION,
            slug: "base".into(),
            version: "1.0.0".into(),
            kind: DdiKind::Rootfs,
            scope: CatalogScope::OfficialPublic,
            publisher: OFFICIAL_PUBLISHER.into(),
            publisher_key_id: "official-catalog-1".into(),
            key_epoch: 1,
            architecture: Some("wasm32".into()),
            release_seq: Some(1),
            root_digest_sha384: base_root_hex.clone(),
            encryption_mode: Some(os_image::ENCRYPTION_MODE_PUBLIC_UNENCRYPTED.into()),
            oci_ref: None,
            volume_id: None,
            tenant: None,
            size_bytes: Some(base_raw.len() as u64),
            description: Some("Base OS".into()),
            created_at: Some(now_s),
        };
        let base_man_bytes = serde_json::to_vec_pretty(&base_man).unwrap();
        let base_sig = sign_catalog_ddi_v4(&base_man_bytes, &cat_ml_seed, &cat_slh_sk).unwrap();
        let base_sig_bytes = serde_json::to_vec_pretty(&base_sig).unwrap();
        fs::write(pacstrap_src.join("base_1.0.0.raw"), &base_raw).unwrap();
        fs::write(pacstrap_src.join("base_1.0.0.manifest.json"), &base_man_bytes).unwrap();
        fs::write(pacstrap_src.join("base_1.0.0.sig.json"), &base_sig_bytes).unwrap();
        fs::write(
            pacstrap_src.join("base_1.0.0.delegation.json"),
            &signed_del_bytes,
        )
        .unwrap();
        fs::write(pacstrap_src.join("kernel.json"), &kernel_raw).unwrap();
        fs::write(pacstrap_src.join("kernel.json.sig"), &kernel_sig).unwrap();
        fs::write(pacstrap_src.join("initramfs.img"), &initrd_raw).unwrap();
        fs::write(pacstrap_src.join("initramfs.img.sig"), &initrd_sig).unwrap();
        fs::write(pacstrap_src.join("kernel.json"), &kernel_raw).unwrap();
        fs::write(pacstrap_src.join("kernel.json.sig"), &kernel_sig).unwrap();
        fs::write(pacstrap_src.join("initramfs.img"), &initrd_raw).unwrap();
        fs::write(pacstrap_src.join("initramfs.img.sig"), &initrd_sig).unwrap();

        let repo_index = RepoIndex {
            format: PKG_INDEX_FORMAT.into(),
            version: PKG_INDEX_SCHEMA_VERSION,
            repo_id: "core".into(),
            scope: CatalogScope::OfficialPublic,
            publisher: OFFICIAL_PUBLISHER.into(),
            publisher_key_id: None,
            key_epoch: None,
            repo_generation: 1,
            created_at: now_s.saturating_sub(30),
            expires_at: now_s + 86_400,
            trust_epoch: 1,
            min_release_seq: 1,
            packages: vec![PackageDescriptor {
                name: "base".into(),
                version: "1.0.0".into(),
                arch: "wasm32".into(),
                ddi_kind: DdiKind::Rootfs,
                role: PackageTargetRole::OsSlot,
                scope: CatalogScope::OfficialPublic,
                manifest_sha384: os_image::digest(&base_man_bytes),
                root_sha384: base_root_hex,
                raw_size_bytes: base_raw.len() as u64,
                release_seq: Some(1),
                description: Some("Base OS".into()),
                depends: Vec::new(),
                provides: Vec::new(),
                conflicts: Vec::new(),
                replaces: Vec::new(),
                entrypoints: Vec::new(),
                declared_grants: Vec::new(),
                files: vec!["/usr/lib/os-release".into()],
                raw_file: Some("base_1.0.0.raw".into()),
                manifest_file: Some("base_1.0.0.manifest.json".into()),
                sig_file: Some("base_1.0.0.sig.json".into()),
                delegation_file: Some("base_1.0.0.delegation.json".into()),
                kernel_file: Some("kernel.json".into()),
                kernel_sig_file: Some("kernel.json.sig".into()),
                initramfs_file: Some("initramfs.img".into()),
                initramfs_sig_file: Some("initramfs.img.sig".into()),
                user_installable: false,
            }],
        };
        let idx_bytes = serde_json::to_vec_pretty(&repo_index).unwrap();
        let idx_sig = os_package::index::sign_repo_index(&idx_bytes, &rel_ml_seed, &rel_slh_sk).unwrap();
        fs::write(pacstrap_src.join("repo.index.json"), &idx_bytes).unwrap();
        fs::write(
            pacstrap_src.join("repo.index.sig.json"),
            serde_json::to_vec_pretty(&idx_sig).unwrap(),
        )
        .unwrap();

        let staging_root_str = staging_root.display().to_string();
        let fake_mountinfo = format!(
            "20 1 0:20 /@ {staging_root_str} rw,relatime - cowfs /dev/mapper/cryptroot rw,subvol=@\n\
             21 20 0:21 /@home {staging_root_str}/home rw,relatime - cowfs /dev/mapper/cryptroot rw,subvol=@home\n\
             22 20 0:22 /@var {staging_root_str}/var rw,relatime - cowfs /dev/mapper/cryptroot rw,subvol=@var\n\
             23 20 8:1 / {staging_root_str}/boot rw,relatime - vfat /dev/vd0p1 rw\n"
        );
        let mut probes = BTreeMap::new();
        probes.insert(
            "/dev/mapper/cryptroot".into(),
            abi::volume::BlkProbeResp {
                device: "/dev/mapper/cryptroot".into(),
                fstype: Some("cowfs".into()),
                uuid: Some(root_vol_uuid.clone()),
                label: Some("os-root".into()),
                partuuid: None,
                partlabel: None,
                parttype: None,
                role: Some(abi::volume::VolumeRole::Root),
                luks_uuid: None,
            },
        );
        probes.insert(
            "/dev/vd0p2".into(),
            abi::volume::BlkProbeResp {
                device: "/dev/vd0p2".into(),
                fstype: Some("crypto_LUKS".into()),
                uuid: Some(luks_uuid.clone()),
                label: Some("cryptroot".into()),
                partuuid: Some(root_partuuid.clone()),
                partlabel: Some("cryptroot".into()),
                parttype: Some(GPT_TYPE_LUKS.to_uuid_string()),
                role: None,
                luks_uuid: Some(luks_uuid.clone()),
            },
        );
        probes.insert(
            "/dev/vd0p1".into(),
            abi::volume::BlkProbeResp {
                device: "/dev/vd0p1".into(),
                fstype: Some("vfat".into()),
                uuid: Some(esp_uuid_str.clone()),
                label: Some("OS-ESP".into()),
                partuuid: Some("10000000-2000-4000-8000-000000000001".into()),
                partlabel: Some("EFI".into()),
                parttype: Some(GPT_TYPE_ESP.to_uuid_string()),
                role: None,
                luks_uuid: None,
            },
        );
        let mut dm_map = BTreeMap::new();
        dm_map.insert(
            "cryptroot".into(),
            abi::boot::CryptMappingStatus {
                name: "cryptroot".into(),
                type_name: "LUKS2".into(),
                device_path: "/dev/mapper/cryptroot".into(),
                backing_path: "/dev/vd0p2".into(),
                cipher: "aes-xts-plain64".into(),
                key_bits: 512,
                kdf: "pbkdf2".into(),
                sector_size: 4096,
                data_offset: 16 * 1024 * 1024,
                data_size: root_sectors * 512 - 16 * 1024 * 1024,
                read_only: false,
                uuid: luks_uuid.clone(),
                label: "cryptroot".into(),
                dm_minor: 0,
            },
        );
        let probe = StaticGenfstabProbe {
            probes,
            dm: dm_map,
        };
        let ps_env = PacstrapHostEnv {
            mountinfo: Some(fake_mountinfo.clone()),
            probe: Some(&probe),
            security_state: SecurityStateRecord::new(),
            now_override: Some(now_s),
        };

        let (ps_out, ps_err, ps_code) = pacstrap::run_with(
            &[
                "-K".into(),
                "--source".into(),
                pacstrap_src.display().to_string(),
                "--trust".into(),
                trust_path.display().to_string(),
                "--esp".into(),
                staging_esp.display().to_string(),
                "--json=pretty".into(),
                staging_root_str.clone(),
                "base".into(),
            ],
            &ps_env,
        );
        assert_eq!(ps_code, 0, "pacstrap failed: err={ps_err:?}");
        let report: PacstrapReport = serde_json::from_str(&ps_out.unwrap()).unwrap();
        assert!(report.root_only_etc_verified);

        let (fstab_text, f_errs, f_code) = genfstab::run_genfstab_with_probe(
            &["-U".into(), staging_root_str.clone()],
            |_| Ok(fake_mountinfo.clone()),
            &probe,
        );
        assert_eq!(f_code, 0, "genfstab errs={f_errs:?}");
        let (crypttab_text, ct_errs, ct_code) = genfstab::run_genfstab_with_probe(
            &["-U".into(), "--crypttab".into(), staging_root_str.clone()],
            |_| Ok(fake_mountinfo.clone()),
            &probe,
        );
        assert_eq!(ct_code, 0, "genfstab --crypttab errs={ct_errs:?}");
        fs::write(staging_root.join("etc/fstab"), &fstab_text).unwrap();
        fs::write(staging_root.join("etc/crypttab"), &crypttab_text).unwrap();

        // Cross-check root-only `/etc` + `VerifiedBootPlan`!
        verify_root_only_accounts(
            &fs::read_to_string(staging_root.join("etc/passwd")).unwrap(),
            &fs::read_to_string(staging_root.join("etc/group")).unwrap(),
            &fs::read_to_string(staging_root.join("etc/shadow")).unwrap(),
            &fs::read_to_string(staging_root.join("etc/sudoers")).unwrap(),
        )
        .unwrap();
        let bls_text =
            fs::read_to_string(staging_esp.join("loader/entries/os-local.conf")).unwrap();
        let bls =
            parse_bls_entry_with_source(BlsEntrySource::Local, "os-local.conf", &bls_text).unwrap();
        let k_desc =
            parse_kernel_descriptor(&fs::read(staging_esp.join("vmlinuz-os-wasm")).unwrap())
                .unwrap();
        let loader =
            parse_loader_conf(&fs::read_to_string(staging_esp.join("loader/loader.conf")).unwrap());
        assert_eq!(loader.default.as_deref(), Some("os-local.conf"));
        let persisted_plan: VerifiedBootPlan = serde_json::from_slice(
            &fs::read(staging_esp.join(VERIFIED_BOOT_PLAN_ESP_REL)).unwrap(),
        )
        .unwrap();
        assert!(k_desc.is_uki());
        assert_eq!(
            k_desc.default_cmdline.as_deref(),
            Some(uki_cmdline.as_str())
        );
        abi::boot::verify_uki_cmdline_authority(&k_desc, &persisted_plan.effective_cmdline)
            .unwrap();
        assert!(
            abi::boot::verify_uki_cmdline_authority(&k_desc, &format!("{uki_cmdline} rw")).is_err()
        );
        persisted_plan
            .verify_with_descriptors(&bls, &k_desc, &fstab_text, Some(&crypttab_text))
            .unwrap();
        assert_eq!(parse_crypttab_strict(&crypttab_text).unwrap().len(), 1);

        // 5. Build a dual-PQC-signed executable `DdiKind::App` (`hello-1.0.0.raw`), verify `pacman -U`
        //    installs it cleanly into `staging_root/var/lib/apps` WITHOUT touching `/usr`, verify
        //    `appctl verify` accepts it, and verify tampered App DDI fails closed!
        let app_wasm = build_app_entrypoint_wasm("APP_DDI_ISOLATED_OK\n", 0);
        let (app_raw, app_pack) = pack_entries_to_cowpack_vec(
            &[
                pack_dir("/app", 0o755, now_s),
                pack_dir("/app/bin", 0o755, now_s),
                pack_file("/app/bin/hello.wasm", 0o755, app_wasm, now_s),
            ],
            &CowPackOptions::default(),
        )
        .unwrap();
        let app_root_hex = os_cowfs::digest_to_hex(&app_pack.root_digest);
        let app_man = CatalogDdiManifestV4 {
            schema_version: os_image::CATALOG_DDI_VERSION,
            slug: "hello".into(),
            version: "1.0.0".into(),
            kind: DdiKind::App,
            scope: CatalogScope::OfficialPublic,
            publisher: OFFICIAL_PUBLISHER.into(),
            publisher_key_id: "official-catalog-1".into(),
            key_epoch: 1,
            architecture: Some("wasm32".into()),
            release_seq: Some(1),
            root_digest_sha384: app_root_hex,
            encryption_mode: Some(os_image::ENCRYPTION_MODE_PUBLIC_UNENCRYPTED.into()),
            oci_ref: None,
            volume_id: None,
            tenant: None,
            size_bytes: Some(app_raw.len() as u64),
            description: Some("Hello App DDI".into()),
            created_at: Some(now_s),
        };
        let app_man_bytes = serde_json::to_vec_pretty(&app_man).unwrap();
        let app_sig_bytes = serde_json::to_vec_pretty(
            &sign_catalog_ddi_v4(&app_man_bytes, &cat_ml_seed, &cat_slh_sk).unwrap(),
        )
        .unwrap();

        let app_drop = temp.path().join("app-drop");
        fs::create_dir_all(&app_drop).unwrap();
        let app_raw_file = app_drop.join("hello_1.0.0.raw");
        fs::write(&app_raw_file, &app_raw).unwrap();
        fs::write(app_drop.join("hello_1.0.0.manifest.json"), &app_man_bytes).unwrap();
        fs::write(app_drop.join("hello_1.0.0.sig.json"), &app_sig_bytes).unwrap();
        fs::write(app_drop.join("hello_1.0.0.delegation.json"), &signed_del_bytes).unwrap();

        // Negative test: tampered App DDI MUST be rejected by `pacman -U`!
        let bad_app_raw_file = app_drop.join("bad_1.0.0.raw");
        let mut bad_app_bytes = app_raw.clone();
        let last_idx = bad_app_bytes.len() - 1;
        bad_app_bytes[last_idx] ^= 0xff;
        fs::write(&bad_app_raw_file, &bad_app_bytes).unwrap();
        fs::write(app_drop.join("bad_1.0.0.manifest.json"), &app_man_bytes).unwrap();
        fs::write(app_drop.join("bad_1.0.0.sig.json"), &app_sig_bytes).unwrap();
        fs::write(app_drop.join("bad_1.0.0.delegation.json"), &signed_del_bytes).unwrap();

        let mut pm_backend = LocalTestPacmanBackend {
            sec: SecurityStateRecord::new(),
            now: now_s,
        };
        let (_, bad_u_err, bad_u_code) = pacman::run_with(
            &[
                "-U".into(),
                "--root".into(),
                staging_root_str.clone(),
                "--trust".into(),
                trust_path.display().to_string(),
                bad_app_raw_file.display().to_string(),
            ],
            &mut pm_backend,
        );
        assert_ne!(bad_u_code, 0, "tampered app DDI must fail pacman -U");
        assert!(bad_u_err.is_some());

        // Positive install: `pacman -U` installs signed `hello` App DDI + discovers `/app/bin/hello.wasm`!
        let (_, u_err, u_code) = pacman::run_with(
            &[
                "-U".into(),
                "--root".into(),
                staging_root_str.clone(),
                "--trust".into(),
                trust_path.display().to_string(),
                app_raw_file.display().to_string(),
            ],
            &mut pm_backend,
        );
        assert_eq!(u_code, 0, "pacman -U signed app failed: err={u_err:?}");

        let mut app_backend = VerifyOnlyAppBackend {
            sec: SecurityStateRecord::new(),
            now: now_s,
        };
        let (av_out, av_err, av_code) = appctl::run_with_backend(
            &[
                "verify".into(),
                "--root".into(),
                staging_root_str.clone(),
                "--json".into(),
                "hello".into(),
            ],
            &mut app_backend,
        );
        assert_eq!(av_code, 0, "appctl verify failed: err={av_err:?}");
        let verified_app: VerifiedAppPlan = serde_json::from_str(&av_out.unwrap()).unwrap();
        assert_eq!(verified_app.mount_policy, AppMountPolicy::strict_isolated());
        assert_eq!(
            verified_app.selected_entrypoint.unwrap().path,
            "/app/bin/hello.wasm"
        );

        // 6. Commit staged `pacstrap` + `genfstab` + `pacman -U` contents directly onto the REAL
        //    GPT disk image's FAT32 ESP (`vd0p1`) and LUKS2 `os-cowfs` subvolumes (`@`, `@home`,
        //    `@var`), and seal `@` with `trusted.cowfs.{role,layout_version,etc_sha384}`!
        local.block_on(&rt, async {
            let vblk = Rc::new(VblkRegistry::new());
            let dm_reg = Arc::new(DmCryptRegistry::new());
            let dev_fs = Rc::new(DevTmpFs::new(
                vfs::FsId("devtmpfs:commit".into()),
                2,
                Box::new(|| (1_750_000_000, 0)),
                DmCryptDeviceBackend::new(
                    Arc::clone(&dm_reg),
                    VblkDeviceBackend::with_registry(DefaultDeviceBackend, Rc::clone(&vblk)),
                ),
            ));
            dev_fs.register_dm_devices().unwrap();
            dm_reg.attach_devfs(Rc::clone(&dev_fs) as Rc<dyn DmNodeManager>);
            vblk.attach_devfs(Rc::clone(&dev_fs) as Rc<dyn VblkNodeSync>);

            let file_dev = Rc::new(FileRawBlockDevice::open(&disk_path, false).unwrap());
            let part_disk = Rc::new(
                PartitionableBlockDevice::new(
                    file_dev as Rc<dyn VolumeDevice>,
                    Rc::clone(&vblk),
                    "vd0",
                    Rc::new(now_timespec),
                )
                .unwrap(),
            );
            vblk.attach_named("vd0", Rc::clone(&part_disk) as Rc<dyn VolumeDevice>)
                .unwrap();
            vblk.register_node(&dev_fs, "vd0", 0o660).unwrap();
            vblk.ioctl_rdev(&Cred::root(), "vblk:vd0", cowfs_ioctl::BLKRRPART, b"")
                .await
                .unwrap();

            // Write `/boot` contents from `staging_esp` onto the REAL FAT32 ESP (`vd0p1`)!
            let p1 = vblk.get("vd0p1").unwrap();
            let esp_backing = Rc::new(VolumeDeviceBlockBacking::new(p1).unwrap());
            let vfat = VfatFs::open(esp_backing, false, Rc::new(now_timespec))
                .await
                .expect("open FAT32 ESP");
            copy_host_tree_to_fs(&staging_esp, &vfat, &vfat.root()).await;
            vfat.flush_all().await.unwrap();
            drop(vfat);

            // Unlock `vd0p2` and write `@` (excluding `/boot`, `/var`, `/home`), `@var`, `@home`,
            // then compute exact `os.amutable.etc.v1` SHA-384 and seal `@`!
            let mem_root = Rc::new(vfs::memfs::MemFs::new(
                vfs::FsId("commit-root".into()),
                1,
                0,
                0,
                0o755,
                Box::new(|| (1_750_000_000, 0)),
            ));
            let factory = Rc::new(vfs::DefaultFilesystemFactory::new(Rc::new(|| {
                (1_750_000_000, 0)
            })));
            let vfs = vfs::Vfs::boot(
                "commit",
                Rc::new(vfs::MountBacking::new(
                    mem_root as Rc<dyn Filesystem>,
                    vfs::FsType::TmpFs,
                )),
                "tmpfs",
                factory,
            )
            .await
            .unwrap();
            vfs.mkdirat(1, vfs::StartAnchor::Root, "/dev", 0o755)
                .await
                .unwrap();
            vfs.mount_on_namespace(
                &vfs.system_namespace(),
                &Cred::root(),
                Rc::new(vfs::MountBacking::new(
                    Rc::clone(&dev_fs) as Rc<dyn Filesystem>,
                    vfs::FsType::DevTmpFs,
                )),
                None,
                "devtmpfs",
                "/dev",
                vfs::MountFlags::default(),
                0,
                None,
            )
            .await
            .unwrap();
            let p2 = vblk.get("vd0p2").unwrap();
            let p2_sz = p2.blk_info("vd0p2").await.unwrap().size;
            let mut hdr_and_slots = vec![0u8; (16 * 1024 * 1024).min(p2_sz as usize)];
            p2.read_raw(&mut hdr_and_slots, 0).await.unwrap();
            let unlocked = os_luks2::open_from_reader(
                &mut io::Cursor::new(&hdr_and_slots[..]),
                passphrase,
                &os_luks2::kdf::KdfLimits::default(),
            )
            .unwrap();
            let fd = vfs
                .openat(1, vfs::StartAnchor::Root, "/dev/vd0p2", abi::O_RDWR, 0)
                .await
                .unwrap();
            let p2_fref = vfs.process_fds(1).unwrap().borrow().get(fd).unwrap();
            vfs.close(1, fd).await.unwrap();
            dm_reg
                .create_mapping_from_unlocked(
                    &Cred::root(),
                    p2_fref,
                    "cryptroot".into(),
                    "/dev/vd0p2".into(),
                    unlocked,
                    false,
                )
                .await
                .unwrap();
            let (dm_dev, dm_guard) = dm_reg.acquire_mount("cryptroot", true).unwrap();
            let store = Rc::new(
                os_cowfs::open_block_store(Rc::new(DmCryptBlockBacking(dm_dev)))
                    .await
                    .unwrap(),
            );
            let cf = Rc::new(
                CowFs::open(
                    Rc::clone(&store),
                    Rc::clone(&store),
                    VolumeId(root_vol_uuid.clone()),
                    CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                    CowFsConfig::local_native(Rc::new(now_timespec)).with_subvol("@"),
                )
                .await
                .unwrap(),
            );
            // Copy root dirs (creating empty mountpoints `/boot`, `/home`, `/var`, `/usr`, `/tmp`, `/dev`, `/proc`, `/run`, `/.extra`, and populating `/etc`).
            let rcred = Cred::root();
            for mp in ["boot", "home", "var", "usr", "tmp", "dev", "proc", "run", ".extra", "root", "opt", "mnt", "etc"] {
                let _ = cf.mkdir(&rcred, &cf.root(), mp, if mp == "root" { 0o700 } else { 0o755 }).await;
            }
            let etc_h = cf.lookup(&rcred, &cf.root(), "etc").await.unwrap().handle;
            copy_host_tree_to_fs(&staging_root.join("etc"), cf.as_ref(), &etc_h).await;

            // Populate `@var` subvolume with `staging_root/var` (including installed `hello` App DDI!).
            let var_view = cf.open_subvol_view("@var").unwrap();
            copy_host_tree_to_fs(&staging_root.join("var"), var_view.as_ref(), &var_view.root()).await;

            // Seed `@home` marker proving `@home` mounts RW cleanly at `/home`.
            let home_view = cf.open_subvol_view("@home").unwrap();
            let mut oo = OpenOptions::new();
            oo.write(true).create(true).truncate(true);
            let (_, hopen) = home_view
                .create(&rcred, &home_view.root(), "installed-marker.txt", 0o644, &oo)
                .await
                .unwrap();
            home_view
                .write_at(&hopen, b"home-subvol-ready\n", WriteAt::Offset(0))
                .await
                .unwrap();
            home_view.release(&hopen).await.unwrap();

            // Seal `@` with exact `os.amutable.etc.v1` SHA-384 + `layout_version=amutable-v1`!
            let etc_sha384 = compute_fs_etc_sha384(cf.as_ref()).await;
            cf.setxattr(
                &rcred,
                &cf.root(),
                os_cowfs::XATTR_COWFS_ROLE,
                b"root",
                XattrFlags::empty(),
            )
            .await
            .unwrap();
            cf.setxattr(
                &rcred,
                &cf.root(),
                os_cowfs::XATTR_COWFS_LAYOUT_VERSION,
                os_cowfs::AMUTABLE_LAYOUT_VERSION.as_bytes(),
                XattrFlags::empty(),
            )
            .await
            .unwrap();
            cf.setxattr(
                &rcred,
                &cf.root(),
                os_cowfs::XATTR_COWFS_ETC_SHA384,
                etc_sha384.as_bytes(),
                XattrFlags::empty(),
            )
            .await
            .unwrap();
            cf.close_clean().await.unwrap();
            drop(dm_guard);
            let _ = dm_reg.remove_mapping(&Cred::root(), "cryptroot").await;
        });

        // 7. NEGATIVE COLD-BOOT TEST 1: Wrong LUKS2 passphrase MUST fail closed!
        {
            let bad_state = TempDir::new("gpt-bad-pass");
            let mut bad_cfg = NativeBootConfig::new(bundle_dir.clone(), bad_state.path().to_path_buf())
                .with_disk_image(disk_path.clone())
                .with_luks_passphrase(b"totally-wrong-passphrase".to_vec());
            bad_cfg.trust_path = Some(trust_path.clone());
            bad_cfg.spawn_console_shell = false;
            bad_cfg.boot_timeout = Duration::from_secs(15);
            let err = NativeOsHost::boot(bad_cfg)
                .err()
                .expect("wrong LUKS passphrase MUST fail cold-boot closed");
            assert!(
                err.contains("rd.luks") || err.contains("passphrase") || err.contains("LUKS"),
                "unexpected wrong-passphrase error: {err}"
            );
        }

        // 8. NEGATIVE COLD-BOOT TEST 2: Tampered UKI/kernel signature on FAT32 ESP MUST fail closed!
        {
            let tampered_disk = temp.path().join("os-disk-tampered-uki.img");
            fs::copy(&disk_path, &tampered_disk).unwrap();
            local.block_on(&rt, async {
                let vblk = Rc::new(VblkRegistry::new());
                let file_dev = Rc::new(FileRawBlockDevice::open(&tampered_disk, false).unwrap());
                let part_disk = Rc::new(
                    PartitionableBlockDevice::new(
                        file_dev as Rc<dyn VolumeDevice>,
                        Rc::clone(&vblk),
                        "vd0",
                        Rc::new(now_timespec),
                    )
                    .unwrap(),
                );
                vblk.attach_named("vd0", Rc::clone(&part_disk) as Rc<dyn VolumeDevice>)
                    .unwrap();
                vblk.ioctl_rdev(&Cred::root(), "vblk:vd0", cowfs_ioctl::BLKRRPART, b"")
                    .await
                    .unwrap();
                let p1 = vblk.get("vd0p1").unwrap();
                let vfat = VfatFs::open(
                    Rc::new(VolumeDeviceBlockBacking::new(p1).unwrap()),
                    false,
                    Rc::new(now_timespec),
                )
                .await
                .unwrap();
                let cred = Cred::root();
                let sig_ent = vfat.lookup(&cred, &vfat.root(), "vmlinuz-os-wasm.sig").await.unwrap();
                let mut oo = OpenOptions::new();
                oo.read(true).write(true);
                let open = vfat.open(&cred, &sig_ent.handle, &oo).await.unwrap();
                let mut buf = vec![0u8; sig_ent.metadata.size as usize];
                let n = vfat.read_at(&open, &mut buf, 0).await.unwrap();
                buf.truncate(n);
                buf[n / 2] ^= 0x55;
                vfat.write_at(&open, &buf, WriteAt::Offset(0)).await.unwrap();
                vfat.release(&open).await.unwrap();
                vfat.flush_all().await.unwrap();
            });
            let bad_state = TempDir::new("gpt-bad-uki");
            let mut bad_cfg = NativeBootConfig::new(bundle_dir.clone(), bad_state.path().to_path_buf())
                .with_disk_image(tampered_disk)
                .with_luks_passphrase(passphrase.to_vec());
            bad_cfg.trust_path = Some(trust_path.clone());
            bad_cfg.spawn_console_shell = false;
            bad_cfg.boot_timeout = Duration::from_secs(15);
            let err = NativeOsHost::boot(bad_cfg)
                .err()
                .expect("tampered UKI signature on FAT32 ESP MUST fail cold-boot closed");
            assert!(
                err.to_lowercase().contains("signature")
                    || err.to_lowercase().contains("verify")
                    || err.to_lowercase().contains("kernel"),
                "unexpected tampered-UKI error: {err}"
            );
        }

        // 9. REAL COLD-BOOT #1 OF `NativeOsHost` FROM THE `pacstrap`-INSTALLED GPT DISK IMAGE!
        {
            let mut cfg = NativeBootConfig::new(bundle_dir.clone(), state_dir.clone())
                .with_disk_image(disk_path.clone())
                .with_luks_passphrase(passphrase.to_vec());
            cfg.trust_path = Some(trust_path.clone());
            cfg.spawn_console_shell = false;
            cfg.boot_timeout = Duration::from_secs(20);
            let host = NativeOsHost::boot(cfg).expect("REAL cold-boot from GPT LUKS2 disk image");

            let info = host.inspect_blocking();
            assert_eq!(info.stage, "stage2", "must pivot to Stage 2: {info:?}");
            assert!(info.boot_healthy, "must reach /run/os/boot-healthy: {info:?}");
            assert_eq!(
                info.root_volume.as_deref(),
                Some(root_vol_uuid.as_str()),
                "mounted root volume UUID must match LUKS2 os-cowfs volume"
            );

            // 9a. Bless boot (`BOOT_IOC_BLESS`) and prove it persists cleanly onto the FAT32 ESP!
            let bless_out = host
                .exec_command_blocking(
                    0,
                    vec!["/usr/bin/bless-probe".into()],
                    Vec::new(),
                    Some("/".into()),
                    &[],
                    Duration::from_secs(15),
                )
                .expect("run /usr/bin/bless-probe");
            assert_eq!(
                bless_out.exit_code, 0,
                "BOOT_IOC_BLESS on FAT32 ESP failed: stderr={}",
                String::from_utf8_lossy(&bless_out.stderr)
            );

            // 9b. Execute our installed `DdiKind::App` (`hello-1.0.0.raw`) LIVE inside a private
            //     `CLONE_NEWNS` + `/dev/loop0` + `MS_RDONLY | MS_NODEV | MS_NOSUID` namespace!
            //     The app binary itself proves `/usr`, `/etc`, and its own mount are RO (`EROFS`),
            //     emits `APP_DDI_ISOLATED_OK`, and exits 0!
            let app_out = host
                .exec_command_blocking(
                    0,
                    vec!["/usr/bin/launch-app".into()],
                    Vec::new(),
                    Some("/".into()),
                    &[],
                    Duration::from_secs(15),
                )
                .expect("run /usr/bin/launch-app");
            let app_stdout = String::from_utf8_lossy(&app_out.stdout);
            let app_stderr = String::from_utf8_lossy(&app_out.stderr);
            assert_eq!(
                app_out.exit_code, 0,
                "isolated DdiKind::App execution failed (exit={}): stdout={app_stdout} stderr={app_stderr}",
                app_out.exit_code
            );
            assert_eq!(
                app_stdout.trim(),
                "APP_DDI_ISOLATED_OK",
                "expected app banner on stdout"
            );

            // Clean shutdown persists FAT32 ESP + LUKS2 CowFS state cleanly!
            assert!(host.shutdown_blocking().expect("clean shutdown 1"));
        }

        // 10. Verify `BOOT_IOC_BLESS` actually persisted `Good` boot state onto the FAT32 ESP!
        local.block_on(&rt, async {
            let vblk = Rc::new(VblkRegistry::new());
            let file_dev = Rc::new(FileRawBlockDevice::open(&disk_path, true).unwrap());
            let part_disk = Rc::new(
                PartitionableBlockDevice::new(
                    file_dev as Rc<dyn VolumeDevice>,
                    Rc::clone(&vblk),
                    "vd0",
                    Rc::new(now_timespec),
                )
                .unwrap(),
            );
            vblk.attach_named("vd0", Rc::clone(&part_disk) as Rc<dyn VolumeDevice>)
                .unwrap();
            vblk.ioctl_rdev(&Cred::root(), "vblk:vd0", cowfs_ioctl::BLKRRPART, b"")
                .await
                .unwrap();
            let p1 = vblk.get("vd0p1").unwrap();
            let vfat = VfatFs::open(
                Rc::new(VolumeDeviceBlockBacking::new(p1).unwrap()),
                true,
                Rc::new(now_timespec),
            )
            .await
            .unwrap();
            let cred = Cred::root();
            let loader_ent = vfat
                .lookup(&cred, &vfat.root(), "loader")
                .await
                .expect("/loader dir on FAT32 ESP");
            let bs_ent = vfat
                .lookup(&cred, &loader_ent.handle, "boot-state.json")
                .await
                .expect("/loader/boot-state.json persisted onto FAT32 ESP after BOOT_IOC_BLESS");
            let mut oo = OpenOptions::new();
            oo.read(true);
            let open = vfat.open(&cred, &bs_ent.handle, &oo).await.unwrap();
            let mut buf = vec![0u8; bs_ent.metadata.size as usize];
            let n = vfat.read_at(&open, &mut buf, 0).await.unwrap();
            vfat.release(&open).await.unwrap();
            let bs_text = String::from_utf8_lossy(&buf[..n]);
            assert!(
                bs_text.contains("\"good\""),
                "expected blessed Good boot status on FAT32 ESP, got: {bs_text}"
            );
        });
    }
}

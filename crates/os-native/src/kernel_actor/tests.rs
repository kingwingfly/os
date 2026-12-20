use super::*;
use crate::accounts::{VfsAccountFs, read_vfs_file_as_root};
use crate::dev_backend::{build_native_dev_backend_with_vblk_and_dm, try_new_uuid_v4};
use crate::export_host::NativeExportBridge;
use crate::kernel_rpc::{GuestFdKind, KernelCmd, RightsFd, WakeBus};
use crate::mount_host::MountHostServer;
use crate::overlay::{NativeOverlayConfig, NativeOverlayRuntime};
use crate::pty::PtyTable;
use crate::release::LocalFileBlobStore;
use crate::signals::{NativeCgroupRuntime, SignalControl};
use abi::contract::{
    Durability, InstanceIdentity, WriterModel, cowfs_ioctl, fs_magic, mount_flags,
};
use abi::{Call, Errno, FdRef};
use cowtree::{COWFS_FORMAT_VERSION, VolumeId, WriterMode};
use os_core::permissions::Identity;
use os_cowfs::native_sqlite::{NativePackStore, NativeSqliteHeadStore};
use os_cowfs::{CowFs, CowFsConfig, CowFsOpenMode, CowFsVolumeDevice};
use os_gui_proto::gui_ioctl;
use os_image::{Image, Node};
use os_kernel::accounts::LocalAccountStore;
use os_kernel::proc_table::{LocalCred, LocalProcessTable, SpawnSpec};
use serde_json::{Value, json};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;
use vfs::cgroupfs::CgroupBridge;
use vfs::devfs::{DefaultDeviceBackend, DevPtsFs, DevTmpFs};
use vfs::dmcrypt::{DmCryptRegistry, DmNodeManager};
use vfs::gui_headless::HeadlessHostAdapter;
use vfs::guidev::GuiDeviceRegistry;
use vfs::loopdev::LoopRegistry;
use vfs::memfs::MemFs;
use vfs::procfs::ProcFs;
use vfs::tundev::{TunPolicy, TunRegistry};
use vfs::unix_sock::{SockType, SocketInodeKey, UnixSocketTable};
use vfs::vblk::VblkRegistry;
use vfs::{
    Cred, DefaultFilesystemFactory, Filesystem, FsId, FsType, MountBacking, MountFlags, MountedFs,
    OpenOptions, SetAttr, StartAnchor, Timespec, Vfs, WriteAt,
};

use super::amutable_layout::*;
use super::boot_policy::*;
use super::esp::*;
use super::loop_run::*;

#[tokio::test]
async fn failed_mount_close_is_retained_for_retry() {
    let mounts = RefCell::new(vec![1, 2]);
    assert_eq!(
        close_mounts(&mounts, async |id| if id == 1 {
            Err(Errno::EIO)
        } else {
            Ok(())
        })
        .await,
        Err(Errno::EIO)
    );
    assert_eq!(*mounts.borrow(), [1]);
    close_mounts(&mounts, async |_| Ok(())).await.unwrap();
    assert!(mounts.borrow().is_empty());
}

#[test]
fn writer_mode_and_volume_merge_independently() {
    use NativeWriterMode::*;
    let root = |id: Option<&str>, writer_mode| NativeRootSpec::CowFs {
        volume_uuid: id.map(str::to_owned),
        writer_mode,
    };
    let dir = std::env::temp_dir().join(crate::dev_backend::new_uuid_v4());
    fs::create_dir(&dir).unwrap();
    let persisted = NativeBootProfile {
        root: root(Some("old"), Exclusive),
        ..Default::default()
    };
    persist_boot_profile(&dir, &persisted).unwrap();
    let merged = load_boot_profile(&dir, NativeBootProfile::default(), Some(ForkOnBusy)).unwrap();
    assert_eq!(merged.root, root(Some("old"), ForkOnBusy));
    assert_eq!(
        load_boot_profile(&dir, NativeBootProfile::default(), None)
            .unwrap()
            .root,
        persisted.root
    );
    fs::remove_dir_all(dir).unwrap();
    assert_eq!(
        merge_root_spec(
            root(Some("new"), ForkOnBusy),
            root(Some("old"), Exclusive),
            None
        ),
        root(Some("new"), Exclusive)
    );
}

#[tokio::test]
async fn vd0_rebinds_with_new_generation_on_provisioning_and_fork_on_busy() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let dir = std::env::temp_dir().join(crate::dev_backend::new_uuid_v4());
            fs::create_dir_all(&dir).unwrap();
            let hs = Rc::new(NativeSqliteHeadStore::open(&dir).unwrap());
            let ps = Rc::new(NativePackStore::open(&dir).unwrap());
            let clk: Rc<dyn Fn() -> Timespec> = Rc::new(|| Timespec {
                sec: 1_700_000_000,
                nsec: 0,
            });
            let vblk = Rc::new(VblkRegistry::new());
            let dev_fs = Rc::new(DevTmpFs::new(
                FsId("devtmpfs".into()),
                1,
                Box::new(|| (1_700_000_000, 0)),
                vfs::vblk::VblkDeviceBackend::with_registry(
                    vfs::devfs::DefaultDeviceBackend,
                    Rc::clone(&vblk),
                ),
            ));

            // Initial pre-mount binding to `"unprovisioned"`.
            let pre_dev = Rc::new(CowFsVolumeDevice::unmounted(
                VolumeId("unprovisioned".into()),
                Rc::clone(&hs),
                Rc::clone(&ps),
                WriterModel::Local,
                Durability::TreeCommit,
                Rc::clone(&clk),
            ));
            vblk.attach_named("vd0", pre_dev).unwrap();
            let mut rcred = Cred::root();
            rcred.umask = 0;
            let rdev0 = vblk.registered_rdev("vd0").unwrap();
            assert_eq!(rdev0, "vblk:vd0");
            dev_fs
                .mknod(&rcred, &dev_fs.root(), "vd0", 0o660, &rdev0)
                .await
                .unwrap();

            // 1. First-boot provisioning changes UUID (`unprovisioned` -> `vol-provisioned`).
            let prov_dev = Rc::new(CowFsVolumeDevice::unmounted(
                VolumeId("vol-provisioned".into()),
                Rc::clone(&hs),
                Rc::clone(&ps),
                WriterModel::Local,
                Durability::TreeCommit,
                Rc::clone(&clk),
            ));
            let rdev1 = rebind_vblk_slot(&vblk, &dev_fs, "vd0", prov_dev)
                .await
                .unwrap();
            assert_eq!(rdev1, "vblk:vd0@2");
            assert_eq!(vblk.get("vd0").unwrap().volume_id(), "vol-provisioned");
            let ent1 = dev_fs.lookup(&rcred, &dev_fs.root(), "vd0").await.unwrap();
            assert_eq!(ent1.metadata.rdev.as_deref(), Some("vblk:vd0@2"));

            // 2. Same UUID upgrade (unmounted -> mounted) keeps generation.
            let same_dev = Rc::new(CowFsVolumeDevice::unmounted(
                VolumeId("vol-provisioned".into()),
                Rc::clone(&hs),
                Rc::clone(&ps),
                WriterModel::Local,
                Durability::TreeCommit,
                Rc::clone(&clk),
            ));
            let rdev1b = rebind_vblk_slot(&vblk, &dev_fs, "vd0", same_dev)
                .await
                .unwrap();
            assert_eq!(rdev1b, "vblk:vd0@2");

            // 3. ForkOnBusy changes UUID (`vol-provisioned` -> `vol-fork-child`) -> bumps generation!
            let fork_dev = Rc::new(CowFsVolumeDevice::unmounted(
                VolumeId("vol-fork-child".into()),
                Rc::clone(&hs),
                Rc::clone(&ps),
                WriterModel::Local,
                Durability::TreeCommit,
                Rc::clone(&clk),
            ));
            let rdev2 = rebind_vblk_slot(&vblk, &dev_fs, "vd0", fork_dev)
                .await
                .unwrap();
            assert_eq!(rdev2, "vblk:vd0@3");
            assert_eq!(vblk.get("vd0").unwrap().volume_id(), "vol-fork-child");
            let ent2 = dev_fs.lookup(&rcred, &dev_fs.root(), "vd0").await.unwrap();
            assert_eq!(ent2.metadata.rdev.as_deref(), Some("vblk:vd0@3"));

            let _ = fs::remove_dir_all(&dir);
        })
        .await;
}

#[tokio::test]
async fn native_stage1_esp_resolves_single_bls_entry_and_fails_closed_on_ro_oneshot() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let dir = std::env::temp_dir().join(crate::dev_backend::new_uuid_v4());
            fs::create_dir_all(&dir).unwrap();
            let hs = Rc::new(NativeSqliteHeadStore::open(&dir).unwrap());
            let ps = Rc::new(NativePackStore::open(&dir).unwrap());
            let clk: Rc<dyn Fn() -> Timespec> = Rc::new(|| Timespec {
                sec: 1_735_009_000,
                nsec: 0,
            });
            let profile = NativeBootProfile::default();

            // 1. First call creates/seeds independent ESP `os-esp-boot-v1` and selects `os-local.conf`.
            let (esp1, ro1, active1, cmdline1) = resolve_native_stage1_esp(
                Rc::clone(&hs),
                Rc::clone(&ps),
                &profile,
                Rc::clone(&clk),
                None,
                None,
                None,
                None,
            )
            .await
            .expect("seed and resolve native ESP");
            assert!(!ro1);
            assert_eq!(active1.entry_id, abi::boot::BOOT_DEFAULT_ENTRY_ID);
            assert!(!active1.oneshot_used);
            assert!(cmdline1.contains("root=cowfs:UUID=auto"));

            // 2. Write a custom BLS entry + oneshot onto the live ESP while holding the exclusive lock.
            let custom = concat!(
                "title Native Custom\n",
                "version 2.0.0-os\n",
                "linux /vmlinuz-os-wasm\n",
                "options root=cowfs:UUID=vol-native-alt ro os.usr=none init=/sbin/custom-init\n",
            );
            native_cowfs_write_file(
                &esp1,
                &["loader", "entries"],
                "native-custom.conf",
                custom.as_bytes(),
                0o644,
            )
            .await
            .unwrap();
            native_cowfs_write_file(
                &esp1,
                &["loader"],
                "oneshot",
                b"native-custom.conf\n",
                0o644,
            )
            .await
            .unwrap();
            esp1.commit_tx_group().await.unwrap();

            // 3. While `esp1` holds the exclusive lock, a concurrent native Stage 1 boot sees RO ESP
            //    and MUST fail closed with EROFS instead of silently reporting oneshot_used!
            let ro_err = match resolve_native_stage1_esp(
                Rc::clone(&hs),
                Rc::clone(&ps),
                &profile,
                Rc::clone(&clk),
                None,
                None,
                None,
                None,
            )
            .await
            {
                Ok(_) => panic!("RO ESP must refuse unconsumable oneshot"),
                Err(e) => e,
            };
            assert!(
                ro_err.contains("EROFS"),
                "expected EROFS on RO oneshot consumption, got: {ro_err}"
            );

            // Release exclusive lock and verify oneshot is now selected AND durably consumed.
            esp1.close_clean().await.unwrap();
            drop(esp1);

            let (esp2, ro2, active2, cmdline2) = resolve_native_stage1_esp(
                Rc::clone(&hs),
                Rc::clone(&ps),
                &profile,
                Rc::clone(&clk),
                None,
                None,
                None,
                None,
            )
            .await
            .expect("consume oneshot on RW native ESP");
            assert!(!ro2);
            assert_eq!(active2.entry_id, "native-custom.conf");
            assert!(active2.oneshot_used);
            assert!(cmdline2.contains("root=cowfs:UUID=vol-native-alt"));
            assert!(cmdline2.contains("os.usr=none"));
            assert!(cmdline2.contains("init=/sbin/custom-init"));
            assert_eq!(
                native_cowfs_read_file(&esp2, &["loader", "oneshot"]).await,
                Err(Errno::ENOENT)
            );
            esp2.close_clean().await.unwrap();
            let _ = fs::remove_dir_all(&dir);
        })
        .await;
}

#[tokio::test]
async fn native_stage1_esp_enforces_pqc_kernel_v3_signature_and_rejects_raw_wasm() {
    assert_eq!(
        validate_native_esp_kernel(b"\0asm\x01\0\0\0").unwrap_err(),
        Errno::ENOEXEC
    );
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let dir = std::env::temp_dir().join(crate::dev_backend::new_uuid_v4());
            fs::create_dir_all(&dir).unwrap();
            let hs = Rc::new(NativeSqliteHeadStore::open(&dir).unwrap());
            let ps = Rc::new(NativePackStore::open(&dir).unwrap());
            let clk: Rc<dyn Fn() -> Timespec> = Rc::new(|| Timespec {
                sec: 1_735_009_001,
                nsec: 0,
            });
            let profile = NativeBootProfile::default();

            let seed = [0x55u8; 32];
            let slh_sk = crate::release::test_slh_secret_key(0x55);
            let pk = os_image::mldsa87_public_key_from_seed(&seed);
            let slh_pk = os_image::slh_dsa_public_key_from_secret(&slh_sk).unwrap();
            let mut trust = os_image::Trust::default();
            trust.add_release_key(&pk).unwrap();
            trust.add_release_slh_key(&slh_pk).unwrap();
            let client_kernel_sha = os_image::digest(b"\0asm\x01\0\0\0client-kernel");
            let initramfs_img_sha = os_image::digest(b"initramfs-image-manifest");
            let kernel_raw =
                serde_json::to_vec(&abi::boot::default_kernel_descriptor_with_digests(
                    "3.0.0-os",
                    &client_kernel_sha,
                    &initramfs_img_sha,
                ))
                .unwrap();
            let kernel_sig = serde_json::to_vec(
                &os_image::sign_dual_v4(
                    os_image::SIGNING_DOMAIN_KERNEL_V4,
                    &kernel_raw,
                    &seed,
                    &slh_sk,
                )
                .unwrap(),
            )
            .unwrap();
            let kernel_desc_sha = os_image::digest(&kernel_raw);
            let initrd_raw =
                serde_json::to_vec(&abi::boot::default_initramfs_descriptor_with_digest(
                    "3.0.0-os",
                    &initramfs_img_sha,
                ))
                .unwrap();
            let initrd_sig = serde_json::to_vec(
                &os_image::sign_dual_v4(
                    os_image::SIGNING_DOMAIN_KERNEL_V4,
                    &initrd_raw,
                    &seed,
                    &slh_sk,
                )
                .unwrap(),
            )
            .unwrap();
            let initrd_desc_sha = os_image::digest(&initrd_raw);
            let binding = NativeEspReleaseBinding {
                kernel_descriptor_sha384: &kernel_desc_sha,
                client_kernel_sha384: &client_kernel_sha,
                initramfs_sha384: &initramfs_img_sha,
                initramfs_descriptor_sha384: Some(&initrd_desc_sha),
                root_template_sha384: None,
                release_seq: None,
                release_id: None,
                bundle_dir: None,
            };

            let (esp, _, active, _) = resolve_native_stage1_esp(
                Rc::clone(&hs),
                Rc::clone(&ps),
                &profile,
                Rc::clone(&clk),
                Some(&trust),
                Some((&kernel_raw, &kernel_sig)),
                Some((&initrd_raw, &initrd_sig)),
                Some(binding),
            )
            .await
            .expect("signed ESP kernel and initramfs binding must verify");
            assert!(active.kernel.is_some());

            // H2: Seeded ESP initramfs descriptor carries release.initramfs (NEVER EMPTY_SHA384!) + .sig.
            let seeded_initrd_raw = native_cowfs_read_file(&esp, &["initramfs-os.img"])
                .await
                .unwrap();
            let seeded_initrd = abi::boot::parse_kernel_descriptor(&seeded_initrd_raw).unwrap();
            assert_eq!(seeded_initrd.kind, "os.wasm.initramfs");
            assert_eq!(seeded_initrd.sha384, initramfs_img_sha);
            assert_ne!(seeded_initrd.sha384, abi::boot::EMPTY_SHA384);
            assert_eq!(
                native_cowfs_read_file(&esp, &["initramfs-os.img.sig"])
                    .await
                    .unwrap(),
                initrd_sig
            );

            // H2: Tampering ESP initramfs-os.img (with a valid signature for wrong digest) MUST fail closed!
            let bad_initrd =
                serde_json::to_vec(&abi::boot::default_initramfs_descriptor("3.0.0-os")).unwrap();
            let bad_initrd_sig = serde_json::to_vec(
                &os_image::sign_dual_v4(
                    os_image::SIGNING_DOMAIN_KERNEL_V4,
                    &bad_initrd,
                    &seed,
                    &slh_sk,
                )
                .unwrap(),
            )
            .unwrap();
            native_cowfs_write_file(&esp, &[], "initramfs-os.img", &bad_initrd, 0o644)
                .await
                .unwrap();
            native_cowfs_write_file(&esp, &[], "initramfs-os.img.sig", &bad_initrd_sig, 0o644)
                .await
                .unwrap();
            esp.commit_tx_group().await.unwrap();
            esp.close_clean().await.unwrap();
            drop(esp);

            let initrd_err = match resolve_native_stage1_esp(
                Rc::clone(&hs),
                Rc::clone(&ps),
                &profile,
                Rc::clone(&clk),
                Some(&trust),
                None,
                None,
                Some(binding),
            )
            .await
            {
                Ok(_) => panic!("mismatched ESP initramfs descriptor must fail closed"),
                Err(e) => e,
            };
            assert!(
                initrd_err.contains("initramfs descriptor") && initrd_err.contains("sha384"),
                "unexpected initrd error: {initrd_err}"
            );

            // H2: Multi-initrd BLS entry with an unsigned 2nd initrd MUST fail closed (checks ALL initrd entries!).
            let (esp, _) = open_or_create_native_esp(
                Rc::clone(&hs),
                Rc::clone(&ps),
                None,
                "3.0.0-os",
                Rc::clone(&clk),
                NativeEspSeed::default(),
                None,
            )
            .await
            .unwrap();
            native_cowfs_write_file(&esp, &[], "initramfs-os.img", &seeded_initrd_raw, 0o644)
                .await
                .unwrap();
            native_cowfs_write_file(&esp, &[], "initramfs-os.img.sig", &initrd_sig, 0o644)
                .await
                .unwrap();
            native_cowfs_write_file(&esp, &[], "initramfs-extra.img", &seeded_initrd_raw, 0o644)
                .await
                .unwrap();
            let multi_bls = concat!(
                "title Multi Initrd\n",
                "linux /vmlinuz-os-wasm\n",
                "initrd /initramfs-os.img\n",
                "initrd /initramfs-extra.img\n",
                "options root=cowfs:UUID=auto rw\n",
            );
            native_cowfs_write_file(
                &esp,
                &["loader", "entries"],
                "os-multi.conf",
                multi_bls.as_bytes(),
                0o644,
            )
            .await
            .unwrap();
            native_cowfs_write_file(&esp, &["loader"], "oneshot", b"os-multi.conf\n", 0o644)
                .await
                .unwrap();
            esp.commit_tx_group().await.unwrap();
            esp.close_clean().await.unwrap();
            drop(esp);

            let multi_err = match resolve_native_stage1_esp(
                Rc::clone(&hs),
                Rc::clone(&ps),
                &profile,
                Rc::clone(&clk),
                Some(&trust),
                None,
                None,
                Some(binding),
            )
            .await
            {
                Ok(_) => panic!("unsigned 2nd initrd must fail closed"),
                Err(e) => e,
            };
            assert!(
                multi_err.contains("initramfs-extra.img.sig"),
                "expected missing 2nd initrd sig error, got: {multi_err}"
            );

            // Clean up oneshot/os-multi, then transplant a VALIDLY SIGNED kernel descriptor from
            // a DIFFERENT release -> MUST fail closed because of release binding check!
            let (esp, _) = open_or_create_native_esp(
                Rc::clone(&hs),
                Rc::clone(&ps),
                None,
                "3.0.0-os",
                Rc::clone(&clk),
                NativeEspSeed::default(),
                None,
            )
            .await
            .unwrap();
            let _ = native_cowfs_unlink_file(&esp, &["loader"], "oneshot").await;
            let _ = native_cowfs_unlink_file(&esp, &["loader", "entries"], "os-multi.conf").await;
            let transplanted_raw =
                serde_json::to_vec(&abi::boot::default_kernel_descriptor_with_digests(
                    "3.0.0-os",
                    &os_image::digest(b"different-kernel"),
                    &initramfs_img_sha,
                ))
                .unwrap();
            let transplanted_sig = serde_json::to_vec(
                &os_image::sign_dual_v4(
                    os_image::SIGNING_DOMAIN_KERNEL_V4,
                    &transplanted_raw,
                    &seed,
                    &slh_sk,
                )
                .unwrap(),
            )
            .unwrap();
            native_cowfs_write_file(&esp, &[], "vmlinuz-os-wasm", &transplanted_raw, 0o644)
                .await
                .unwrap();
            native_cowfs_write_file(&esp, &[], "vmlinuz-os-wasm.sig", &transplanted_sig, 0o644)
                .await
                .unwrap();
            esp.commit_tx_group().await.unwrap();
            esp.close_clean().await.unwrap();
            drop(esp);

            let transplant_err = match resolve_native_stage1_esp(
                Rc::clone(&hs),
                Rc::clone(&ps),
                &profile,
                Rc::clone(&clk),
                Some(&trust),
                None,
                None,
                Some(binding),
            )
            .await
            {
                Ok(_) => panic!("transplanted kernel descriptor must fail closed"),
                Err(e) => e,
            };
            assert!(
                transplant_err.contains("does not match selected release"),
                "unexpected transplant error: {transplant_err}"
            );

            // Corrupt `.sig` on ESP -> signed Stage 1 boot MUST fail closed.
            let (esp, _) = open_or_create_native_esp(
                Rc::clone(&hs),
                Rc::clone(&ps),
                None,
                "3.0.0-os",
                Rc::clone(&clk),
                NativeEspSeed::default(),
                None,
            )
            .await
            .unwrap();
            native_cowfs_write_file(&esp, &[], "vmlinuz-os-wasm", &kernel_raw, 0o644)
                .await
                .unwrap();
            native_cowfs_write_file(&esp, &[], "vmlinuz-os-wasm.sig", b"{}", 0o644)
                .await
                .unwrap();
            esp.commit_tx_group().await.unwrap();
            esp.close_clean().await.unwrap();
            drop(esp);

            let err = match resolve_native_stage1_esp(
                Rc::clone(&hs),
                Rc::clone(&ps),
                &profile,
                Rc::clone(&clk),
                Some(&trust),
                None,
                None,
                Some(binding),
            )
            .await
            {
                Ok(_) => panic!("corrupt kernel signature must fail closed"),
                Err(e) => e,
            };
            assert!(
                err.contains("verify kernel") && err.contains("EACCES"),
                "unexpected error: {err}"
            );
            let _ = fs::remove_dir_all(&dir);
        })
        .await;
}

#[tokio::test]
async fn native_stage1_esp_upgrades_changed_kernel_and_initramfs_preserving_custom_bls_entry() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let dir = std::env::temp_dir().join(crate::dev_backend::new_uuid_v4());
            fs::create_dir_all(&dir).unwrap();
            let hs = Rc::new(NativeSqliteHeadStore::open(&dir).unwrap());
            let ps = Rc::new(NativePackStore::open(&dir).unwrap());
            let clk: Rc<dyn Fn() -> Timespec> =
                Rc::new(|| Timespec { sec: 1_735_010_000, nsec: 0 });
            let profile = NativeBootProfile::default();

            let seed = [0x61u8; 32];
            let slh_sk = crate::release::test_slh_secret_key(0x61);
            let pk = os_image::mldsa87_public_key_from_seed(&seed);
            let slh_pk = os_image::slh_dsa_public_key_from_secret(&slh_sk).unwrap();
            let mut trust = os_image::Trust::default();
            trust.add_release_key(&pk).unwrap();
            trust.add_release_slh_key(&slh_pk).unwrap();

            let mk_pair = |ver: &str, k_tag: &[u8], i_tag: &[u8]| {
                let k_sha = os_image::digest(k_tag);
                let i_sha = os_image::digest(i_tag);
                let k_raw = serde_json::to_vec(&abi::boot::default_kernel_descriptor_with_digests(
                    ver, &k_sha, &i_sha,
                ))
                .unwrap();
                let k_sig = serde_json::to_vec(
                    &os_image::sign_dual_v4(
                        os_image::SIGNING_DOMAIN_KERNEL_V4,
                        &k_raw,
                        &seed,
                        &slh_sk,
                    )
                    .unwrap(),
                )
                .unwrap();
                let i_raw = serde_json::to_vec(
                    &abi::boot::default_initramfs_descriptor_with_digest(ver, &i_sha),
                )
                .unwrap();
                let i_sig = serde_json::to_vec(
                    &os_image::sign_dual_v4(
                        os_image::SIGNING_DOMAIN_KERNEL_V4,
                        &i_raw,
                        &seed,
                        &slh_sk,
                    )
                    .unwrap(),
                )
                .unwrap();
                let k_desc_sha = os_image::digest(&k_raw);
                let i_desc_sha = os_image::digest(&i_raw);
                (k_sha, i_sha, k_raw, k_sig, i_raw, i_sig, k_desc_sha, i_desc_sha)
            };

            let (k_sha_a, i_sha_a, k_raw_a, k_sig_a, i_raw_a, i_sig_a, kd_a, id_a) =
                mk_pair("3.0.0-a", b"native-kernel-a", b"native-initramfs-a");
            let (k_sha_b, i_sha_b, k_raw_b, k_sig_b, i_raw_b, i_sig_b, kd_b, id_b) =
                mk_pair("3.0.0-b", b"native-kernel-b", b"native-initramfs-b");
            assert_ne!(k_raw_a, k_raw_b);
            assert_ne!(i_raw_a, i_raw_b);

            let bind_a = NativeEspReleaseBinding {
                kernel_descriptor_sha384: &kd_a,
                client_kernel_sha384: &k_sha_a,
                initramfs_sha384: &i_sha_a,
                initramfs_descriptor_sha384: Some(&id_a),
                root_template_sha384: None,
                release_seq: None,
                release_id: None,
                bundle_dir: None,
            };
            let bind_b = NativeEspReleaseBinding {
                kernel_descriptor_sha384: &kd_b,
                client_kernel_sha384: &k_sha_b,
                initramfs_sha384: &i_sha_b,
                initramfs_descriptor_sha384: Some(&id_b),
                root_template_sha384: None,
                release_seq: None,
                release_id: None,
                bundle_dir: None,
            };

            // 1. Boot Release A -> seeds fresh ESP; add custom user BLS entry & custom kernel file.
            let (esp_a, ro_a, _, _) = resolve_native_stage1_esp(
                Rc::clone(&hs),
                Rc::clone(&ps),
                &profile,
                Rc::clone(&clk),
                Some(&trust),
                Some((&k_raw_a, &k_sig_a)),
                Some((&i_raw_a, &i_sig_a)),
                Some(bind_a),
            )
            .await
            .expect("Release A boots cleanly");
            assert!(!ro_a);
            let custom_bls = "title User Native Entry\nlinux /vmlinuz-user\ninitrd /initramfs-user.img\noptions root=cowfs:UUID=auto rw\n";
            native_cowfs_write_file(
                &esp_a,
                &["loader", "entries"],
                "os-user-native.conf",
                custom_bls.as_bytes(),
                0o644,
            )
            .await
            .unwrap();
            native_cowfs_write_file(&esp_a, &[], "vmlinuz-user", b"custom-user-kernel", 0o644)
                .await
                .unwrap();
            esp_a.commit_tx_group().await.unwrap();

            // 2. While `esp_a` holds the exclusive lock, Release B sees RO ESP -> MUST NOT write
            //    and verification MUST fail closed on Release A's stale files!
            let ro_b_err = match resolve_native_stage1_esp(
                Rc::clone(&hs),
                Rc::clone(&ps),
                &profile,
                Rc::clone(&clk),
                Some(&trust),
                Some((&k_raw_b, &k_sig_b)),
                Some((&i_raw_b, &i_sig_b)),
                Some(bind_b),
            )
            .await
            {
                Ok(_) => panic!("RO ESP with mismatched Release A artifacts must fail closed"),
                Err(e) => e,
            };
            assert!(
                ro_b_err.contains("does not match selected release"),
                "unexpected RO upgrade mismatch error: {ro_b_err}"
            );
            esp_a.close_clean().await.unwrap();
            drop(esp_a);

            // 3. Release lock -> Release B (DIFFERENT kernel + initramfs) boots cleanly against
            //    Release A's existing ESP, atomically updating the 4 default OS files while
            //    preserving the user's custom BLS entry and custom kernel file!
            let (esp_b, ro_b, active_b, _) = resolve_native_stage1_esp(
                Rc::clone(&hs),
                Rc::clone(&ps),
                &profile,
                Rc::clone(&clk),
                Some(&trust),
                Some((&k_raw_b, &k_sig_b)),
                Some((&i_raw_b, &i_sig_b)),
                Some(bind_b),
            )
            .await
            .expect("Release B upgrades existing ESP cleanly");
            assert!(!ro_b);
            assert_eq!(active_b.kernel.as_ref().unwrap().sha384, k_sha_b);
            assert_eq!(
                native_cowfs_read_file(&esp_b, &["vmlinuz-os-wasm"]).await.unwrap(),
                k_raw_b
            );
            assert_eq!(
                native_cowfs_read_file(&esp_b, &["vmlinuz-os-wasm.sig"])
                    .await
                    .unwrap(),
                k_sig_b
            );
            assert_eq!(
                native_cowfs_read_file(&esp_b, &["initramfs-os.img"])
                    .await
                    .unwrap(),
                i_raw_b
            );
            assert_eq!(
                native_cowfs_read_file(&esp_b, &["initramfs-os.img.sig"])
                    .await
                    .unwrap(),
                i_sig_b
            );
            assert_eq!(
                native_cowfs_read_file(&esp_b, &["loader", "entries", "os-user-native.conf"])
                    .await
                    .unwrap(),
                custom_bls.as_bytes()
            );
            assert_eq!(
                native_cowfs_read_file(&esp_b, &["vmlinuz-user"]).await.unwrap(),
                b"custom-user-kernel"
            );
            esp_b.close_clean().await.unwrap();
            let _ = fs::remove_dir_all(&dir);
        })
        .await;
}

#[tokio::test]
async fn native_boot_profile_rejects_non_ascii_generation_without_panicking() {
    let dir = std::env::temp_dir().join(crate::dev_backend::new_uuid_v4());
    fs::create_dir_all(&dir).unwrap();

    // Non-ASCII multi-byte UTF-8 generation where byte offset 12 is NOT a char boundary!
    for bad_gen in [
        "ééééééééééééé",
        "🚀🚀🚀🚀🚀🚀🚀🚀🚀🚀🚀🚀",
        "0123456789aé",
        &"A".repeat(96),
        &"a".repeat(64),
        "",
    ] {
        let bad_profile = NativeBootProfile {
            generation: Some(bad_gen.to_string()),
            ..NativeBootProfile::default()
        };
        persist_boot_profile(&dir, &bad_profile).unwrap();
        let err = load_boot_profile(&dir, NativeBootProfile::default(), None).unwrap_err();
        assert!(
            err.contains("96-character lowercase hex"),
            "expected strict generation error for {bad_gen:?}, got: {err}"
        );

        let local = tokio::task::LocalSet::new();
        local
            .run_until(async {
                let hs = Rc::new(NativeSqliteHeadStore::open(&dir).unwrap());
                let ps = Rc::new(NativePackStore::open(&dir).unwrap());
                let clk: Rc<dyn Fn() -> Timespec> = Rc::new(|| Timespec {
                    sec: 1_735_011_000,
                    nsec: 0,
                });
                let err = match resolve_native_stage1_esp(
                    hs,
                    ps,
                    &bad_profile,
                    clk,
                    None,
                    None,
                    None,
                    None,
                )
                .await
                {
                    Ok(_) => panic!("malformed generation {bad_gen:?} must not boot"),
                    Err(e) => e,
                };
                assert!(err.contains("96-character lowercase hex"));
            })
            .await;
    }

    // Valid 96-lowercase-hex generation loads cleanly.
    let valid_gen = os_image::digest(b"valid-native-generation");
    let good_profile = NativeBootProfile {
        generation: Some(valid_gen.clone()),
        ..NativeBootProfile::default()
    };
    persist_boot_profile(&dir, &good_profile).unwrap();
    let loaded = load_boot_profile(&dir, NativeBootProfile::default(), None).unwrap();
    assert_eq!(loaded.generation.as_deref(), Some(valid_gen.as_str()));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn native_cgroup_bridge_reports_subtree_control_separately_from_controllers() {
    let proc_table = Rc::new(RefCell::new(LocalProcessTable::new(
        InstanceIdentity {
            instance: "native-cg-test".to_string(),
            host: HOST_LABEL.to_string(),
        },
        1_700_000_000,
    )));
    let bridge = NativeCgroupBridge {
        proc_table,
        sig_ctrls: Rc::new(RefCell::new(HashMap::new())),
        cgroup_rt: NativeCgroupRuntime::new(),
        wake: WakeBus::new(),
    };
    let root_cred = Cred::root();
    bridge
        .create_cgroup(&root_cred, "/user/native-grp")
        .unwrap();

    let info = bridge.stat_cgroup("/user/native-grp").unwrap();
    assert_eq!(info.controllers, "cpu io memory pids devices");
    assert_eq!(bridge.subtree_control("/user/native-grp").unwrap(), "");

    bridge
        .set_control(
            &root_cred,
            "/user/native-grp",
            "cgroup.subtree_control",
            "+cpu +pids",
        )
        .unwrap();
    assert_eq!(
        bridge.subtree_control("/user/native-grp").unwrap(),
        "cpu pids"
    );
    assert_eq!(
        bridge.stat_cgroup("/user/native-grp").unwrap().controllers,
        "cpu io memory pids devices"
    );
}

#[test]
fn native_cgroup_bridge_applies_freeze_and_kill_effects_without_dropping() {
    let proc_table = Rc::new(RefCell::new(LocalProcessTable::new(
        InstanceIdentity {
            instance: "native-cg-effects".to_string(),
            host: HOST_LABEL.to_string(),
        },
        1_700_000_000,
    )));
    proc_table
        .borrow_mut()
        .boot_init(HOST_LABEL, 1_700_000_000)
        .unwrap();
    let root_cred = Cred::root();
    proc_table
        .borrow_mut()
        .cgroup_create(&root_cred.identity, None, "/user/eff-grp", None, None)
        .unwrap();
    let mut spec = SpawnSpec::new(
        "/usr/bin/app",
        LocalCred::local_only(Identity::root(), 0o022),
        HOST_LABEL,
    );
    spec.cgroup = Some("/user/eff-grp".into());
    let child_pid = proc_table
        .borrow_mut()
        .spawn(spec, 1_700_000_001)
        .unwrap()
        .pid;

    let ctrl = SignalControl::new();
    let cgroup_rt = NativeCgroupRuntime::new();
    ctrl.bind_cgroup_runtime(Arc::clone(&cgroup_rt));
    cgroup_rt.sync_from_table(&proc_table.borrow());
    let sig_ctrls = Rc::new(RefCell::new(HashMap::from([(
        child_pid,
        Arc::clone(&ctrl),
    )])));
    let wake = WakeBus::new();

    let bridge = NativeCgroupBridge {
        proc_table: Rc::clone(&proc_table),
        sig_ctrls,
        cgroup_rt,
        wake,
    };

    // Freeze via CgroupFs bridge MUST deliver freeze transition to SignalControl.
    bridge
        .set_control(&root_cred, "/user/eff-grp", "cgroup.freeze", "1")
        .unwrap();
    assert!(ctrl.is_freeze_requested());
    assert!(ctrl.freeze_gen() >= 1);

    // Thaw MUST clear freeze request on SignalControl.
    bridge
        .set_control(&root_cred, "/user/eff-grp", "cgroup.freeze", "0")
        .unwrap();
    assert!(!ctrl.is_freeze_requested());

    // `cgroup.kill` via CgroupFs bridge MUST deliver SIGKILL without dropping!
    bridge
        .set_control(&root_cred, "/user/eff-grp", "cgroup.kill", "1")
        .unwrap();
    assert_eq!(ctrl.killed_signal(), Some(abi::SIGKILL));
}

#[test]
fn r3_h11_native_uki_cowtree_root_pin_enforces_exact_head() {
    let head_a = "1a".repeat(48);
    let head_b = "2b".repeat(48);
    let tpl = "3c".repeat(48);
    let dig_a = cowtree::Digest::from_hex(&head_a).unwrap();
    let dig_b = cowtree::Digest::from_hex(&head_b).unwrap();

    let resolved = resolve_native_uki_cowtree_root_pin(
        Some(&head_a),
        Some(abi::boot::EXPECTED_ROOT_KIND_COWFS_ROOT),
        Some(&tpl),
    )
    .unwrap();
    assert_eq!(resolved, Some(dig_a));
    assert_eq!(
        resolve_native_uki_cowtree_root_pin(
            Some(&tpl),
            Some(abi::boot::EXPECTED_ROOT_KIND_ROOT_TEMPLATE),
            Some(&tpl),
        )
        .unwrap(),
        None
    );
    assert!(
        resolve_native_uki_cowtree_root_pin(
            Some(&"00".repeat(48)),
            Some(abi::boot::EXPECTED_ROOT_KIND_COWFS_ROOT),
            Some(&tpl),
        )
        .is_err()
    );
    assert_eq!(verify_native_cowfs_root_pin(&dig_a, Some(dig_a)), Ok(()));
    assert_eq!(verify_native_cowfs_root_pin(&dig_b, None), Ok(()));
    assert_eq!(
        verify_native_cowfs_root_pin(&dig_b, Some(dig_a)),
        Err(Errno::EACCES)
    );
}

#[test]
fn r4_h15_native_esp_upgrade_refreshes_stock_bls_without_overwriting_custom() {
    let tpl = "44".repeat(48);
    let rec_cmd = NATIVE_STOCK_RECOVERY_DEFAULT_CMDLINE;
    let rec_uki = abi::boot::default_uki_descriptor(
        "3.0.1-os",
        &"11".repeat(48),
        &"22".repeat(48),
        Some(rec_cmd),
        Some(&tpl),
    );
    let rec_raw = serde_json::to_vec(&rec_uki).unwrap();

    // An explicit `rw` entry conflicts with the recovery UKI's `ro` root mode.
    let stock_default = abi::boot::default_local_bls_entry(None, "3.0.0-os");
    let mut explicit_rw = stock_default.clone();
    explicit_rw.options = vec!["root=cowfs:UUID=auto rw".into()];
    assert!(
        abi::boot::check_uki_requested_root_conflict(&explicit_rw, &rec_uki, None, false).is_err()
    );

    // Unmodified stock entry upgrades cleanly to recovery UKI `ro` entry.
    let upgraded_raw = stock_native_default_bls_refresh_for_upgrade(
        abi::boot::format_bls_entry(&stock_default).as_bytes(),
        None,
        None,
        "3.0.1-os",
        &rec_raw,
    )
    .expect("stock BLS entry must refresh on authenticated recovery UKI upgrade");
    let upgraded = abi::boot::parse_bls_entry(
        abi::boot::BOOT_DEFAULT_ENTRY_ID,
        std::str::from_utf8(&upgraded_raw).unwrap(),
    )
    .unwrap();
    assert_eq!(upgraded.title, "OS Recovery (CowFS)");
    assert_eq!(upgraded.options, vec![rec_cmd.to_string()]);
    assert!(abi::boot::check_uki_requested_root_conflict(&upgraded, &rec_uki, None, false).is_ok());

    // User-customized title/kernel/initrd/options are NEVER overwritten.
    for mutate in [
        (|e: &mut abi::boot::BlsEntry| e.title = "Custom Title".into()) as fn(&mut _),
        |e| e.linux = "/vmlinuz-custom".into(),
        |e| e.initrd = vec!["/initrd-custom.img".into()],
        |e| e.options = vec!["root=cowfs:UUID=auto ro quiet".into()],
    ] {
        let mut custom = stock_default.clone();
        mutate(&mut custom);
        assert!(
            stock_native_default_bls_refresh_for_upgrade(
                abi::boot::format_bls_entry(&custom).as_bytes(),
                None,
                None,
                "3.0.1-os",
                &rec_raw,
            )
            .is_none()
        );
    }

    // Recovery UKI -> standard generic kernel refreshes stock recovery entry back to stock `ro`.
    let generic = abi::boot::default_kernel_descriptor("3.0.2-os");
    let generic_raw = serde_json::to_vec(&generic).unwrap();
    let back_raw = stock_native_default_bls_refresh_for_upgrade(
        &upgraded_raw,
        Some(&rec_raw),
        None,
        "3.0.2-os",
        &generic_raw,
    )
    .expect("stock recovery BLS entry must refresh back to stock default for standard kernel");
    let back = abi::boot::parse_bls_entry(
        abi::boot::BOOT_DEFAULT_ENTRY_ID,
        std::str::from_utf8(&back_raw).unwrap(),
    )
    .unwrap();
    assert_eq!(back.title, "OS Local (CowFS)");
    assert!(back.options[0].contains(" ro "));
    assert!(!back.options[0].contains("os.recovery=1"));
}

#[test]
fn r4_h17_native_root_pin_bound_strictly_to_sysroot_acquisition() {
    let pin = cowtree::Digest::from_hex(&"aa".repeat(48)).unwrap();
    let other = cowtree::Digest::from_hex(&"bb".repeat(48)).unwrap();
    let ctx = NativeSysrootPinContext::default();
    ctx.set_expected_pin(Some(pin));

    // Target path helper handles absolute, relative, trailing slash, and `..`.
    assert!(is_stage1_sysroot_mount_target("/", "/sysroot"));
    assert!(is_stage1_sysroot_mount_target("/", "/sysroot/"));
    assert!(is_stage1_sysroot_mount_target("/", "sysroot"));
    assert!(is_stage1_sysroot_mount_target("/tmp", "../sysroot"));
    assert!(!is_stage1_sysroot_mount_target("/", "/sysroot/boot"));
    assert!(!is_stage1_sysroot_mount_target("/", "/mnt/other"));

    // Case 3b: Preopened ESP mounted at `/sysroot/boot` (`acquiring = false`) is NOT checked.
    {
        let _g = ctx.begin_acquire(false);
        assert_eq!(
            ctx.verify_if_acquiring(abi::boot::ESP_VOLUME_ID, None, "@", &other),
            Ok(())
        );
    }
    assert!(ctx.verified_root().is_none());

    // Case 3b: Preopened ESP selected as `/sysroot` (`acquiring = true`) MUST enforce pin.
    {
        let _g = ctx.begin_acquire(true);
        assert_eq!(
            ctx.verify_if_acquiring(abi::boot::ESP_VOLUME_ID, None, "@", &other),
            Err(Errno::EACCES)
        );
    }
    assert!(ctx.verified_root().is_none());

    // R5-H12: Pinned `commit_acquire` with `pending_verified == None` MUST fail closed (EACCES).
    {
        let _g = ctx.begin_acquire(true);
        assert_eq!(ctx.commit_acquire(vfs::MountId(7)), Err(Errno::EACCES));
    }
    assert!(ctx.verified_root().is_none());
    assert_eq!(
        ctx.verify_switch_root_mount_id(vfs::MountId(7)),
        Err(Errno::EACCES)
    );

    // Uncommitted `/sysroot` verify (e.g. attach failed after mounter returned) does NOT persist.
    {
        let _g = ctx.begin_acquire(true);
        assert_eq!(
            ctx.verify_if_acquiring(abi::boot::ESP_VOLUME_ID, None, "@", &pin),
            Ok(())
        );
    }
    assert!(ctx.verified_root().is_none());

    // Case 2: Snapshot root mounted at `/sysroot` verifies pin and records snapshot + MountId.
    {
        let _g = ctx.begin_acquire(true);
        assert_eq!(
            ctx.verify_if_acquiring("vol-1", Some("snap-1"), "@", &pin),
            Ok(())
        );
        assert_eq!(ctx.commit_acquire(vfs::MountId(11)), Ok(()));
    }
    assert_eq!(
        ctx.verified_root(),
        Some(NativeVerifiedRoot {
            volume_id: "vol-1".into(),
            snapshot: Some("snap-1".into()),
            subvol: "@".into(),
            root_digest: pin,
            mount_id: vfs::MountId(11),
        })
    );
    // R5-H12: `switch_root` MUST accept ONLY the exact verified `MountId`.
    assert_eq!(ctx.verify_switch_root_mount_id(vfs::MountId(11)), Ok(()));
    assert_eq!(
        ctx.verify_switch_root_mount_id(vfs::MountId(12)),
        Err(Errno::EACCES)
    );

    // R5-H12: Reused non-`@` subvolume (Case 3) verifies pin and records its subvolume + MountId.
    {
        let _g = ctx.begin_acquire(true);
        assert_eq!(
            ctx.verify_if_acquiring("vol-1", None, "@app", &other),
            Err(Errno::EACCES)
        );
        assert_eq!(ctx.commit_acquire(vfs::MountId(13)), Err(Errno::EACCES));
    }
    {
        let _g = ctx.begin_acquire(true);
        assert_eq!(ctx.verify_if_acquiring("vol-1", None, "@app", &pin), Ok(()));
        assert_eq!(ctx.commit_acquire(vfs::MountId(14)), Ok(()));
    }
    assert_eq!(
        ctx.verified_root(),
        Some(NativeVerifiedRoot {
            volume_id: "vol-1".into(),
            snapshot: None,
            subvol: "@app".into(),
            root_digest: pin,
            mount_id: vfs::MountId(14),
        })
    );
    assert_eq!(ctx.verify_switch_root_mount_id(vfs::MountId(14)), Ok(()));
    assert_eq!(
        ctx.verify_switch_root_mount_id(vfs::MountId(11)),
        Err(Errno::EACCES)
    );

    // Later independent non-root CowFS mount is NOT spuriously checked against boot-root digest.
    {
        let _g = ctx.begin_acquire(false);
        assert_eq!(ctx.verify_if_acquiring("vol-2", None, "@", &other), Ok(()));
    }

    // Unpinned context allows empty pending commit and any switch_root mount ID.
    let unpinned = NativeSysrootPinContext::default();
    {
        let _g = unpinned.begin_acquire(true);
        assert_eq!(unpinned.commit_acquire(vfs::MountId(20)), Ok(()));
    }
    assert_eq!(
        unpinned.verify_switch_root_mount_id(vfs::MountId(99)),
        Ok(())
    );
}

#[tokio::test]
async fn r6_b1_and_r6_h8_kernel_cmd_mount_enforces_pin_pre_move_and_subvol_hygiene() {
    let dir = std::env::temp_dir().join(format!("r6-b1-{}", crate::dev_backend::new_uuid_v4()));
    fs::create_dir(&dir).unwrap();
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let hs = Rc::new(NativeSqliteHeadStore::open(&dir).unwrap());
            let ps = Rc::new(NativePackStore::open(&dir).unwrap());
            let now = Timespec {
                sec: 1_735_011_000,
                nsec: 0,
            };
            let clk: Rc<dyn Fn() -> Timespec> = Rc::new(move || now);
            let rcred = Cred::root();
            let mut wo = abi::fs::OpenOptions::new();
            wo.write(true);
            let mut ro = abi::fs::OpenOptions::new();
            ro.read(true);

            // Prepare a real CowFS root volume (`vol-good`) with `@` and `@app` subvolumes.
            let good_vol = VolumeId("vol-good".into());
            CowFs::format_volume(&*hs, &*ps, good_vol.clone(), 0, 0, 0o755, now)
                .await
                .unwrap();
            let good_rw = Rc::new(
                CowFs::open(
                    Rc::clone(&hs),
                    Rc::clone(&ps),
                    good_vol.clone(),
                    CowFsOpenMode::ReadWrite(cowtree::WriterMode::Exclusive),
                    CowFsConfig::local_native(Rc::clone(&clk)),
                )
                .await
                .unwrap(),
            );
            good_rw.create_subvol("@app", 0o755).await.unwrap();
            let root_h = good_rw.root();
            good_rw
                .mkdir(&rcred, &root_h, "carrier", 0o755)
                .await
                .unwrap();
            let app_view = good_rw.open_subvol_view("@app").unwrap();
            let app_root = app_view.root();
            let (_, aoh) = app_view
                .create(&rcred, &app_root, "tag", 0o644, &wo)
                .await
                .unwrap();
            app_view
                .write_at(&aoh, b"subvol-app", abi::fs::WriteAt::Offset(0))
                .await
                .unwrap();
            app_view.release(&aoh).await.unwrap();
            let good_head = good_rw.commit_tx_group().await.unwrap();

            // R6-H8 Case 3: dirty uncommitted overlay on an already-open RW `CowFs` is detected
            // by `cowfs_has_dirty_overlay_seam` before verifying `current_head().root`!
            assert!(!cowfs_has_dirty_overlay_seam(&good_rw));
            let (_, doh) = app_view
                .create(&rcred, &app_root, "dirty", 0o644, &wo)
                .await
                .unwrap();
            app_view
                .write_at(&doh, b"uncommitted", abi::fs::WriteAt::Offset(0))
                .await
                .unwrap();
            app_view.release(&doh).await.unwrap();
            assert!(
                cowfs_has_dirty_overlay_seam(&good_rw),
                "R6-H8: uncommitted overlay write must be rejected during pinned acquisition"
            );
            let committed_head = good_rw.commit_tx_group().await.unwrap();
            assert!(!cowfs_has_dirty_overlay_seam(&good_rw));
            assert_ne!(committed_head.root, good_head.root);
            drop(app_view);
            good_rw.close_clean().await.unwrap();

            // R6-H8 Case 3b: Preopened ESP reuse verifies requested subvol exists and serves
            // the requested subvol (`@alt`), never silently falling back to `esp_fs.root()`.
            let esp_vol = VolumeId(abi::boot::ESP_VOLUME_ID.into());
            CowFs::format_volume(&*hs, &*ps, esp_vol.clone(), 0, 0, 0o755, now)
                .await
                .unwrap();
            let esp_fs = Rc::new(
                CowFs::open(
                    Rc::clone(&hs),
                    Rc::clone(&ps),
                    esp_vol.clone(),
                    CowFsOpenMode::ReadWrite(cowtree::WriterMode::Exclusive),
                    CowFsConfig::local_native(Rc::clone(&clk)),
                )
                .await
                .unwrap(),
            );
            esp_fs.create_subvol("@alt", 0o755).await.unwrap();
            let alt_view = esp_fs.open_subvol_view("@alt").unwrap();
            let alt_root = alt_view.root();
            let (_, eoh) = alt_view
                .create(&rcred, &alt_root, "which", 0o644, &wo)
                .await
                .unwrap();
            alt_view
                .write_at(&eoh, b"from-alt", abi::fs::WriteAt::Offset(0))
                .await
                .unwrap();
            alt_view.release(&eoh).await.unwrap();
            let eroot = esp_fs.root();
            let (_, roh) = esp_fs
                .create(&rcred, &eroot, "which", 0o644, &wo)
                .await
                .unwrap();
            esp_fs
                .write_at(&roh, b"from-primary", abi::fs::WriteAt::Offset(0))
                .await
                .unwrap();
            esp_fs.release(&roh).await.unwrap();
            esp_fs.commit_tx_group().await.unwrap();
            assert!(!esp_fs.has_subvol("@missing"));
            let alt_ent = alt_view.lookup(&rcred, &alt_root, "which").await.unwrap();
            let alt_oh = alt_view.open(&rcred, &alt_ent.handle, &ro).await.unwrap();
            let mut alt_buf = [0u8; 32];
            let alt_n = alt_view.read_at(&alt_oh, &mut alt_buf, 0).await.unwrap();
            assert_eq!(&alt_buf[..alt_n], b"from-alt");
            alt_view.release(&alt_oh).await.unwrap();
            drop(alt_view);

            // Build a Stage 1 `KernelActor` with a signed head pin and exercise `KernelCmd::Mount`
            // (the exact `wasi_host.rs` `host_mount` dispatch path used by `early_init.wasm`).
            let initramfs = Rc::new(MemFs::new(
                FsId("tmpfs:r6-b1-stage1".into()),
                1,
                0,
                0,
                0o755,
                Box::new(|| (0, 0)),
            ));
            let sysroot_pin_ctx = NativeSysrootPinContext::default();
            sysroot_pin_ctx.set_expected_pin(Some(committed_head.root));
            let pin_m = sysroot_pin_ctx.clone();
            let hs_m = Rc::clone(&hs);
            let ps_m = Rc::clone(&ps);
            let clk_m = Rc::clone(&clk);
            let esp_m = Rc::clone(&esp_fs);
            let factory = vfs::DefaultFilesystemFactory::new(Rc::new(|| (0, 0)));
            factory.register_async_system_mounter(
                FsType::Cowfs,
                move |_cred, source, _flags, data| {
                    let pin_m = pin_m.clone();
                    let hs_m = Rc::clone(&hs_m);
                    let ps_m = Rc::clone(&ps_m);
                    let clk_m = Rc::clone(&clk_m);
                    let esp_m = Rc::clone(&esp_m);
                    Box::pin(async move {
                        let subvol = data
                            .as_deref()
                            .and_then(|d| d.strip_prefix("subvol="))
                            .unwrap_or("@");
                        if source == "volume:bad-head" {
                            let wrong_digest = cowtree::Digest::from_slice(&[0xee; 48]).unwrap();
                            pin_m.verify_if_acquiring("bad-head", None, subvol, &wrong_digest)?;
                        }
                        if source.strip_prefix("volume:") == Some(abi::boot::ESP_VOLUME_ID) {
                            if !esp_m.has_subvol(subvol) {
                                return Err(Errno::ENOENT);
                            }
                            if pin_m.is_acquiring_sysroot()
                                && pin_m.has_expected_pin()
                                && cowfs_has_dirty_overlay_seam(&esp_m)
                            {
                                return Err(Errno::EBUSY);
                            }
                            pin_m.verify_if_acquiring(
                                abi::boot::ESP_VOLUME_ID,
                                None,
                                subvol,
                                &esp_m.current_head().root,
                            )?;
                            let view = esp_m.open_subvol_view(subvol)?;
                            let root = view.root();
                            let dev =
                                Rc::new(cowfs_volume_device_for_subvol(Rc::clone(&esp_m), subvol));
                            return Ok(MountedFs {
                                backing: Rc::new(
                                    MountBacking::new(view, FsType::Cowfs)
                                        .with_ceilings(true, false)
                                        .with_volume_device(dev),
                                ),
                                root,
                                root_in_fs: "/".into(),
                            });
                        }
                        let vid = VolumeId(
                            source
                                .strip_prefix("volume:")
                                .unwrap_or(&source)
                                .to_string(),
                        );
                        let fs = Rc::new(
                            CowFs::open(
                                hs_m,
                                ps_m,
                                vid,
                                CowFsOpenMode::ReadOnly,
                                CowFsConfig::local_native(clk_m).with_subvol(subvol),
                            )
                            .await?,
                        );
                        if let Err(e) = pin_m.verify_if_acquiring(
                            &fs.volume_id().0,
                            None,
                            subvol,
                            &fs.current_head().root,
                        ) {
                            let _ = fs.close_clean().await;
                            return Err(e);
                        }
                        let root = fs.root();
                        let dev = Rc::new(CowFsVolumeDevice::from_mounted(Rc::clone(&fs)));
                        Ok(MountedFs {
                            backing: Rc::new(
                                MountBacking::new(fs as Rc<dyn Filesystem>, FsType::Cowfs)
                                    .with_ceilings(true, false)
                                    .with_volume_device(dev),
                            ),
                            root,
                            root_in_fs: "/".into(),
                        })
                    })
                },
            );
            let vfs = Vfs::boot(
                "r6-b1-test",
                Rc::new(MountBacking::new(initramfs, FsType::TmpFs)),
                "tmpfs",
                Rc::new(factory),
            )
            .await
            .unwrap();
            let sys_ns = vfs.system_namespace();
            let initial_root_id = sys_ns.borrow().root_mount_id();
            for p in ["/sysroot", "/decoy", "/carrier"] {
                vfs.mkdirat(1, StartAnchor::Root, p, 0o755).await.unwrap();
            }
            for (name, p) in [("decoy", "/decoy"), ("carrier", "/carrier")] {
                let mfs = Rc::new(MemFs::new(
                    FsId(format!("tmpfs:{name}")),
                    2,
                    0,
                    0,
                    0o755,
                    Box::new(|| (0, 0)),
                ));
                vfs.mount_on_namespace(
                    &sys_ns,
                    &rcred,
                    Rc::new(MountBacking::new(mfs, FsType::TmpFs)),
                    None,
                    "tmpfs",
                    p,
                    MountFlags::default(),
                    0,
                    None,
                )
                .await
                .unwrap();
            }

            let wake = WakeBus::new();
            let (cmd_tx, _cmd_rx) = mpsc::unbounded_channel::<KernelCmd>();
            let hook_tx = cmd_tx.clone();
            let hangup_tx = cmd_tx.clone();
            let ptys = PtyTable::new(
                Arc::new(move |pgrp, signal| {
                    let _ = hook_tx.send(KernelCmd::KillPgrp { pgrp, signal });
                }),
                Arc::new(move |number, pgrp, sid| {
                    let _ = hangup_tx.send(KernelCmd::PtyHangup { number, pgrp, sid });
                }),
            );
            let loop_reg = LoopRegistry::new();
            let gui_caller = Rc::new(Cell::new(None));
            let headless_gui = Rc::new(HeadlessHostAdapter::default());
            let gui_reg = GuiDeviceRegistry::new(
                Rc::clone(&headless_gui) as Rc<dyn os_gui_proto::GuiHostSink>,
                Rc::clone(&gui_caller),
            );
            let (overlay, tun_sink) =
                NativeOverlayRuntime::new(NativeOverlayConfig::default(), Arc::clone(&wake));
            let tun_reg = Rc::new(TunRegistry::with_policy(
                tun_sink,
                Rc::clone(&gui_caller),
                TunPolicy {
                    allow_root_open: false,
                },
            ));
            let dev_backend = crate::dev_backend::build_native_dev_backend(
                loop_reg.clone(),
                gui_reg,
                Rc::clone(&tun_reg),
            );
            let dev_fs = Rc::new(DevTmpFs::new(
                FsId("devtmpfs:r6-b1".into()),
                3,
                Box::new(|| (0, 0)),
                dev_backend,
            ));
            let gui_reg = Rc::clone(&dev_fs.backend().inner().registry);
            let tun_reg = Rc::clone(&dev_fs.backend().registry);
            let proc_table = Rc::new(RefCell::new(LocalProcessTable::new(
                InstanceIdentity {
                    instance: "r6-b1-test".into(),
                    host: "local".into(),
                },
                1,
            )));
            proc_table.borrow_mut().boot_init("local", 1).unwrap();
            let mut actor = KernelActor {
                instance_id: "r6-b1-test".into(),
                state_dir: dir.clone(),
                release: None,
                boot_profile: NativeBootProfile::default(),
                vfs: vfs.clone(),
                proc_table,
                accounts: LocalAccountStore::new(),
                head_store: Rc::clone(&hs),
                pack_store: Rc::clone(&ps),
                cowfs_mounts: Rc::new(RefCell::new(Vec::new())),
                raw_cowfs_mounts: Rc::new(RefCell::new(Vec::new())),
                dm_cowfs_mounts: Rc::new(RefCell::new(Vec::new())),
                detached_dm_cowfs_to_close: Rc::new(RefCell::new(Vec::new())),
                #[cfg(test)]
                fail_detached_dm_close_clean: Cell::new(None),
                root_cowfs: Rc::new(RefCell::new(None)),
                root_block_fs: Rc::new(RefCell::new(None)),
                esp_volume: Rc::new(RefCell::new(None)),
                root_volume_uuid: Rc::new(RefCell::new(None)),
                sysroot_pin_ctx: sysroot_pin_ctx.clone(),
                ext: crate::ext_ctl::NativeExtController::default(),
                homed: crate::homed_ctl::NativeHomedController::default(),
                boot_ctl: crate::boot_ctl::NativeBootCtlController::new(dir.clone()),
                tpm_ctl: crate::tpm_ctl::NativeTpmCtlController::software_only(dir.clone()),
                homed_sudo_timestamps: HashMap::new(),
                stage2_amutable_applied: false,
                boot_volatile_mode: false,
                stage1_extra_fs: None,
                dev_fs,
                dev_pts: Rc::new(DevPtsFs::new(
                    FsId("devpts:r6-b1".into()),
                    4,
                    Box::new(|| (0, 0)),
                    DefaultDeviceBackend,
                )),
                vblk: Rc::new(VblkRegistry::new()),
                loop_reg,
                gui_reg,
                gui_caller,
                _headless_gui: headless_gui,
                gui_state: crate::gui_host::NativeGuiState::default(),
                tun_reg,
                overlay,
                socks: UnixSocketTable::new(),
                mount_host: MountHostServer::new(),
                kubelet_host: crate::kubelet::KubeletHostServer::new(),
                netd_host: crate::netd::NetdHostServer::default(),
                export_bridge: NativeExportBridge::default(),
                exportd_pids: HashSet::new(),
                exportd_sha384: None,
                init_pids: HashSet::new(),
                init_sha384: None,
                kubelet_pids: HashSet::new(),
                kubelet_sha384: None,
                netd_pids: HashSet::new(),
                netd_sha384: None,
                trusted_gui_digests: HashMap::new(),
                verified_gui_images: HashMap::new(),
                gui_unit_images: HashMap::new(),
                sig_ctrls: Rc::new(RefCell::new(HashMap::new())),
                cgroup_rt: NativeCgroupRuntime::new(),
                io_pace: Rc::new(NativeIoPaceControl::default()),
                rights_side_table: HashMap::new(),
                next_rights_handle: 1,
                wake,
                ptys,
                clock: Rc::clone(&clk),
                concurrency: crate::io_uring_actor::NativeConcurrencyRuntime::new(),
                closed: false,
            };

            async fn send_mount(
                actor: &mut KernelActor,
                src: &str,
                tgt: &str,
                fstype: Option<&str>,
                flags: u64,
                data: Option<&str>,
            ) -> vfs::Result<()> {
                let (reply, rx) = tokio::sync::oneshot::channel();
                let cmd = KernelCmd::Mount {
                    pid: 1,
                    source: Some(src.to_string()),
                    target: tgt.to_string(),
                    fstype: fstype.map(str::to_string),
                    flags,
                    data: data.map(str::to_string),
                    reply,
                };
                actor.handle_cmd(cmd).await;
                rx.await.unwrap()
            }

            // 1. Mismatching CowFS head via `KernelCmd::Mount` (`host_mount`) MUST fail closed!
            let bad_res = send_mount(
                &mut actor,
                "volume:bad-head",
                "/sysroot",
                Some("cowfs"),
                mount_flags::MS_RDONLY,
                None,
            )
            .await;
            assert_eq!(bad_res, Err(Errno::EACCES));
            assert!(sysroot_pin_ctx.verified_root().is_none());

            // 2. `switch_root` `MS_MOVE` before any verified `/sysroot` MUST fail closed BEFORE
            // mutating the namespace!
            let early_move =
                send_mount(&mut actor, "/decoy", "/", None, mount_flags::MS_MOVE, None).await;
            assert_eq!(early_move, Err(Errno::EACCES));
            assert!(!sys_ns.borrow().is_root_switched());
            assert_eq!(sys_ns.borrow().root_mount_id(), initial_root_id);

            // 2b. R6-H8 Case 3b: nonexistent ESP subvolume fails with ENOENT; dirty ESP fails
            // pinned `/sysroot` acquisition with EBUSY.
            let missing_esp = send_mount(
                &mut actor,
                &format!("volume:{}", abi::boot::ESP_VOLUME_ID),
                "/sysroot",
                Some("cowfs"),
                mount_flags::MS_RDONLY,
                Some("subvol=@missing"),
            )
            .await;
            assert_eq!(missing_esp, Err(Errno::ENOENT));
            let eroot_dirty = esp_fs.root();
            let (_, e_dirty_oh) = esp_fs
                .create(&rcred, &eroot_dirty, "pending", 0o644, &wo)
                .await
                .unwrap();
            esp_fs
                .write_at(&e_dirty_oh, b"dirty-esp", abi::fs::WriteAt::Offset(0))
                .await
                .unwrap();
            esp_fs.release(&e_dirty_oh).await.unwrap();
            let dirty_esp = send_mount(
                &mut actor,
                &format!("volume:{}", abi::boot::ESP_VOLUME_ID),
                "/sysroot",
                Some("cowfs"),
                mount_flags::MS_RDONLY,
                Some("subvol=@alt"),
            )
            .await;
            assert_eq!(dirty_esp, Err(Errno::EBUSY));
            esp_fs.commit_tx_group().await.unwrap();

            // 3. Matching CowFS head via `KernelCmd::Mount` succeeds and binds exact `MountId`.
            let ok_res = send_mount(
                &mut actor,
                "volume:vol-good",
                "/sysroot",
                Some("cowfs"),
                mount_flags::MS_RDONLY,
                None,
            )
            .await;
            assert_eq!(ok_res, Ok(()));
            let verified = sysroot_pin_ctx
                .verified_root()
                .expect("verified sysroot must be recorded");
            assert_eq!(verified.root_digest, committed_head.root);

            // 4. Non-root `MS_MOVE` (e.g. `/carrier` -> `/sysroot/carrier`) still succeeds.
            let carrier_move = send_mount(
                &mut actor,
                "/carrier",
                "/sysroot/carrier",
                None,
                mount_flags::MS_MOVE,
                None,
            )
            .await;
            assert_eq!(carrier_move, Ok(()));
            assert!(!sys_ns.borrow().is_root_switched());

            // 5. Wrong `MountId` (`MS_MOVE` of `/decoy` onto `/`) via `KernelCmd::Mount` MUST fail
            // with EACCES strictly BEFORE switching `/`!
            let wrong_move =
                send_mount(&mut actor, "/decoy", "/", None, mount_flags::MS_MOVE, None).await;
            assert_eq!(wrong_move, Err(Errno::EACCES));
            assert!(
                !sys_ns.borrow().is_root_switched(),
                "R6-B1: wrong MountId must be rejected BEFORE mutating /"
            );
            assert_eq!(sys_ns.borrow().root_mount_id(), initial_root_id);

            // 6. Exact verified `/sysroot` `MountId` promotes cleanly to `/`.
            let good_move = send_mount(
                &mut actor,
                "/sysroot",
                "/",
                None,
                mount_flags::MS_MOVE,
                None,
            )
            .await;
            assert_eq!(good_move, Ok(()));
            assert!(sys_ns.borrow().is_root_switched());
            assert_eq!(sys_ns.borrow().root_mount_id(), verified.mount_id);

            esp_fs.close_clean().await.unwrap();
        })
        .await;
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn r8_h12_snapshot_home_reuses_verified_handle_and_r8_h13_pinned_ro_isolated() {
    let dir =
        std::env::temp_dir().join(format!("r8-h12-h13-{}", crate::dev_backend::new_uuid_v4()));
    fs::create_dir(&dir).unwrap();
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let hs = Rc::new(NativeSqliteHeadStore::open(&dir).unwrap());
            let ps = Rc::new(NativePackStore::open(&dir).unwrap());
            let now = Timespec {
                sec: 1_735_021_000,
                nsec: 0,
            };
            let clk: Rc<dyn Fn() -> Timespec> = Rc::new(move || now);
            let rcred = Cred::root();
            let mut wo = abi::fs::OpenOptions::new();
            wo.write(true);
            let mut trunc = abi::fs::OpenOptions::new();
            trunc.write(true);
            trunc.truncate(true);

            // Prepare volume with `@` and `@home` (`verified-home-v1`) and snapshot `boot-snap`.
            let vol = VolumeId("vol-r8-snap".into());
            CowFs::format_volume(&*hs, &*ps, vol.clone(), 0, 0, 0o755, now)
                .await
                .unwrap();
            let rw = Rc::new(
                CowFs::open(
                    Rc::clone(&hs),
                    Rc::clone(&ps),
                    vol.clone(),
                    CowFsOpenMode::ReadWrite(cowtree::WriterMode::Exclusive),
                    CowFsConfig::local_native(Rc::clone(&clk)),
                )
                .await
                .unwrap(),
            );
            rw.create_subvol("@home", 0o755).await.unwrap();
            let home_rw = rw.open_subvol_view("@home").unwrap();
            let hroot = home_rw.root();
            let (_, hoh) = home_rw
                .create(&rcred, &hroot, "marker", 0o644, &wo)
                .await
                .unwrap();
            home_rw
                .write_at(&hoh, b"verified-home-v1", abi::fs::WriteAt::Offset(0))
                .await
                .unwrap();
            home_rw.release(&hoh).await.unwrap();
            let signed_head = rw.commit_tx_group().await.unwrap();
            rw.create_snapshot("boot-snap").await.unwrap();

            // R7-H12: Acquire verified Stage 1 snapshot root and commit its `Weak` handle.
            let pin_ctx = NativeSysrootPinContext::default();
            pin_ctx.set_expected_pin(Some(signed_head.root));
            let snap_fs = Rc::new(
                CowFs::open(
                    Rc::clone(&hs),
                    Rc::clone(&ps),
                    vol.clone(),
                    CowFsOpenMode::Snapshot("boot-snap".into()),
                    CowFsConfig::local_native(Rc::clone(&clk)).with_subvol("@"),
                )
                .await
                .unwrap(),
            );
            {
                let _g = pin_ctx.begin_acquire(true);
                pin_ctx
                    .verify_if_acquiring(
                        &vol.0,
                        Some("boot-snap"),
                        "@",
                        &snap_fs.current_head().root,
                    )
                    .unwrap();
                pin_ctx.set_pending_snapshot_fs(&snap_fs);
                pin_ctx.commit_acquire(vfs::MountId(42)).unwrap();
            }

            // Mutate `@home`, delete `boot-snap`, and recreate `boot-snap` with tampered bytes.
            let entry = home_rw.lookup(&rcred, &hroot, "marker").await.unwrap();
            let toh = home_rw.open(&rcred, &entry.handle, &trunc).await.unwrap();
            home_rw
                .write_at(&toh, b"tampered-home-v2", abi::fs::WriteAt::Offset(0))
                .await
                .unwrap();
            home_rw.release(&toh).await.unwrap();
            rw.commit_tx_group().await.unwrap();
            rw.delete_snapshot("boot-snap").await.unwrap();
            rw.create_snapshot("boot-snap").await.unwrap();

            // Mounting `/sysroot/home` via `verified_snapshot_for` MUST serve `verified-home-v1`.
            let reused = pin_ctx
                .verified_snapshot_for(&vol.0, "boot-snap")
                .unwrap()
                .expect("verified snapshot handle cached during Stage 1");
            assert_eq!(
                mount_verified_snapshot_subvol(&reused, "@missing").err(),
                Some(Errno::ENOENT)
            );
            let mounted_home = mount_verified_snapshot_subvol(&reused, "@home").unwrap();
            let stage1_root = Rc::new(MemFs::new(
                FsId("tmpfs:r8-s1".into()),
                1,
                0,
                0,
                0o755,
                Box::new(|| (0, 0)),
            ));
            let kvfs = Vfs::boot(
                "r8-native-test",
                Rc::new(MountBacking::new(stage1_root, FsType::TmpFs)),
                "tmpfs",
                Rc::new(vfs::DefaultFilesystemFactory::new(Rc::new(|| (0, 0)))),
            )
            .await
            .unwrap();
            let kns = kvfs.system_namespace();
            kvfs.mkdirat(1, StartAnchor::Root, "/sysroot", 0o755)
                .await
                .unwrap();
            kvfs.mkdirat(1, StartAnchor::Root, "/sysroot/home", 0o755)
                .await
                .unwrap();
            let _home_mid = kvfs
                .mount_on_namespace(
                    &kns,
                    &rcred,
                    mounted_home.backing,
                    Some((mounted_home.root, mounted_home.root_in_fs)),
                    "snapshot:vol-r8-snap@boot-snap",
                    "/sysroot/home",
                    MountFlags {
                        rdonly: true,
                        ..MountFlags::default()
                    },
                    mount_flags::MS_RDONLY,
                    None,
                )
                .await
                .unwrap();
            let fd = kvfs
                .openat(
                    1,
                    StartAnchor::Root,
                    "/sysroot/home/marker",
                    abi::O_RDONLY,
                    0,
                )
                .await
                .unwrap();
            let mut got = [0u8; 64];
            let got_n = kvfs.read(1, fd, &mut got).await.unwrap();
            assert_eq!(&got[..got_n], b"verified-home-v1");
            kvfs.close(1, fd).await.unwrap();

            // Unmounting & dropping the Stage 1 snapshot root before `switch_root` fails closed
            // with `ESTALE` rather than reopening the mutable snapshot name.
            kvfs.umount2(1, "/sysroot/home", 0).await.unwrap();
            drop(reused);
            let _ = snap_fs.close_clean().await;
            assert_eq!(Rc::strong_count(&snap_fs), 1);
            drop(snap_fs);
            assert_eq!(
                pin_ctx.verified_snapshot_for(&vol.0, "boot-snap").err(),
                Some(Errno::ESTALE)
            );
            // Clearing after `switch_root` restores normal Stage 2 snapshot open (`Ok(None)`).
            pin_ctx.clear_verified_snapshot_fs();
            assert!(
                pin_ctx
                    .verified_snapshot_for(&vol.0, "boot-snap")
                    .unwrap()
                    .is_none()
            );

            // R7-H13: Signed read-only acquisition from a live writable handle opens an
            // independent `CowFsOpenMode::ReadOnly` pinned view unaffected by post-check
            // uncommitted OR committed writes to the writable parent.
            // Stamp Phase 4 `amutable-v1` + `etc_sha384` (`H19`) on `@home` since this test
            // acquires `@home` directly as a pinned `/sysroot`.
            home_rw.mkdir(&rcred, &hroot, "etc", 0o755).await.unwrap();
            home_rw
                .setxattr(
                    &rcred,
                    &hroot,
                    os_cowfs::XATTR_COWFS_LAYOUT_VERSION,
                    os_cowfs::AMUTABLE_LAYOUT_VERSION.as_bytes(),
                    abi::fs::XattrFlags::empty(),
                )
                .await
                .unwrap();
            let home_etc_sha = compute_cowfs_etc_sha384(home_rw.as_ref()).await.unwrap();
            home_rw
                .setxattr(
                    &rcred,
                    &hroot,
                    os_cowfs::XATTR_COWFS_ETC_SHA384,
                    home_etc_sha.as_bytes(),
                    abi::fs::XattrFlags::empty(),
                )
                .await
                .unwrap();
            rw.commit_tx_group().await.unwrap();
            let pinned_rw_head = rw.current_head();
            let ro_ctx = NativeSysrootPinContext::default();
            ro_ctx.set_expected_pin(Some(pinned_rw_head.root));
            let mounts: CowFsMountList = Rc::new(RefCell::new(Vec::new()));
            let isolated = {
                let _g = ro_ctx.begin_acquire(true);
                open_pinned_ro_subvol_isolated(
                    &hs, &ps, &clk, &rw, &vol.0, "@home", &ro_ctx, &mounts,
                )
                .await
                .unwrap()
            };
            kvfs.mkdirat(1, StartAnchor::Root, "/ro-sysroot", 0o755)
                .await
                .unwrap();
            let ro_mid = kvfs
                .mount_on_namespace(
                    &kns,
                    &rcred,
                    isolated.backing,
                    Some((isolated.root, isolated.root_in_fs)),
                    "volume:vol-r8-snap",
                    "/ro-sysroot",
                    MountFlags {
                        rdonly: true,
                        ..MountFlags::default()
                    },
                    mount_flags::MS_RDONLY,
                    None,
                )
                .await
                .unwrap();

            // Uncommitted dirty overlay write through live writable parent handle.
            let entry2 = home_rw.lookup(&rcred, &hroot, "marker").await.unwrap();
            let doh = home_rw.open(&rcred, &entry2.handle, &trunc).await.unwrap();
            home_rw
                .write_at(&doh, b"dirty-uncommitted", abi::fs::WriteAt::Offset(0))
                .await
                .unwrap();
            home_rw.release(&doh).await.unwrap();
            assert!(cowfs_has_dirty_overlay_seam(&rw));
            let rfd1 = kvfs
                .openat(1, StartAnchor::Root, "/ro-sysroot/marker", abi::O_RDONLY, 0)
                .await
                .unwrap();
            let mut rbuf1 = [0u8; 64];
            let rn1 = kvfs.read(1, rfd1, &mut rbuf1).await.unwrap();
            assert_eq!(&rbuf1[..rn1], b"tampered-home-v2");
            kvfs.close(1, rfd1).await.unwrap();

            // Committed write advancing the volume head in SQLite.
            rw.commit_tx_group().await.unwrap();
            let rfd2 = kvfs
                .openat(1, StartAnchor::Root, "/ro-sysroot/marker", abi::O_RDONLY, 0)
                .await
                .unwrap();
            let mut rbuf2 = [0u8; 64];
            let rn2 = kvfs.read(1, rfd2, &mut rbuf2).await.unwrap();
            assert_eq!(&rbuf2[..rn2], b"tampered-home-v2");
            kvfs.close(1, rfd2).await.unwrap();

            kns.borrow_mut().detach_subtree(ro_mid).unwrap();
            let open_mounts = std::mem::take(&mut *mounts.borrow_mut());
            for m in open_mounts {
                let _ = m.close_clean().await;
            }
            drop(home_rw);
            rw.close_clean().await.unwrap();
        })
        .await;
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn phase4_classify_sidecar_kind_and_extra_ordering_before_oneshot() {
    assert_eq!(classify_sidecar_kind("10-net.confext.raw"), "confext");
    assert_eq!(classify_sidecar_kind("20-dev.sysext.raw"), "sysext");
    assert_eq!(classify_sidecar_kind("10-net.manifest.json"), "manifest");
    assert_eq!(classify_sidecar_kind("10-net.sig.json"), "signature");
    assert_eq!(
        classify_sidecar_kind("10-net.delegation.json"),
        "delegation"
    );
    assert_eq!(classify_sidecar_kind("root.cred"), "credential");
    assert_eq!(classify_sidecar_kind("rogue.bin"), "extra");

    let dir = std::env::temp_dir().join(format!(
        "os-native-p4-extra-order-{}",
        try_new_uuid_v4().unwrap()
    ));
    fs::create_dir_all(&dir).unwrap();

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let local = tokio::task::LocalSet::new();
    rt.block_on(local.run_until(async {
        let hs = Rc::new(NativeSqliteHeadStore::open(&dir).unwrap());
        let ps = Rc::new(NativePackStore::open(&dir).unwrap());
        let clk: Rc<dyn Fn() -> Timespec> = Rc::new(now_timespec);
        let profile = NativeBootProfile::default();

        // 1. Seed initial ESP cleanly.
        let first = resolve_native_stage1_esp_with_policy(
            Rc::clone(&hs),
            Rc::clone(&ps),
            &profile,
            Rc::clone(&clk),
            None,
            None,
            None,
            None,
        )
        .await
        .expect("initial ESP seed");
        first.esp.close_clean().await.unwrap();

        // 2. Write a custom oneshot entry with `os.confext=net os.sysext=dev`, a bogus sidecar
        //    inside `<entry>.extra.d/`, AND a valid `/boot/homed-keys/test-signer.json`.
        let (esp, _ro) = open_or_create_native_esp(
            Rc::clone(&hs),
            Rc::clone(&ps),
            None,
            "3.0.0-os",
            Rc::clone(&clk),
            NativeEspSeed::default(),
            None,
        )
        .await
        .unwrap();
        let entry_id = "custom-oneshot.conf";
        let bls = format!(
            "title Custom Phase4\nversion 3.0.0-os\nlinux {}\ninitrd {}\noptions root=cowfs:UUID=auto ro os.confext=net os.sysext=dev\n",
            abi::boot::BOOT_DEFAULT_KERNEL_PATH,
            abi::boot::BOOT_DEFAULT_INITRD_PATH,
        );
        native_cowfs_write_file(
            &esp,
            &["loader", "entries"],
            entry_id,
            bls.as_bytes(),
            0o644,
        )
        .await
        .unwrap();
        native_cowfs_write_file(&esp, &["loader"], "oneshot", entry_id.as_bytes(), 0o644)
            .await
            .unwrap();
        let extra_dir = format!("{entry_id}.extra.d");
        let extra_h = native_cowfs_ensure_dir(&esp, &["loader", "entries", &extra_dir], 0o755)
            .await
            .unwrap();
        let rcred = Cred::root();
        esp.symlink(&rcred, &extra_h, "evil.confext.raw", "/etc/shadow")
            .await
            .unwrap();
        esp.commit_tx_group().await.unwrap();
        esp.close_clean().await.unwrap();

        // 3. Resolution MUST fail due to symlink sidecar AND `loader/oneshot` MUST STILL EXIST!
        let err = resolve_native_stage1_esp_with_policy(
            Rc::clone(&hs),
            Rc::clone(&ps),
            &profile,
            Rc::clone(&clk),
            None,
            None,
            None,
            None,
        )
        .await
        .err()
        .expect("symlink .extra.d/ sidecar must fail closed");
        assert!(err.contains("evil.confext.raw"), "err={err}");

        let (esp2, _ro2) = open_or_create_native_esp(
            Rc::clone(&hs),
            Rc::clone(&ps),
            None,
            "3.0.0-os",
            Rc::clone(&clk),
            NativeEspSeed::default(),
            None,
        )
        .await
        .unwrap();
        let still_there = native_cowfs_read_file(&esp2, &["loader", "oneshot"]).await;
        assert!(
            still_there.is_ok(),
            "loader/oneshot MUST NOT be consumed before .extra.d/ discovery & policy validation!"
        );

        // 4. Replace symlink sidecar with valid `.confext.raw` + `.manifest.json` + `.sig.json` +
        //    `/boot/homed-keys/signer.json`, then resolve cleanly.
        native_cowfs_unlink_file(&esp2, &["loader", "entries", &extra_dir], "evil.confext.raw")
            .await
            .unwrap();
        native_cowfs_write_file(
            &esp2,
            &["loader", "entries", &extra_dir],
            "10-net.confext.raw",
            b"raw-confext-bytes",
            0o644,
        )
        .await
        .unwrap();
        native_cowfs_write_file(
            &esp2,
            &["loader", "entries", &extra_dir],
            "10-net.manifest.json",
            b"{\"kind\":\"confext\"}",
            0o644,
        )
        .await
        .unwrap();
        native_cowfs_write_file(
            &esp2,
            &["loader", "entries", &extra_dir],
            "10-net.sig.json",
            b"{\"sig\":\"ok\"}",
            0o644,
        )
        .await
        .unwrap();
        let dsa_seed = ml_dsa::B32::from([0x11u8; 32]);
        let sk = ml_dsa::SigningKey::<ml_dsa::MlDsa87>::from_seed(&dsa_seed);
        let pk = ml_dsa::Keypair::verifying_key(&sk).encode().to_vec();
        let key_id = crate::homed_seam::ml_dsa_87_key_id_hex(&pk);
        let signer_json = serde_json::to_vec(&abi::homed::HomedSignerKey {
            key_id: key_id.clone(),
            alg: abi::homed::HOMED_SIG_ALG_ML_DSA_87.into(),
            public_key_b64: base64::Engine::encode(
                &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                &pk,
            ),
            label: Some("esp-test".into()),
            revoked: false,
        })
        .unwrap();
        native_cowfs_write_file(&esp2, &["homed-keys"], "signer.json", &signer_json, 0o644)
            .await
            .unwrap();
        esp2.commit_tx_group().await.unwrap();
        esp2.close_clean().await.unwrap();

        let resolved = resolve_native_stage1_esp_with_policy(
            Rc::clone(&hs),
            Rc::clone(&ps),
            &profile,
            Rc::clone(&clk),
            None,
            None,
            None,
            None,
        )
        .await
        .expect("valid sidecar + homed signer resolution");
        assert!(resolved.active.oneshot_used);
        assert_eq!(resolved.locked_policy.confext_selectors, vec!["net"]);
        assert_eq!(resolved.locked_policy.sysext_selectors, vec!["dev"]);
        assert_eq!(resolved.locked_policy.extra_sidecars.len(), 3);
        assert_eq!(resolved.locked_policy.homed_signer_pins.len(), 1);
        assert_eq!(resolved.verified_homed_keys.len(), 1);
        assert!(
            esp::native_fs_read_file(&*resolved.esp.as_fs(), &["loader", "oneshot"])
                .await
                .is_err(),
            "loader/oneshot must be consumed after policy validation succeeds"
        );

        // 5. Stage verified bytes into immutable RO `/.extra/` MemFs (zero TOCTOU) & reject tamper.
        let extra_mem = crate::ext_ctl::build_verified_stage1_extra_memfs(
            &resolved.verified_sidecars,
            &resolved.locked_policy,
            Box::new(|| (1, 0)),
        )
        .await
        .expect("stage verified /.extra/ memfs");
        let rcred = Cred::root();
        let confext_dir = extra_mem
            .lookup(&rcred, &extra_mem.root(), "confext")
            .await
            .unwrap();
        assert!(
            extra_mem
                .lookup(&rcred, &confext_dir.handle, "10-net.raw")
                .await
                .is_ok()
        );
        assert!(
            extra_mem
                .lookup(&rcred, &confext_dir.handle, "10-net.manifest.json")
                .await
                .is_ok()
        );
        assert!(
            extra_mem
                .lookup(&rcred, &confext_dir.handle, "10-net.sig.json")
                .await
                .is_ok()
        );

        let mut tampered = resolved.verified_sidecars.clone();
        tampered[0].1[0] ^= 0xff;
        assert!(
            crate::ext_ctl::build_verified_stage1_extra_memfs(
                &tampered,
                &resolved.locked_policy,
                Box::new(|| (1, 0)),
            )
            .await
            .is_err(),
            "tampered sidecar bytes must fail SHA-384 re-verification"
        );

        resolved.esp.close_clean().await.unwrap();
    }));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn phase4_amutable_root_seeding_legacy_cutover_and_dps_roles() {
    let dir = std::env::temp_dir().join(format!(
        "os-native-p4-amutable-{}",
        try_new_uuid_v4().unwrap()
    ));
    fs::create_dir_all(&dir).unwrap();

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let local = tokio::task::LocalSet::new();
    rt.block_on(local.run_until(async {
        let hs = Rc::new(NativeSqliteHeadStore::open(&dir).unwrap());
        let ps = Rc::new(NativePackStore::open(&dir).unwrap());
        let clk: Rc<dyn Fn() -> Timespec> = Rc::new(now_timespec);
        let now = now_timespec();

        // 1. Legacy root lacking `trusted.cowfs.layout_version = "amutable-v1"` MUST fail closed.
        let legacy_vid = VolumeId("legacy-root-vol".into());
        CowFs::format_volume(&*hs, &*ps, legacy_vid.clone(), 0, 0, 0o755, now)
            .await
            .unwrap();
        let legacy_fs = CowFs::open(
            Rc::clone(&hs),
            Rc::clone(&ps),
            legacy_vid,
            CowFsOpenMode::ReadOnly,
            CowFsConfig::local_native(Rc::clone(&clk)),
        )
        .await
        .unwrap();
        let legacy_err = verify_amutable_root_layout(&legacy_fs, "legacy-root-vol")
            .await
            .expect_err("legacy root without amutable-v1 must fail closed");
        assert!(
            legacy_err.contains("amutable_legacy_etc_reset_required"),
            "unexpected error: {legacy_err}"
        );
        legacy_fs.close_clean().await.unwrap();

        // 2. Seed fresh Amutable root from a synthetic RootTemplate containing legacy `/home/user`.
        let root_uuid = "amutable-root-vol";
        CowFs::format_volume_with_role(
            &*hs,
            &*ps,
            VolumeId(root_uuid.into()),
            0,
            0,
            0o755,
            now,
            None,
            Some("root"),
        )
        .await
        .unwrap();
        let root_fs = Rc::new(
            CowFs::open(
                Rc::clone(&hs),
                Rc::clone(&ps),
                VolumeId(root_uuid.into()),
                CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                CowFsConfig::local_native(Rc::clone(&clk)),
            )
            .await
            .unwrap(),
        );
        let tpl = Image {
            format: "os-image-v2".into(),
            version: 2,
            kind: os_image::Kind::RootTemplate,
            name: "test-root".into(),
            revision: "1".into(),
            abi: 1,
            features: Vec::new(),
            level: 0,
            provenance: BTreeMap::new(),
            entries: vec![
                os_image::Entry {
                    path: "/".into(),
                    mode: 0o755,
                    uid: 0,
                    gid: 0,
                    node: Node::Directory,
                },
                os_image::Entry {
                    path: "/home".into(),
                    mode: 0o755,
                    uid: 0,
                    gid: 0,
                    node: Node::Directory,
                },
                os_image::Entry {
                    path: "/home/user".into(),
                    mode: 0o755,
                    uid: 1000,
                    gid: 1000,
                    node: Node::Directory,
                },
            ],
        };
        let blobs = LocalFileBlobStore::new(dir.join("blobs"));
        seed_root_template_cowfs(&root_fs, &tpl, &blobs, root_uuid)
            .await
            .expect("seed amutable root");
        verify_amutable_root_layout(&root_fs, root_uuid)
            .await
            .expect("seeded root must pass amutable layout check");
        assert_eq!(
            root_fs.volume_role().await.unwrap().as_deref(),
            Some("root")
        );
        assert!(root_fs.etc_sha384().await.unwrap().is_some());
        assert!(root_fs.has_subvol("@var"));
        assert!(root_fs.has_subvol("@home"));
        assert!(root_fs.has_subvol("@root"));

        let passwd = String::from_utf8(
            native_cowfs_read_file(&root_fs, &["etc", "passwd"])
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(passwd.contains("root:x:0:0:"));
        assert!(!passwd.contains("user:x:1000:"));
        let shadow = String::from_utf8(
            native_cowfs_read_file(&root_fs, &["etc", "shadow"])
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(shadow.contains("root::0:0:99999:7:::"));
        let etc_os = String::from_utf8(
            native_cowfs_read_file(&root_fs, &["etc", "os-release"])
                .await
                .unwrap(),
        )
        .unwrap();
        let usr_os = String::from_utf8(
            native_cowfs_read_file(&root_fs, &["usr", "lib", "os-release"])
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(etc_os, crate::ext_ctl::UNIFIED_HOST_OS_RELEASE);
        assert_eq!(usr_os, crate::ext_ctl::UNIFIED_HOST_OS_RELEASE);
        // Legacy `/home/user` MUST NOT be seeded.
        let rcred = Cred::root();
        let home_h = root_fs
            .lookup(&rcred, &root_fs.root(), "home")
            .await
            .unwrap()
            .handle;
        assert!(root_fs.lookup(&rcred, &home_h, "user").await.is_err());
        root_fs.close_clean().await.unwrap();

        // 3. DPS volume-role discovery (`var`, `home`, `usr`), overrides, and duplicate fail-closed.
        for (vol, role) in [
            ("dps-var-1", "var"),
            ("dps-home-1", "home"),
            ("dps-usr-1", "usr"),
        ] {
            CowFs::format_volume_with_role(
                &*hs,
                &*ps,
                VolumeId(vol.into()),
                0,
                0,
                0o755,
                now,
                None,
                Some(role),
            )
            .await
            .unwrap();
        }
        let discovered =
            discover_native_dps_roles(&hs, &ps, &clk, Some(root_uuid), &BTreeSet::new())
                .await
                .expect("DPS discovery");
        assert_eq!(
            discovered
                .get(&abi::volume::VolumeRole::Var)
                .map(String::as_str),
            Some("dps-var-1")
        );
        assert_eq!(
            discovered
                .get(&abi::volume::VolumeRole::Home)
                .map(String::as_str),
            Some("dps-home-1")
        );
        assert_eq!(
            discovered
                .get(&abi::volume::VolumeRole::Usr)
                .map(String::as_str),
            Some("dps-usr-1")
        );

        let mut overridden = BTreeSet::new();
        overridden.insert(abi::volume::VolumeRole::Var);
        let skipped = discover_native_dps_roles(&hs, &ps, &clk, Some(root_uuid), &overridden)
            .await
            .expect("DPS with override");
        assert!(!skipped.contains_key(&abi::volume::VolumeRole::Var));

        // Duplicate `var` role MUST fail closed!
        CowFs::format_volume_with_role(
            &*hs,
            &*ps,
            VolumeId("dps-var-2".into()),
            0,
            0,
            0o755,
            now,
            None,
            Some("var"),
        )
        .await
        .unwrap();
        let dup_err = discover_native_dps_roles(&hs, &ps, &clk, Some(root_uuid), &BTreeSet::new())
            .await
            .expect_err("duplicate DPS role must fail closed");
        assert!(dup_err.contains("duplicate"), "dup_err={dup_err}");
    }));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn phase4_root_bootstrap_auth_homed_ctl_and_ext_ctl_parity() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let local = tokio::task::LocalSet::new();
    rt.block_on(local.run_until(async {
        let clk: Rc<dyn Fn() -> Timespec> = Rc::new(now_timespec);
        let clk_pair: Rc<dyn Fn() -> (u64, u32)> = Rc::new(|| {
            let t = now_timespec();
            (t.sec, t.nsec)
        });
        let root_mem = Rc::new(MemFs::new(
            FsId("mem:p4-test".into()),
            50,
            0,
            0,
            0o755,
            Box::new(|| (1, 0)),
        ));
        let mut rcred = Cred::root();
        rcred.umask = 0;
        for d in ["etc", "dev", "home", "run", "usr", "opt"] {
            root_mem
                .mkdir(&rcred, &root_mem.root(), d, 0o755)
                .await
                .unwrap();
        }
        let factory = Rc::new(DefaultFilesystemFactory::new(clk_pair));
        let vfs = Vfs::boot(
            "p4-test",
            Rc::new(MountBacking::new(
                root_mem as Rc<dyn Filesystem>,
                FsType::TmpFs,
            )),
            "tmpfs",
            factory,
        )
        .await
        .unwrap();

        // Seed root-only `/etc/{passwd,group,shadow,os-release}` and `/dev` (`ext-ctl`, `homed-ctl`).
        write_file_on_vfs(
            &vfs,
            "/etc/passwd",
            AMUTABLE_ROOT_ONLY_PASSWD.as_bytes(),
            0o644,
        )
        .await
        .unwrap();
        write_file_on_vfs(
            &vfs,
            "/etc/group",
            AMUTABLE_ROOT_ONLY_GROUP.as_bytes(),
            0o644,
        )
        .await
        .unwrap();
        write_file_on_vfs(
            &vfs,
            "/etc/shadow",
            AMUTABLE_ROOT_ONLY_SHADOW.as_bytes(),
            0o600,
        )
        .await
        .unwrap();
        write_file_on_vfs(
            &vfs,
            "/etc/os-release",
            crate::ext_ctl::UNIFIED_HOST_OS_RELEASE.as_bytes(),
            0o644,
        )
        .await
        .unwrap();

        #[allow(clippy::arc_with_non_send_sync)]
        let dm_reg = Arc::new(DmCryptRegistry::new());
        let (_overlay, tun_sink) =
            NativeOverlayRuntime::new(NativeOverlayConfig::default(), WakeBus::new());
        let dev_backend = build_native_dev_backend_with_vblk_and_dm(
            LoopRegistry::new(),
            GuiDeviceRegistry::new(
                Rc::new(HeadlessHostAdapter::default()),
                Rc::new(Cell::new(None)),
            ),
            Rc::new(VblkRegistry::new()),
            Rc::new(TunRegistry::new(tun_sink, Rc::new(Cell::new(None)))),
            Arc::clone(&dm_reg),
        );
        let dev_fs = Rc::new(DevTmpFs::new(
            FsId("devtmpfs:p4".into()),
            51,
            Box::new(|| (1, 0)),
            dev_backend,
        ));
        let _ = dev_fs.register_dm_devices();
        dm_reg.attach_devfs(Rc::clone(&dev_fs) as Rc<dyn DmNodeManager>);
        vfs.mount_on_namespace(
            &vfs.system_namespace(),
            &rcred,
            Rc::new(MountBacking::new(
                Rc::clone(&dev_fs) as Rc<dyn Filesystem>,
                FsType::DevTmpFs,
            )),
            None,
            "devtmpfs",
            "/dev",
            MountFlags::default(),
            0,
            None,
        )
        .await
        .unwrap();

        // 1. Passwordless root local bootstrap auth succeeds for empty password, rejects bogus password.
        let snap = VfsAccountFs::load(&vfs, &[]).await.unwrap();
        let root_id =
            crate::homed_seam::authenticate_local_bootstrap_at(&snap, "root", "", now_secs())
                .expect("passwordless root local bootstrap must succeed");
        assert_eq!(root_id.id, 0);
        assert!(
            crate::homed_seam::authenticate_local_bootstrap_at(&snap, "root", "wrong", now_secs())
                .is_err(),
            "passwordless root must reject non-empty password"
        );

        // 2. `/dev/ext-ctl` security gates (O_PATH -> EBADF, RO merge -> EBADF, non-root -> EPERM,
        //    STATUS -> immutable host os-release).
        let mut ext_ctl = crate::ext_ctl::NativeExtController::default();
        let ext_ro_fd = vfs
            .openat(1, StartAnchor::Root, "/dev/ext-ctl", abi::O_RDONLY, 0)
            .await
            .unwrap();
        let status_val = ext_ctl
            .handle_ioctl(
                &vfs,
                1,
                ext_ro_fd,
                abi::ext_ctl::EXT_IOC_STATUS,
                json!({ "class": "confext" }),
                None,
                Rc::clone(&clk),
                false,
                &[],
                &[],
                now_secs(),
            )
            .await
            .expect("EXT_IOC_STATUS on RO /dev/ext-ctl");
        assert_eq!(status_val["host_os_release"]["id"], "os");
        assert_eq!(status_val["host_os_release"]["version_id"], "3");
        let ro_merge_err = ext_ctl
            .handle_ioctl(
                &vfs,
                1,
                ext_ro_fd,
                abi::ext_ctl::EXT_IOC_MERGE,
                json!({ "class": "confext" }),
                None,
                Rc::clone(&clk),
                false,
                &[],
                &[],
                now_secs(),
            )
            .await
            .expect_err("EXT_IOC_MERGE on RO fd must fail EBADF");
        assert_eq!(ro_merge_err.errno, Errno::EBADF);
        vfs.close(1, ext_ro_fd).await.unwrap();

        let ext_path_fd = vfs
            .openat(1, StartAnchor::Root, "/dev/ext-ctl", abi::O_PATH, 0)
            .await
            .unwrap();
        assert_eq!(
            ext_ctl
                .handle_ioctl(
                    &vfs,
                    1,
                    ext_path_fd,
                    abi::ext_ctl::EXT_IOC_STATUS,
                    json!({ "class": "confext" }),
                    None,
                    Rc::clone(&clk),
                    false,
                    &[],
                    &[],
                    now_secs(),
                )
                .await
                .unwrap_err()
                .errno,
            Errno::EBADF
        );
        vfs.close(1, ext_path_fd).await.unwrap();

        // Spawn unprivileged PID 2 (uid 60001) and verify non-root RW `/dev/ext-ctl` MERGE -> EPERM.
        let pid2_cred = Cred {
            identity: Identity {
                id: 60001,
                group: 60001,
                groups: BTreeSet::from([60001]),
            },
            umask: 0o022,
            token: None,
        };
        vfs.fork_process(1, 2, 0).unwrap();
        vfs.set_cred(2, pid2_cred).unwrap();
        let ext_rw_root = vfs
            .openat(1, StartAnchor::Root, "/dev/ext-ctl", abi::O_RDWR, 0)
            .await
            .unwrap();
        let ext_file = vfs.get_file(1, ext_rw_root).unwrap();
        let ext_rw_p2 = vfs.insert_file(2, ext_file, false).unwrap();
        assert_eq!(
            ext_ctl
                .handle_ioctl(
                    &vfs,
                    2,
                    ext_rw_p2,
                    abi::ext_ctl::EXT_IOC_MERGE,
                    json!({ "class": "confext" }),
                    None,
                    Rc::clone(&clk),
                    false,
                    &[],
                    &[],
                    now_secs(),
                )
                .await
                .unwrap_err()
                .errno,
            Errno::EPERM
        );
        vfs.close(2, ext_rw_p2).await.unwrap();
        vfs.close(1, ext_rw_root).await.unwrap();

        // 3. `/dev/homed-ctl` full LUKS2 + RW DmCryptBlockBacking CowFs + userdb roundtrip!
        let mut homed_ctl = crate::homed_ctl::NativeHomedController::default();
        let dsa_seed = ml_dsa::B32::from([0x22u8; 32]);
        let sk = ml_dsa::SigningKey::<ml_dsa::MlDsa87>::from_seed(&dsa_seed);
        let pk = ml_dsa::Keypair::verifying_key(&sk).encode().to_vec();
        let key_id = crate::homed_seam::ml_dsa_87_key_id_hex(&pk);
        let signer = abi::homed::HomedSignerKey {
            key_id: key_id.clone(),
            alg: abi::homed::HOMED_SIG_ALG_ML_DSA_87.into(),
            public_key_b64: base64::Engine::encode(
                &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                &pk,
            ),
            label: Some("local-test".into()),
            revoked: false,
        };
        homed_ctl.signers.add_signer_key(&signer).unwrap();

        let pw_salt = [0x42u8; 16];
        let kdf = os_luks2::kdf::KdfParams::Argon2id {
            time: 1,
            memory_kib: 47_104,
            cpus: 1,
        };
        let dk = os_luks2::kdf::derive_key(
            b"correct-horse-battery",
            &pw_salt,
            &kdf,
            32,
            &os_luks2::kdf::KdfLimits::default(),
        )
        .unwrap();
        let salt_b64 =
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD_NO_PAD, pw_salt);
        let dk_b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD_NO_PAD, &dk);
        let phc = format!("$argon2id$v=19$m=47104,t=1,p=1${salt_b64}${dk_b64}");
        let priv_sec = abi::homed::HomedPrivileged {
            hashed_password: vec![phc],
        };
        let priv_hash = crate::homed_seam::compute_privileged_hash_sha384(&priv_sec).unwrap();
        let record = abi::homed::HomedRecord {
            format: abi::homed::HOMED_RECORD_FORMAT.into(),
            version: abi::homed::HOMED_RECORD_VERSION,
            user_name: "alice".into(),
            uid: 60001,
            gid: 60001,
            real_name: "Alice".into(),
            home_directory: "/home/alice".into(),
            shell: "/bin/sh".into(),
            member_of: vec!["wheel".into()],
            environment: Vec::new(),
            storage: abi::homed::HomedStorage::Luks2 {
                image_path: "/home/alice.home".into(),
                luks_uuid: "11111111-2222-4333-8444-555555555555".into(),
                luks_cipher: abi::homed::HOMED_LUKS_CIPHER.into(),
                luks_volume_key_size: abi::homed::HOMED_LUKS_VOLUME_KEY_SIZE,
            },
            quota_bytes: None,
            pqc_pubkey_b64: None,
            privileged_hash_sha384: priv_hash,
            revision: 1,
            last_change_usec: 1_700_000_000_000_000,
        };
        let transcript = abi::homed::encode_homed_record_transcript(&record).unwrap();
        let sig_bytes = sk
            .expanded_key()
            .sign_deterministic(
                &transcript,
                abi::homed::SIGNING_DOMAIN_HOMED_RECORD_V1.as_bytes(),
            )
            .unwrap()
            .encode()
            .to_vec();
        let signed = abi::homed::SignedHomedRecord {
            record,
            privileged: Some(priv_sec),
            signature: abi::homed::HomedSignature {
                alg: abi::homed::HOMED_SIG_ALG_ML_DSA_87.into(),
                signer_key_id: key_id,
                sig_b64: base64::Engine::encode(
                    &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                    &sig_bytes,
                ),
            },
        };

        let homed_rw = vfs
            .openat(1, StartAnchor::Root, "/dev/homed-ctl", abi::O_RDWR, 0)
            .await
            .unwrap();
        let create_resp = homed_ctl
            .handle_ioctl(
                &vfs,
                &dm_reg,
                1,
                homed_rw,
                abi::homed::HOMED_IOC_CREATE,
                json!({
                    "signed_record": signed,
                    "passphrase": "correct-horse-battery",
                    "activate": true,
                }),
                Rc::clone(&clk),
                false,
                |_| false,
                |_| {},
            )
            .await
            .expect("HOMED_IOC_CREATE");
        assert_eq!(create_resp["user"]["user_name"], "alice");
        assert_eq!(create_resp["user"]["uid"], 60001);

        // Verify atomic `/run/systemd/userdb/passwd` projection has NO password hash!
        let userdb_pw = String::from_utf8(
            read_vfs_file_as_root(&vfs, abi::homed::HOMED_USERDB_PASSWD)
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(userdb_pw.contains("alice:x:60001:60001:"));
        assert!(!userdb_pw.contains("$argon2id$"));

        // Write a persistent file inside encrypted `/home/alice` (RW DmCryptBlockBacking CowFs!).
        write_file_on_vfs(&vfs, "/home/alice/hello.txt", b"homed-encrypted-ok", 0o600)
            .await
            .unwrap();

        // Self-only INSPECT: PID 2 (uid 60001) succeeds; PID 3 (uid 60002) gets EPERM!
        let homed_ro_p2 = vfs
            .openat(2, StartAnchor::Root, "/dev/homed-ctl", abi::O_RDONLY, 0)
            .await
            .unwrap();
        let insp = homed_ctl
            .handle_ioctl(
                &vfs,
                &dm_reg,
                2,
                homed_ro_p2,
                abi::homed::HOMED_IOC_INSPECT,
                json!({ "user_name": "alice" }),
                Rc::clone(&clk),
                false,
                |_| false,
                |_| {},
            )
            .await
            .expect("self INSPECT must succeed");
        assert_eq!(insp["record"]["user_name"], "alice");
        vfs.close(2, homed_ro_p2).await.unwrap();

        vfs.fork_process(1, 3, 0).unwrap();
        vfs.set_cred(
            3,
            Cred {
                identity: Identity {
                    id: 60002,
                    group: 60002,
                    groups: BTreeSet::from([60002]),
                },
                umask: 0o022,
                token: None,
            },
        )
        .unwrap();
        let homed_ro_p3 = vfs
            .openat(3, StartAnchor::Root, "/dev/homed-ctl", abi::O_RDONLY, 0)
            .await
            .unwrap();
        assert_eq!(
            homed_ctl
                .handle_ioctl(
                    &vfs,
                    &dm_reg,
                    3,
                    homed_ro_p3,
                    abi::homed::HOMED_IOC_INSPECT,
                    json!({ "user_name": "alice" }),
                    Rc::clone(&clk),
                    false,
                    |_| false,
                    |_| {},
                )
                .await
                .unwrap_err()
                .errno,
            Errno::EPERM
        );
        vfs.close(3, homed_ro_p3).await.unwrap();

        // DEACTIVATE rejects EBUSY while live process exists, then succeeds once idle.
        assert_eq!(
            homed_ctl
                .handle_ioctl(
                    &vfs,
                    &dm_reg,
                    1,
                    homed_rw,
                    abi::homed::HOMED_IOC_DEACTIVATE,
                    json!({ "user_name": "alice" }),
                    Rc::clone(&clk),
                    false,
                    |uid| uid == 60001,
                    |_| {},
                )
                .await
                .unwrap_err()
                .errno,
            Errno::EBUSY
        );
        homed_ctl
            .handle_ioctl(
                &vfs,
                &dm_reg,
                1,
                homed_rw,
                abi::homed::HOMED_IOC_DEACTIVATE,
                json!({ "user_name": "alice" }),
                Rc::clone(&clk),
                false,
                |_| false,
                |_| {},
            )
            .await
            .expect("HOMED_IOC_DEACTIVATE");

        // ACTIVATE fails with wrong passphrase, then unlocks & recovers `hello.txt`!
        assert_eq!(
            homed_ctl
                .handle_ioctl(
                    &vfs,
                    &dm_reg,
                    1,
                    homed_rw,
                    abi::homed::HOMED_IOC_ACTIVATE,
                    json!({
                        "user_name": "alice",
                        "passphrase": "wrong-password",
                    }),
                    Rc::clone(&clk),
                    false,
                    |_| false,
                    |_| {},
                )
                .await
                .unwrap_err()
                .errno,
            Errno::EACCES
        );
        homed_ctl
            .handle_ioctl(
                &vfs,
                &dm_reg,
                1,
                homed_rw,
                abi::homed::HOMED_IOC_ACTIVATE,
                json!({
                    "user_name": "alice",
                    "passphrase": "correct-horse-battery",
                }),
                Rc::clone(&clk),
                false,
                |_| false,
                |_| {},
            )
            .await
            .expect("HOMED_IOC_ACTIVATE");
        let recovered = read_vfs_file_as_root(&vfs, "/home/alice/hello.txt")
            .await
            .expect("read encrypted hello.txt after reactivate");
        assert_eq!(recovered, b"homed-encrypted-ok");

        homed_ctl.commit_and_close_all(&dm_reg).await;
        vfs.close(1, homed_rw).await.unwrap();
    }));
}

#[cfg(test)]
mod phase4_r2_tests {
    use super::*;
    use os_cowfs::{CowPackEntry, CowPackEntryKind, CowPackOptions, pack_entries_to_cowpack_vec};
    use os_image::{CatalogDdiManifestV4, CatalogScope, DdiKind, PublisherPin};

    fn unique_test_dir(tag: &str) -> std::path::PathBuf {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("os-native-p4-r2-{tag}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    async fn build_minimal_actor(
        dir: &std::path::Path,
        root_backing: Rc<MountBacking>,
        dev_fs_opt: Option<Rc<DevTmpFs<crate::dev_backend::NativeDevBackend>>>,
    ) -> (KernelActor, Rc<NativeSqliteHeadStore>, Rc<NativePackStore>) {
        let hs = Rc::new(NativeSqliteHeadStore::open(dir).unwrap());
        let ps = Rc::new(NativePackStore::open(dir).unwrap());
        let clk: Rc<dyn Fn() -> Timespec> = Rc::new(now_timespec);
        let clk_pair: Rc<dyn Fn() -> (u64, u32)> = Rc::new(|| {
            let t = now_timespec();
            (t.sec, t.nsec)
        });
        let factory = Rc::new(DefaultFilesystemFactory::new(clk_pair));
        let vfs = Vfs::boot("p4-r2", root_backing, "tmpfs", factory)
            .await
            .unwrap();

        let wake = WakeBus::new();
        let (cmd_tx, _cmd_rx) = mpsc::unbounded_channel::<KernelCmd>();
        let hook_tx = cmd_tx.clone();
        let hangup_tx = cmd_tx.clone();
        let ptys = PtyTable::new(
            Arc::new(move |pgrp, signal| {
                let _ = hook_tx.send(KernelCmd::KillPgrp { pgrp, signal });
            }),
            Arc::new(move |number, pgrp, sid| {
                let _ = hangup_tx.send(KernelCmd::PtyHangup { number, pgrp, sid });
            }),
        );
        let loop_reg = LoopRegistry::new();
        let gui_caller = Rc::new(Cell::new(None));
        let headless_gui = Rc::new(HeadlessHostAdapter::default());
        let (overlay, tun_sink) =
            NativeOverlayRuntime::new(NativeOverlayConfig::default(), Arc::clone(&wake));
        let dev_fs = match dev_fs_opt {
            Some(d) => d,
            None => {
                let gui_reg = GuiDeviceRegistry::new(
                    Rc::clone(&headless_gui) as Rc<dyn os_gui_proto::GuiHostSink>,
                    Rc::clone(&gui_caller),
                );
                let tun_reg = Rc::new(TunRegistry::with_policy(
                    tun_sink,
                    Rc::clone(&gui_caller),
                    TunPolicy {
                        allow_root_open: false,
                    },
                ));
                let dev_backend = crate::dev_backend::build_native_dev_backend(
                    loop_reg.clone(),
                    gui_reg,
                    Rc::clone(&tun_reg),
                );
                Rc::new(DevTmpFs::new(
                    FsId("devtmpfs:p4-r2".into()),
                    53,
                    Box::new(|| (1, 0)),
                    dev_backend,
                ))
            }
        };
        let gui_reg = Rc::clone(&dev_fs.backend().inner().registry);
        let tun_reg = Rc::clone(&dev_fs.backend().registry);
        let proc_table = Rc::new(RefCell::new(LocalProcessTable::new(
            InstanceIdentity {
                instance: "p4-r2".into(),
                host: HOST_LABEL.into(),
            },
            1,
        )));
        proc_table.borrow_mut().boot_init(HOST_LABEL, 1).unwrap();

        let actor = KernelActor {
            instance_id: "p4-r2".into(),
            state_dir: dir.to_path_buf(),
            release: None,
            boot_profile: NativeBootProfile::default(),
            vfs,
            proc_table,
            accounts: LocalAccountStore::new(),
            head_store: Rc::clone(&hs),
            pack_store: Rc::clone(&ps),
            cowfs_mounts: Rc::new(RefCell::new(Vec::new())),
            raw_cowfs_mounts: Rc::new(RefCell::new(Vec::new())),
            dm_cowfs_mounts: Rc::new(RefCell::new(Vec::new())),
            detached_dm_cowfs_to_close: Rc::new(RefCell::new(Vec::new())),
            #[cfg(test)]
            fail_detached_dm_close_clean: Cell::new(None),
            root_cowfs: Rc::new(RefCell::new(None)),
            root_block_fs: Rc::new(RefCell::new(None)),
            esp_volume: Rc::new(RefCell::new(None)),
            root_volume_uuid: Rc::new(RefCell::new(None)),
            sysroot_pin_ctx: NativeSysrootPinContext::default(),
            ext: crate::ext_ctl::NativeExtController::default(),
            homed: crate::homed_ctl::NativeHomedController::default(),
            boot_ctl: crate::boot_ctl::NativeBootCtlController::new(dir.to_path_buf()),
            tpm_ctl: crate::tpm_ctl::NativeTpmCtlController::software_only(dir.to_path_buf()),
            homed_sudo_timestamps: HashMap::new(),
            stage2_amutable_applied: false,
            boot_volatile_mode: false,
            stage1_extra_fs: None,
            dev_fs,
            dev_pts: Rc::new(DevPtsFs::new(
                FsId("devpts:p4-r2".into()),
                54,
                Box::new(|| (1, 0)),
                DefaultDeviceBackend,
            )),
            vblk: Rc::new(VblkRegistry::new()),
            loop_reg,
            gui_reg,
            gui_caller,
            _headless_gui: headless_gui,
            gui_state: crate::gui_host::NativeGuiState::default(),
            tun_reg,
            overlay,
            socks: UnixSocketTable::new(),
            mount_host: MountHostServer::new(),
            kubelet_host: crate::kubelet::KubeletHostServer::new(),
            netd_host: crate::netd::NetdHostServer::default(),
            export_bridge: NativeExportBridge::default(),
            exportd_pids: HashSet::new(),
            exportd_sha384: None,
            init_pids: HashSet::new(),
            init_sha384: None,
            kubelet_pids: HashSet::new(),
            kubelet_sha384: None,
            netd_pids: HashSet::new(),
            netd_sha384: None,
            trusted_gui_digests: HashMap::new(),
            verified_gui_images: HashMap::new(),
            gui_unit_images: HashMap::new(),
            sig_ctrls: Rc::new(RefCell::new(HashMap::new())),
            cgroup_rt: NativeCgroupRuntime::new(),
            io_pace: Rc::new(NativeIoPaceControl::default()),
            rights_side_table: HashMap::new(),
            next_rights_handle: 1,
            wake,
            ptys,
            clock: clk,
            concurrency: crate::io_uring_actor::NativeConcurrencyRuntime::new(),
            closed: false,
        };
        (actor, hs, ps)
    }

    fn make_argon2id_phc(password: &str, salt: [u8; 16]) -> String {
        let kdf = os_luks2::kdf::KdfParams::Argon2id {
            time: 1,
            memory_kib: 47_104,
            cpus: 1,
        };
        let dk = os_luks2::kdf::derive_key(
            password.as_bytes(),
            &salt,
            &kdf,
            32,
            &os_luks2::kdf::KdfLimits::default(),
        )
        .unwrap();
        let salt_b64 =
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD_NO_PAD, salt);
        let dk_b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD_NO_PAD, &dk);
        format!("$argon2id$v=19$m=47104,t=1,p=1${salt_b64}${dk_b64}")
    }

    fn make_homed_signer(
        seed_byte: u8,
        revoked: bool,
    ) -> (
        ml_dsa::SigningKey<ml_dsa::MlDsa87>,
        abi::homed::HomedSignerKey,
    ) {
        let dsa_seed = ml_dsa::B32::from([seed_byte; 32]);
        let sk = ml_dsa::SigningKey::<ml_dsa::MlDsa87>::from_seed(&dsa_seed);
        let pk = ml_dsa::Keypair::verifying_key(&sk).encode().to_vec();
        let key_id = crate::homed_seam::ml_dsa_87_key_id_hex(&pk);
        let signer = abi::homed::HomedSignerKey {
            key_id,
            alg: abi::homed::HOMED_SIG_ALG_ML_DSA_87.into(),
            public_key_b64: base64::Engine::encode(
                &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                &pk,
            ),
            label: Some(format!("signer-{seed_byte}")),
            revoked,
        };
        (sk, signer)
    }

    fn sign_homed_record(
        sk: &ml_dsa::SigningKey<ml_dsa::MlDsa87>,
        key_id: &str,
        record: abi::homed::HomedRecord,
        privileged: Option<abi::homed::HomedPrivileged>,
    ) -> abi::homed::SignedHomedRecord {
        let transcript = abi::homed::encode_homed_record_transcript(&record).unwrap();
        let sig_bytes = sk
            .expanded_key()
            .sign_deterministic(
                &transcript,
                abi::homed::SIGNING_DOMAIN_HOMED_RECORD_V1.as_bytes(),
            )
            .unwrap()
            .encode()
            .to_vec();
        abi::homed::SignedHomedRecord {
            record,
            privileged,
            signature: abi::homed::HomedSignature {
                alg: abi::homed::HOMED_SIG_ALG_ML_DSA_87.into(),
                signer_key_id: key_id.to_string(),
                sig_b64: base64::Engine::encode(
                    &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                    &sig_bytes,
                ),
            },
        }
    }

    fn make_alice_record(
        revision: u64,
        real_name: &str,
        uid: u32,
        member_of: Vec<&str>,
        shell: &str,
        phc: String,
    ) -> (abi::homed::HomedRecord, abi::homed::HomedPrivileged) {
        let priv_sec = abi::homed::HomedPrivileged {
            hashed_password: vec![phc],
        };
        let priv_hash = crate::homed_seam::compute_privileged_hash_sha384(&priv_sec).unwrap();
        let record = abi::homed::HomedRecord {
            format: abi::homed::HOMED_RECORD_FORMAT.into(),
            version: abi::homed::HOMED_RECORD_VERSION,
            user_name: "alice".into(),
            uid,
            gid: 60001,
            real_name: real_name.into(),
            home_directory: "/home/alice".into(),
            shell: shell.into(),
            member_of: member_of.into_iter().map(String::from).collect(),
            environment: Vec::new(),
            storage: abi::homed::HomedStorage::Luks2 {
                image_path: "/home/alice.home".into(),
                luks_uuid: "11111111-2222-4333-8444-555555555555".into(),
                luks_cipher: abi::homed::HOMED_LUKS_CIPHER.into(),
                luks_volume_key_size: abi::homed::HOMED_LUKS_VOLUME_KEY_SIZE,
            },
            quota_bytes: None,
            pqc_pubkey_b64: None,
            privileged_hash_sha384: priv_hash,
            revision,
            last_change_usec: 1_700_000_000_000_000 + revision,
        };
        (record, priv_sec)
    }

    #[test]
    fn phase4_r2_b1_b5_login_bootstrap_gate_and_open_stat() {
        let dir = unique_test_dir("b1-b5");
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let root_mem = Rc::new(MemFs::new(
                FsId("mem:b1-b5".into()),
                701,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let mut rcred = Cred::root();
            rcred.umask = 0;
            for d in ["etc", "dev", "run"] {
                root_mem
                    .mkdir(&rcred, &root_mem.root(), d, 0o755)
                    .await
                    .unwrap();
            }
            let (mut actor, _, _) = build_minimal_actor(
                &dir,
                Rc::new(MountBacking::new(
                    root_mem as Rc<dyn Filesystem>,
                    FsType::TmpFs,
                )),
                None,
            )
            .await;

            // Mount `/dev` with `ext-ctl` and `homed-ctl`.
            actor
                .vfs
                .mount_on_namespace(
                    &actor.vfs.system_namespace(),
                    &rcred,
                    Rc::new(MountBacking::new(
                        Rc::clone(&actor.dev_fs) as Rc<dyn Filesystem>,
                        FsType::DevTmpFs,
                    )),
                    None,
                    "devtmpfs",
                    "/dev",
                    MountFlags::default(),
                    0,
                    None,
                )
                .await
                .unwrap();

            write_file_on_vfs(
                &actor.vfs,
                "/etc/passwd",
                AMUTABLE_ROOT_ONLY_PASSWD.as_bytes(),
                0o644,
            )
            .await
            .unwrap();
            write_file_on_vfs(
                &actor.vfs,
                "/etc/group",
                AMUTABLE_ROOT_ONLY_GROUP.as_bytes(),
                0o644,
            )
            .await
            .unwrap();
            write_file_on_vfs(
                &actor.vfs,
                "/etc/shadow",
                AMUTABLE_ROOT_ONLY_SHADOW.as_bytes(),
                0o600,
            )
            .await
            .unwrap();

            let guest_fds = BTreeMap::new();
            let mut opened = HashMap::new();

            // B1.1: Unprivileged PID 2 (`uid 60001`) calling passwordless root Login MUST fail EACCES!
            actor.vfs.fork_process(1, 2, 0).unwrap();
            actor
                .vfs
                .set_cred(
                    2,
                    Cred {
                        identity: Identity {
                            id: 60001,
                            group: 60001,
                            groups: BTreeSet::from([60001]),
                        },
                        umask: 0o022,
                        token: None,
                    },
                )
                .unwrap();
            let unpriv_res = actor
                .eval_single_call(
                    2,
                    0,
                    Call::Login {
                        username: "root".into(),
                        password: String::new(),
                        force: false,
                    },
                    &guest_fds,
                    &mut opened,
                )
                .await
                .into_result();
            assert_eq!(unpriv_res.unwrap_err().errno, Errno::EACCES);
            assert_eq!(actor.vfs.process_cred(2).unwrap().identity.id, 60001);

            // B1.2: Unprivileged PID 2 with `force: true` MUST fail EPERM!
            let force_unpriv = actor
                .eval_single_call(
                    2,
                    1,
                    Call::Login {
                        username: "root".into(),
                        password: String::new(),
                        force: true,
                    },
                    &guest_fds,
                    &mut opened,
                )
                .await
                .into_result();
            assert_eq!(force_unpriv.unwrap_err().errno, Errno::EPERM);

            // B1.3: Container / unshared mount-ns PID 3 (`CLONE_NEWNS`, even `uid 0`) MUST fail EACCES!
            actor
                .vfs
                .fork_process(1, 3, abi::unshare_flags::CLONE_NEWNS)
                .unwrap();
            let container_res = actor
                .eval_single_call(
                    3,
                    2,
                    Call::Login {
                        username: "root".into(),
                        password: String::new(),
                        force: false,
                    },
                    &guest_fds,
                    &mut opened,
                )
                .await
                .into_result();
            assert_eq!(container_res.unwrap_err().errno, Errno::EACCES);

            // B1.4: Host-namespace `uid 0` PID 1 passwordless root bootstrap succeeds!
            let host_root_res = actor
                .eval_single_call(
                    1,
                    3,
                    Call::Login {
                        username: "root".into(),
                        password: String::new(),
                        force: false,
                    },
                    &guest_fds,
                    &mut opened,
                )
                .await
                .into_result()
                .expect("host uid 0 local bootstrap must succeed");
            assert_eq!(host_root_res["uid"], 0);

            // B5.1: `Call::Open` on `/dev/ext-ctl` includes `stat` with `S_IFCHR` + `rdev == "ext-ctl"`.
            let open_ext = actor
                .eval_single_call(
                    1,
                    10,
                    Call::Open {
                        path: "/dev/ext-ctl".into(),
                        flags: abi::O_RDONLY,
                        mode: 0,
                        size: None,
                        sha256: None,
                        version: None,
                    },
                    &guest_fds,
                    &mut opened,
                )
                .await
                .into_result()
                .expect("Call::Open /dev/ext-ctl");
            let ext_st: abi::Stat = serde_json::from_value(open_ext["stat"].clone())
                .expect("Call::Open response must contain abi::Stat under 'stat'");
            assert_eq!(ext_st.mode & abi::S_IFMT, abi::S_IFCHR);
            assert_eq!(ext_st.rdev.as_deref(), Some(crate::ext_ctl::EXT_CTL_RDEV));
            let ext_kfd = opened.remove(&10).unwrap();
            actor.vfs.close(1, ext_kfd).await.unwrap();

            // B5.2: `Call::OpenAt` on `/dev/homed-ctl` includes `stat` with `S_IFCHR` + `rdev == "homed-ctl"`.
            let openat_homed = actor
                .eval_single_call(
                    1,
                    11,
                    Call::OpenAt {
                        dirfd: FdRef::Fd(abi::OS_FD_ROOT as u32),
                        path: "/dev/homed-ctl".into(),
                        flags: abi::O_RDONLY,
                        mode: 0,
                    },
                    &guest_fds,
                    &mut opened,
                )
                .await
                .into_result()
                .expect("Call::OpenAt /dev/homed-ctl");
            let homed_st: abi::Stat = serde_json::from_value(openat_homed["stat"].clone())
                .expect("Call::OpenAt response must contain abi::Stat under 'stat'");
            assert_eq!(homed_st.mode & abi::S_IFMT, abi::S_IFCHR);
            assert_eq!(
                homed_st.rdev.as_deref(),
                Some(crate::homed_ctl::HOMED_CTL_RDEV)
            );
            let homed_kfd = opened.remove(&11).unwrap();
            actor.vfs.close(1, homed_kfd).await.unwrap();
        }));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn phase4_r2_b2_b3_b4_h4_h6_homed_luks2_integrity_self_passwd_export_import_enroll() {
        let dir = unique_test_dir("homed-r2");
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let clk: Rc<dyn Fn() -> Timespec> = Rc::new(now_timespec);
            let clk_pair: Rc<dyn Fn() -> (u64, u32)> = Rc::new(|| {
                let t = now_timespec();
                (t.sec, t.nsec)
            });
            let root_mem = Rc::new(MemFs::new(
                FsId("mem:homed-r2".into()),
                711,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let mut rcred = Cred::root();
            rcred.umask = 0;
            for d in ["etc", "dev", "home", "run", "tmp"] {
                root_mem.mkdir(&rcred, &root_mem.root(), d, 0o755).await.unwrap();
            }
            let factory = Rc::new(DefaultFilesystemFactory::new(clk_pair));
            let vfs = Vfs::boot(
                "homed-r2",
                Rc::new(MountBacking::new(root_mem as Rc<dyn Filesystem>, FsType::TmpFs)),
                "tmpfs",
                factory,
            )
            .await
            .unwrap();
            #[allow(clippy::arc_with_non_send_sync)]
            let dm_reg = Arc::new(DmCryptRegistry::new());
            let (_overlay, tun_sink) =
                NativeOverlayRuntime::new(NativeOverlayConfig::default(), WakeBus::new());
            let dev_backend = build_native_dev_backend_with_vblk_and_dm(
                LoopRegistry::new(),
                GuiDeviceRegistry::new(
                    Rc::new(HeadlessHostAdapter::default()),
                    Rc::new(Cell::new(None)),
                ),
                Rc::new(VblkRegistry::new()),
                Rc::new(TunRegistry::new(tun_sink, Rc::new(Cell::new(None)))),
                Arc::clone(&dm_reg),
            );
            let dev_fs = Rc::new(DevTmpFs::new(
                FsId("devtmpfs:homed-r2".into()),
                712,
                Box::new(|| (1, 0)),
                dev_backend,
            ));
            let _ = dev_fs.register_dm_devices();
            dm_reg.attach_devfs(Rc::clone(&dev_fs) as Rc<dyn DmNodeManager>);
            vfs.mount_on_namespace(
                &vfs.system_namespace(),
                &rcred,
                Rc::new(MountBacking::new(
                    Rc::clone(&dev_fs) as Rc<dyn Filesystem>,
                    FsType::DevTmpFs,
                )),
                None,
                "devtmpfs",
                "/dev",
                MountFlags::default(),
                0,
                None,
            )
            .await
            .unwrap();
            // R2-H2: `/dev/homed-ctl` is `0o644` (`DevTmpFs` default) and `HOMED_IOC_PASSWD` is
            // strictly `uid == 0`.
            let dev_st = vfs
                .statat(1, StartAnchor::Root, "/dev/homed-ctl", false)
                .await
                .unwrap();
            assert_eq!(dev_st.mode & 0o777, 0o644);

            let mut homed_ctl = crate::homed_ctl::NativeHomedController::default();
            let (sk, signer1) = make_homed_signer(0x31, false);
            homed_ctl.signers.add_signer_key(&signer1).unwrap();

            let homed_rw = vfs
                .openat(1, StartAnchor::Root, "/dev/homed-ctl", abi::O_RDWR, 0)
                .await
                .unwrap();

            // B2: `HOMED_IOC_CREATE` rejects passphrase mismatching `privileged.hashed_password`!
            let pw1 = "alpha-passphrase-1";
            let phc1 = make_argon2id_phc(pw1, [0x11u8; 16]);
            let (rec1, priv1) = make_alice_record(1, "Alice One", 60001, vec!["wheel"], "/bin/sh", phc1.clone());
            let signed1 = sign_homed_record(&sk, &signer1.key_id, rec1, Some(priv1));
            let bad_create = homed_ctl
                .handle_ioctl(
                    &vfs,
                    &dm_reg,
                    1,
                    homed_rw,
                    abi::homed::HOMED_IOC_CREATE,
                    json!({
                        "signed_record": signed1,
                        "passphrase": "wrong-initial-passphrase",
                        "activate": true,
                    }),
                    Rc::clone(&clk),
                    false,
                    |_| false,
                    |_| {},
                )
                .await
                .expect_err("CREATE must reject passphrase != PHC hash");
            assert_eq!(bad_create.errno, Errno::EACCES);

            // Valid `HOMED_IOC_CREATE` succeeds & mounts `16 MiB` LUKS2 `.home` (data_offset = 1 MiB).
            homed_ctl
                .handle_ioctl(
                    &vfs,
                    &dm_reg,
                    1,
                    homed_rw,
                    abi::homed::HOMED_IOC_CREATE,
                    json!({
                        "signed_record": signed1,
                        "passphrase": pw1,
                        "activate": true,
                    }),
                    Rc::clone(&clk),
                    false,
                    |_| false,
                    |_| {},
                )
                .await
                .expect("HOMED_IOC_CREATE");

            // Write 64 KiB of non-trivial payload into encrypted CowFS (stored at offset >= 1 MiB!).
            let payload: Vec<u8> = (0u32..16384).flat_map(|i| i.to_le_bytes()).collect();
            write_file_on_vfs(&vfs, "/home/alice/big.bin", &payload, 0o600)
                .await
                .unwrap();

            // B2: `HOMED_IOC_UPDATE` rejects rollback (`rev 1`), immutable `uid` change, and bad `privileged_hash_sha384`.
            let (bad_uid_rec, _) = make_alice_record(2, "Alice BadUid", 60099, vec!["wheel"], "/bin/sh", phc1.clone());
            let bad_uid_signed = sign_homed_record(&sk, &signer1.key_id, bad_uid_rec, None);
            assert_eq!(
                homed_ctl
                    .handle_ioctl(
                        &vfs,
                        &dm_reg,
                        1,
                        homed_rw,
                        abi::homed::HOMED_IOC_UPDATE,
                        json!({ "signed_record": bad_uid_signed }),
                        Rc::clone(&clk),
                        false,
                        |_| false,
                        |_| {},
                    )
                    .await
                    .unwrap_err()
                    .errno,
                Errno::EACCES
            );
            let (bad_hash_rec, _) = make_alice_record(
                2,
                "Alice BadHash",
                60001,
                vec!["wheel"],
                "/bin/sh",
                make_argon2id_phc("different-secret", [0x22u8; 16]),
            );
            let bad_hash_signed = sign_homed_record(&sk, &signer1.key_id, bad_hash_rec, None);
            assert_eq!(
                homed_ctl
                    .handle_ioctl(
                        &vfs,
                        &dm_reg,
                        1,
                        homed_rw,
                        abi::homed::HOMED_IOC_UPDATE,
                        json!({ "signed_record": bad_hash_signed }),
                        Rc::clone(&clk),
                        false,
                        |_| false,
                        |_| {},
                    )
                    .await
                    .unwrap_err()
                    .errno,
                Errno::EPERM
            );

            // B3 + B2: Valid `HOMED_IOC_UPDATE` (rev 2) updates ONLY dual-header window (`<= 131_072` B),
            // leaving live encrypted CowFS payload at >= 1 MiB 100% intact!
            let (rec2, _) = make_alice_record(2, "Alice Two", 60001, vec!["wheel"], "/bin/sh", phc1.clone());
            let signed2 = sign_homed_record(&sk, &signer1.key_id, rec2, None);
            let upd = homed_ctl
                .handle_ioctl(
                    &vfs,
                    &dm_reg,
                    1,
                    homed_rw,
                    abi::homed::HOMED_IOC_UPDATE,
                    json!({ "signed_record": signed2 }),
                    Rc::clone(&clk),
                    false,
                    |_| false,
                    |_| {},
                )
                .await
                .expect("HOMED_IOC_UPDATE rev 2");
            assert_eq!(upd["user"]["revision"], 2);
            assert_eq!(upd["user"]["real_name"], "Alice Two");
            assert_eq!(
                read_vfs_file_as_root(&vfs, "/home/alice/big.bin").await.unwrap(),
                payload
            );
            // Rollback (re-sending rev 2) MUST fail EACCES!
            assert_eq!(
                homed_ctl
                    .handle_ioctl(
                        &vfs,
                        &dm_reg,
                        1,
                        homed_rw,
                        abi::homed::HOMED_IOC_UPDATE,
                        json!({ "signed_record": signed2 }),
                        Rc::clone(&clk),
                        false,
                        |_| false,
                        |_| {},
                    )
                    .await
                    .unwrap_err()
                    .errno,
                Errno::EACCES
            );

            // R2-H2 + R2-B2: Non-root `HOMED_IOC_PASSWD` is strictly rejected (`EACCES` on O_RDWR
            // open against `0o644` `/dev/homed-ctl`, `EBADF` on `O_RDONLY`, AND `EPERM` even if a
            // non-root caller holds an `O_RDWR` descriptor); root (`uid == 0`) 3-phase rotation
            // succeeds, revokes sudo for uid 60001, and preserves CowFS payload!
            vfs.fork_process(1, 2, 0).unwrap();
            vfs.set_cred(
                2,
                Cred {
                    identity: Identity {
                        id: 60001,
                        group: 60001,
                        groups: BTreeSet::from([60001]),
                    },
                    umask: 0o022,
                    token: None,
                },
            )
            .unwrap();

            let pw2 = "beta-passphrase-2";
            let phc2 = make_argon2id_phc(pw2, [0x33u8; 16]);
            let (rec3_ok, priv3_ok) = make_alice_record(
                3,
                "Alice Two",
                60001,
                vec!["wheel"],
                "/bin/sh",
                phc2.clone(),
            );
            let signed3_ok = sign_homed_record(&sk, &signer1.key_id, rec3_ok, Some(priv3_ok));

            // Non-root cannot open `0o644` `/dev/homed-ctl` with `O_RDWR` -> EACCES.
            assert_eq!(
                vfs.openat(2, StartAnchor::Root, "/dev/homed-ctl", abi::O_RDWR, 0)
                    .await
                    .unwrap_err(),
                Errno::EACCES
            );

            // Non-root `HOMED_IOC_PASSWD` on O_RDONLY fd -> EBADF.
            let p2_ro = vfs
                .openat(2, StartAnchor::Root, "/dev/homed-ctl", abi::O_RDONLY, 0)
                .await
                .unwrap();
            assert_eq!(
                homed_ctl
                    .handle_ioctl(
                        &vfs,
                        &dm_reg,
                        2,
                        p2_ro,
                        abi::homed::HOMED_IOC_PASSWD,
                        json!({
                            "user_name": "alice",
                            "old_passphrase": pw1,
                            "new_passphrase": pw2,
                            "signed_record": signed3_ok,
                        }),
                        Rc::clone(&clk),
                        false,
                        |_| false,
                        |_| {},
                    )
                    .await
                    .unwrap_err()
                    .errno,
                Errno::EBADF
            );
            vfs.close(2, p2_ro).await.unwrap();

            // Even if `/dev/homed-ctl` is temporarily widened to `0o666` so uid 60001 acquires an
            // `O_RDWR` fd, `HOMED_IOC_PASSWD` MUST still return `EPERM` (`R2-H2`).
            vfs.setattrat(
                1,
                StartAnchor::Root,
                "/dev/homed-ctl",
                &SetAttr {
                    mode: Some(0o666),
                    ..SetAttr::default()
                },
                false,
            )
            .await
            .unwrap();
            let p2_rw = vfs
                .openat(2, StartAnchor::Root, "/dev/homed-ctl", abi::O_RDWR, 0)
                .await
                .unwrap();
            assert_eq!(
                homed_ctl
                    .handle_ioctl(
                        &vfs,
                        &dm_reg,
                        2,
                        p2_rw,
                        abi::homed::HOMED_IOC_PASSWD,
                        json!({
                            "user_name": "alice",
                            "old_passphrase": pw1,
                            "new_passphrase": pw2,
                            "signed_record": signed3_ok,
                        }),
                        Rc::clone(&clk),
                        false,
                        |_| false,
                        |_| {},
                    )
                    .await
                    .unwrap_err()
                    .errno,
                Errno::EPERM
            );
            vfs.close(2, p2_rw).await.unwrap();
            vfs.setattrat(
                1,
                StartAnchor::Root,
                "/dev/homed-ctl",
                &SetAttr {
                    mode: Some(0o644),
                    ..SetAttr::default()
                },
                false,
            )
            .await
            .unwrap();

            // Root (`uid == 0`) 3-phase `HOMED_IOC_PASSWD` succeeds, revokes sudo for uid 60001,
            // and preserves CowFS payload (`R2-B2` / `R2-H2`)!
            let revoked_uid = Rc::new(Cell::new(None));
            let rev_cb = Rc::clone(&revoked_uid);
            let pw_resp = homed_ctl
                .handle_ioctl(
                    &vfs,
                    &dm_reg,
                    1,
                    homed_rw,
                    abi::homed::HOMED_IOC_PASSWD,
                    json!({
                        "user_name": "alice",
                        "old_passphrase": pw1,
                        "new_passphrase": pw2,
                        "signed_record": signed3_ok,
                    }),
                    Rc::clone(&clk),
                    false,
                    |_| false,
                    move |uid| rev_cb.set(Some(uid)),
                )
                .await
                .expect("root HOMED_IOC_PASSWD must succeed");
            assert_eq!(pw_resp["revision"], 3);
            assert_eq!(revoked_uid.get(), Some(60001));
            assert_eq!(
                read_vfs_file_as_root(&vfs, "/home/alice/big.bin").await.unwrap(),
                payload
            );

            // Deactivate `alice` -> `HOMED_IOC_UPDATE` on inactive user MUST return EBUSY (`B2`).
            homed_ctl
                .handle_ioctl(
                    &vfs,
                    &dm_reg,
                    1,
                    homed_rw,
                    abi::homed::HOMED_IOC_DEACTIVATE,
                    json!({ "user_name": "alice" }),
                    Rc::clone(&clk),
                    false,
                    |_| false,
                    |_| {},
                )
                .await
                .expect("deactivate alice");
            let (rec4, _) = make_alice_record(4, "Alice Four", 60001, vec!["wheel"], "/bin/sh", phc2.clone());
            let signed4 = sign_homed_record(&sk, &signer1.key_id, rec4, None);
            assert_eq!(
                homed_ctl
                    .handle_ioctl(
                        &vfs,
                        &dm_reg,
                        1,
                        homed_rw,
                        abi::homed::HOMED_IOC_UPDATE,
                        json!({ "signed_record": signed4 }),
                        Rc::clone(&clk),
                        false,
                        |_| false,
                        |_| {},
                    )
                    .await
                    .unwrap_err()
                    .errno,
                Errno::EBUSY
            );

            // B3 verification: Old passphrase fails `EACCES`; new passphrase unlocks & 64 KiB payload is 100% intact!
            assert_eq!(
                homed_ctl
                    .handle_ioctl(
                        &vfs,
                        &dm_reg,
                        1,
                        homed_rw,
                        abi::homed::HOMED_IOC_ACTIVATE,
                        json!({ "user_name": "alice", "passphrase": pw1 }),
                        Rc::clone(&clk),
                        false,
                        |_| false,
                        |_| {},
                    )
                    .await
                    .unwrap_err()
                    .errno,
                Errno::EACCES
            );
            homed_ctl
                .handle_ioctl(
                    &vfs,
                    &dm_reg,
                    1,
                    homed_rw,
                    abi::homed::HOMED_IOC_ACTIVATE,
                    json!({ "user_name": "alice", "passphrase": pw2 }),
                    Rc::clone(&clk),
                    false,
                    |_| false,
                    |_| {},
                )
                .await
                .expect("reactivate with new password after UPDATE + PASSWD");
            assert_eq!(
                read_vfs_file_as_root(&vfs, "/home/alice/big.bin").await.unwrap(),
                payload,
                "B3: CowFS payload starting at data_offset=1MiB MUST NOT be corrupted by UPDATE/PASSWD!"
            );

            // H6: Atomic `HOMED_IOC_EXPORT` + validated `HOMED_IOC_IMPORT` (`NOREPLACE`, alignment, roundtrip).
            homed_ctl
                .handle_ioctl(
                    &vfs,
                    &dm_reg,
                    1,
                    homed_rw,
                    abi::homed::HOMED_IOC_DEACTIVATE,
                    json!({ "user_name": "alice" }),
                    Rc::clone(&clk),
                    false,
                    |_| false,
                    |_| {},
                )
                .await
                .unwrap();
            let exp_resp = homed_ctl
                .handle_ioctl(
                    &vfs,
                    &dm_reg,
                    1,
                    homed_rw,
                    abi::homed::HOMED_IOC_EXPORT,
                    json!({ "user_name": "alice", "dest_path": "/tmp/alice-export.home" }),
                    Rc::clone(&clk),
                    false,
                    |_| false,
                    |_| {},
                )
                .await
                .expect("HOMED_IOC_EXPORT");
            assert_eq!(exp_resp["bytes_written"], 16 * 1024 * 1024);

            // Import with `overwrite: false` onto existing `/home/alice.home` -> `EEXIST` (`NOREPLACE`).
            assert_eq!(
                homed_ctl
                    .handle_ioctl(
                        &vfs,
                        &dm_reg,
                        1,
                        homed_rw,
                        abi::homed::HOMED_IOC_IMPORT,
                        json!({
                            "src_path": "/tmp/alice-export.home",
                            "overwrite": false,
                        }),
                        Rc::clone(&clk),
                        false,
                        |_| false,
                        |_| {},
                    )
                    .await
                    .unwrap_err()
                    .errno,
                Errno::EEXIST
            );
            // Import of unaligned corrupt file -> `EINVAL`.
            write_file_on_vfs(&vfs, "/tmp/bad.home", b"not-aligned", 0o600)
                .await
                .unwrap();
            assert_eq!(
                homed_ctl
                    .handle_ioctl(
                        &vfs,
                        &dm_reg,
                        1,
                        homed_rw,
                        abi::homed::HOMED_IOC_IMPORT,
                        json!({ "src_path": "/tmp/bad.home", "overwrite": true }),
                        Rc::clone(&clk),
                        false,
                        |_| false,
                        |_| {},
                    )
                    .await
                    .unwrap_err()
                    .errno,
                Errno::EINVAL
            );
            // Remove + re-import exported image + activate -> payload STILL intact!
            homed_ctl
                .handle_ioctl(
                    &vfs,
                    &dm_reg,
                    1,
                    homed_rw,
                    abi::homed::HOMED_IOC_REMOVE,
                    json!({ "user_name": "alice", "purge_storage": true }),
                    Rc::clone(&clk),
                    false,
                    |_| false,
                    |_| {},
                )
                .await
                .unwrap();
            homed_ctl
                .handle_ioctl(
                    &vfs,
                    &dm_reg,
                    1,
                    homed_rw,
                    abi::homed::HOMED_IOC_IMPORT,
                    json!({ "src_path": "/tmp/alice-export.home", "overwrite": false }),
                    Rc::clone(&clk),
                    false,
                    |_| false,
                    |_| {},
                )
                .await
                .expect("HOMED_IOC_IMPORT valid exported image");
            homed_ctl
                .handle_ioctl(
                    &vfs,
                    &dm_reg,
                    1,
                    homed_rw,
                    abi::homed::HOMED_IOC_ACTIVATE,
                    json!({ "user_name": "alice", "passphrase": pw2 }),
                    Rc::clone(&clk),
                    false,
                    |_| false,
                    |_| {},
                )
                .await
                .expect("activate re-imported alice");
            assert_eq!(
                read_vfs_file_as_root(&vfs, "/home/alice/big.bin").await.unwrap(),
                payload
            );

            // H4: `HOMED_IOC_ENROLL_SIGNER` rejects volatile mode (`EROFS`), RO ESP (`EROFS`),
            // and cap overflow (`ENOSPC`) WITHOUT mutating in-memory `self.signers`!
            let (_, signer2) = make_homed_signer(0x44, false);
            let before_count = homed_ctl.signers.len();
            assert_eq!(
                homed_ctl
                    .handle_ioctl(
                        &vfs,
                        &dm_reg,
                        1,
                        homed_rw,
                        abi::homed::HOMED_IOC_ENROLL_SIGNER,
                        json!({ "signer": signer2 }),
                        Rc::clone(&clk),
                        true, // volatile_mode = true!
                        |_| false,
                        |_| {},
                    )
                    .await
                    .unwrap_err()
                    .errno,
                Errno::EROFS
            );
            assert_eq!(homed_ctl.signers.len(), before_count);

            // Attach a ReadOnly CowFs ESP -> `EROFS` without mutating `signers`.
            let hs = Rc::new(NativeSqliteHeadStore::open(&dir).unwrap());
            let ps = Rc::new(NativePackStore::open(&dir).unwrap());
            let (esp_rw, _) = open_or_create_native_esp_with_mode(
                Rc::clone(&hs),
                Rc::clone(&ps),
                None,
                "3",
                Rc::clone(&clk),
                NativeEspSeed::default(),
                None,
                false,
            )
            .await
            .unwrap();
            esp_rw.close_clean().await.unwrap();
            let (esp_ro, _) = open_or_create_native_esp_with_mode(
                Rc::clone(&hs),
                Rc::clone(&ps),
                None,
                "3",
                Rc::clone(&clk),
                NativeEspSeed::default(),
                None,
                true,
            )
            .await
            .unwrap();
            assert!(esp_ro.is_read_only());
            homed_ctl.esp_fs = Some(Rc::clone(&esp_ro).into());
            assert_eq!(
                homed_ctl
                    .handle_ioctl(
                        &vfs,
                        &dm_reg,
                        1,
                        homed_rw,
                        abi::homed::HOMED_IOC_ENROLL_SIGNER,
                        json!({ "signer": signer2 }),
                        Rc::clone(&clk),
                        false,
                        |_| false,
                        |_| {},
                    )
                    .await
                    .unwrap_err()
                    .errno,
                Errno::EROFS
            );
            assert_eq!(homed_ctl.signers.len(), before_count);
            esp_ro.close_clean().await.unwrap();

            // Attach RW CowFs ESP -> commit succeeds and updates `self.signers`; cap overflow -> `ENOSPC`!
            let (esp_rw2, _) = open_or_create_native_esp_with_mode(
                Rc::clone(&hs),
                Rc::clone(&ps),
                None,
                "3",
                Rc::clone(&clk),
                NativeEspSeed::default(),
                None,
                false,
            )
            .await
            .unwrap();
            homed_ctl.esp_fs = Some(Rc::clone(&esp_rw2).into());
            homed_ctl
                .handle_ioctl(
                    &vfs,
                    &dm_reg,
                    1,
                    homed_rw,
                    abi::homed::HOMED_IOC_ENROLL_SIGNER,
                    json!({ "signer": signer2 }),
                    Rc::clone(&clk),
                    false,
                    |_| false,
                    |_| {},
                )
                .await
                .expect("RW ESP enroll signer must succeed");
            assert_eq!(homed_ctl.signers.len(), before_count + 1);
            // Fill up to `MAX_HOMED_SIGNER_PINS` distinct signers and verify next enroll fails `ENOSPC`.
            let mut filler_idx = 0u32;
            while homed_ctl.signers.len() < abi::boot::MAX_HOMED_SIGNER_PINS {
                let mut pk = vec![0xA5u8; os_image::ML_DSA_87_PUBLIC_KEY_LEN];
                pk[0..4].copy_from_slice(&filler_idx.to_le_bytes());
                filler_idx += 1;
                let kid = crate::homed_seam::ml_dsa_87_key_id_hex(&pk);
                let s = abi::homed::HomedSignerKey {
                    key_id: kid,
                    alg: abi::homed::HOMED_SIG_ALG_ML_DSA_87.into(),
                    public_key_b64: base64::Engine::encode(
                        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                        &pk,
                    ),
                    label: Some(format!("filler-{filler_idx}")),
                    revoked: false,
                };
                homed_ctl.signers.add_signer_key(&s).unwrap();
            }
            assert_eq!(homed_ctl.signers.len(), abi::boot::MAX_HOMED_SIGNER_PINS);
            let (_, overflow_signer) = make_homed_signer(0xFE, false);
            assert_eq!(
                homed_ctl
                    .handle_ioctl(
                        &vfs,
                        &dm_reg,
                        1,
                        homed_rw,
                        abi::homed::HOMED_IOC_ENROLL_SIGNER,
                        json!({ "signer": overflow_signer }),
                        Rc::clone(&clk),
                        false,
                        |_| false,
                        |_| {},
                    )
                    .await
                    .unwrap_err()
                    .errno,
                Errno::ENOSPC
            );

            esp_rw2.close_clean().await.unwrap();
            homed_ctl.commit_and_close_all(&dm_reg).await;
            vfs.close(1, homed_rw).await.unwrap();
        }));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn phase4_r2_b6_b8_h7_h8_h20_h21_early_confext_locked_etc_opt_private_and_volatile_upper() {
        let dir = unique_test_dir("ext-r2");
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            // 1. One shared dual-PQC publisher keypair (ONLY 2 SLH-DSA signatures in this test!).
            let mldsa_seed = [0x37u8; os_image::ML_DSA_87_SEED_LEN];
            let slh_sk: [u8; os_image::SLH_DSA_SHA2_256S_SECRET_KEY_LEN] = os_image::unhex::<128>(
                "1635547392b1d0ef0e2d4c6b8aa9c8e70625446382a1c0dffe1d3c5b7a99b8d7f\
                 61534537291b0cfee0d2c4b6a89a8c7e60524436281a0bfdefd1c3b5a7998b7d\
                 6f51433527190afceed0c2b4a6988a7c6e504234261809fbeddfc1b3a5978970b\
                 a60f68a6b44ee491e7dded3de1eda5ac3d5a4851097cbccd8717961edffc8b",
            )
            .expect("valid test SLH-DSA secret key");
            let mldsa_pk = os_image::mldsa87_public_key_from_seed(&mldsa_seed);
            let slh_pk = os_image::slh_dsa_public_key_from_secret(&slh_sk).unwrap();
            let pub_key_id = "r2-pub-k1".to_string();
            let pin = PublisherPin {
                key_id: pub_key_id.clone(),
                mldsa_87_pk_b64: os_image::b64url_encode(&mldsa_pk),
                slh_dsa_sha2_256s_pk_b64: os_image::b64url_encode(&slh_pk),
                scope: CatalogScope::Private,
                publisher: "r2-pub".into(),
                revoked: false,
            };
            let pins_json = serde_json::to_vec(&vec![pin]).unwrap();
            let now_u64 = now_secs();

            let mk_file = |path: &str, mode: u16, data: &[u8]| CowPackEntry {
                path: path.into(),
                kind: CowPackEntryKind::File(data.to_vec()),
                mode,
                uid: 0,
                gid: 0,
                mtime: Timespec { sec: 0, nsec: 0 },
                xattrs: BTreeMap::new(),
            };
            let build_ddi = |kind: DdiKind, slug: &str, version: &str, entries: &[CowPackEntry]| {
                let (raw, res) =
                    pack_entries_to_cowpack_vec(entries, &CowPackOptions::default()).unwrap();
                let manifest = CatalogDdiManifestV4 {
                    schema_version: os_image::CATALOG_DDI_VERSION,
                    publisher: "r2-pub".into(),
                    scope: CatalogScope::Private,
                    kind,
                    slug: slug.into(),
                    version: version.into(),
                    publisher_key_id: pub_key_id.clone(),
                    key_epoch: 1,
                    root_digest_sha384: res.root_digest.to_hex(),
                    encryption_mode: None,
                    oci_ref: None,
                    volume_id: None,
                    tenant: None,
                    description: None,
                    architecture: Some("wasm32".into()),
                    size_bytes: Some(raw.len() as u64),
                    created_at: Some(now_u64),
                    release_seq: None,
                };
                let manifest_json = serde_json::to_vec(&manifest).unwrap();
                let sig = os_image::sign_catalog_ddi_v4(&manifest_json, &mldsa_seed, &slh_sk).unwrap();
                let sig_json = serde_json::to_vec(&sig).unwrap();
                (raw, manifest_json, sig_json)
            };

            // Dual-signed early+system confext (`10-early`) supplying `/etc/crypttab` + `/etc/early.conf`.
            let (early_raw, early_man, early_sig) = build_ddi(
                DdiKind::Confext,
                "10-early",
                "1.0.0",
                &[
                    mk_file(
                        "/etc/extension-release.d/extension-release.10-early",
                        0o644,
                        b"ID=os\nVERSION_ID=3\nSYSEXT_SCOPE=\"initrd system\"\nARCHITECTURE=wasm32\n",
                    ),
                    mk_file("/etc/crypttab", 0o644, b"var_enc /boot/var.img none luks\n"),
                    mk_file("/etc/early.conf", 0o644, b"from-early-confext=1\n"),
                ],
            );

            // Dual-signed `/opt` + `/usr` sysext (`20-opttools`).
            let (sys_raw, sys_man, sys_sig) = build_ddi(
                DdiKind::Sysext,
                "20-opttools",
                "1.0.0",
                &[
                    mk_file(
                        "/usr/lib/extension-release.d/extension-release.20-opttools",
                        0o644,
                        b"ID=os\nVERSION_ID=3\nSYSEXT_SCOPE=system\nARCHITECTURE=wasm32\n",
                    ),
                    mk_file("/usr/bin/ext-bin", 0o755, b"#!/bin/sh\necho ext\n"),
                    mk_file("/opt/ext/tool", 0o755, b"opt-sysext-tool\n"),
                ],
            );

            // 2. Stage 1 initramfs + `/sysroot` base filesystem + `stage1_extra_fs` (`/.extra/confext`).
            let stage1_mem = Rc::new(MemFs::new(
                FsId("mem:stage1-ext".into()),
                721,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let mut rcred = Cred::root();
            rcred.umask = 0;
            for d in ["sysroot", "run", "dev"] {
                stage1_mem
                    .mkdir(&rcred, &stage1_mem.root(), d, 0o755)
                    .await
                    .unwrap();
            }
            let (mut actor, _, _) = build_minimal_actor(
                &dir,
                Rc::new(MountBacking::new(stage1_mem as Rc<dyn Filesystem>, FsType::TmpFs)),
                None,
            )
            .await;
            actor.boot_volatile_mode = true;
            actor.vfs.set_volatile_overlay_allowed(true);

            // Mount writable `/run` tmpfs in Stage 1 (carried over to `/sysroot/run` across `switch_root`).
            let run_mem = Rc::new(MemFs::new(
                FsId("tmpfs:stage1-run".into()),
                722,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            actor
                .vfs
                .mount_on_namespace(
                    &actor.vfs.system_namespace(),
                    &rcred,
                    Rc::new(MountBacking::new(run_mem as Rc<dyn Filesystem>, FsType::TmpFs)),
                    None,
                    "tmpfs",
                    "/run",
                    MountFlags::default(),
                    0,
                    None,
                )
                .await
                .unwrap();

            // Mount `/sysroot` with base `/etc`, `/usr`, `/opt/private`, `/var`, `/home`, `/root`, `/run`, `/dev`.
            let sysroot_mem = Rc::new(MemFs::new(
                FsId("mem:sysroot-ext".into()),
                723,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let mut wo = OpenOptions::new();
            wo.write(true).create_new(true);
            for d in ["etc", "usr", "opt", "var", "home", "root", "run", "dev", ".extra"] {
                sysroot_mem
                    .mkdir(&rcred, &sysroot_mem.root(), d, 0o755)
                    .await
                    .unwrap();
            }
            let opt_h = sysroot_mem.lookup(&rcred, &sysroot_mem.root(), "opt").await.unwrap().handle;
            sysroot_mem.mkdir(&rcred, &opt_h, "private", 0o755).await.unwrap();
            let etc_h = sysroot_mem.lookup(&rcred, &sysroot_mem.root(), "etc").await.unwrap().handle;
            let os_h = sysroot_mem.mkdir(&rcred, &etc_h, "os", 0o755).await.unwrap().handle;
            sysroot_mem.mkdir(&rcred, &os_h, "homed-keys", 0o755).await.unwrap();
            let trust_h = sysroot_mem.mkdir(&rcred, &etc_h, "os-trust", 0o755).await.unwrap().handle;
            let (_, oh) = sysroot_mem
                .create(&rcred, &trust_h, "publisher-pins.json", 0o644, &wo)
                .await
                .unwrap();
            sysroot_mem.write_at(&oh, &pins_json, WriteAt::Offset(0)).await.unwrap();
            sysroot_mem.release(&oh).await.unwrap();
            let (_, oh) = sysroot_mem
                .create(&rcred, &etc_h, "os-release", 0o644, &wo)
                .await
                .unwrap();
            sysroot_mem
                .write_at(
                    &oh,
                    crate::ext_ctl::UNIFIED_HOST_OS_RELEASE.as_bytes(),
                    WriteAt::Offset(0),
                )
                .await
                .unwrap();
            sysroot_mem.release(&oh).await.unwrap();
            let (_, oh) = sysroot_mem
                .create(&rcred, &etc_h, "base-only.conf", 0o644, &wo)
                .await
                .unwrap();
            sysroot_mem.write_at(&oh, b"base=1\n", WriteAt::Offset(0)).await.unwrap();
            sysroot_mem.release(&oh).await.unwrap();

            let _sysroot_mid = actor
                .vfs
                .mount_on_namespace(
                    &actor.vfs.system_namespace(),
                    &rcred,
                    Rc::new(MountBacking::new(sysroot_mem as Rc<dyn Filesystem>, FsType::TmpFs)),
                    None,
                    "sysroot",
                    "/sysroot",
                    MountFlags {
                        rdonly: true,
                        ..MountFlags::default()
                    },
                    0,
                    None,
                )
                .await
                .unwrap();

            // Populate `stage1_extra_fs` via `build_verified_stage1_extra_memfs` (testing Stage 1
            // `<entry>.extra.d/10-early.{confext.raw,manifest.json,sig.json}` -> `/.extra/confext/10-early.raw`!).
            let sidecar_specs: Vec<(abi::boot::ExtraSidecarEntry, Vec<u8>)> = vec![
                ("10-early.confext.raw", "confext", early_raw.clone()),
                ("10-early.manifest.json", "manifest", early_man.clone()),
                ("10-early.sig.json", "sig", early_sig.clone()),
            ]
            .into_iter()
            .map(|(name, kind, bytes)| {
                (
                    abi::boot::ExtraSidecarEntry {
                        name: name.into(),
                        path: format!("/loader/entries/os-local.conf.extra.d/{name}"),
                        kind: kind.into(),
                        sha384: os_image::digest(&bytes),
                    },
                    bytes,
                )
            })
            .collect();
            let extra_policy = abi::boot::LockedBootPolicy {
                version: abi::boot::LOCKED_BOOT_POLICY_VERSION,
                qualified_id: "local:os-local.conf".into(),
                source: abi::boot::BlsEntrySource::Local,
                entry_id: "os-local.conf".into(),
                uki_sha384: "aa".repeat(48),
                initrd_sha384: None,
                default_cmdline: None,
                expected_root_sha384: None,
                extra_sidecars: sidecar_specs.iter().map(|(e, _)| e.clone()).collect(),
                effective_cmdline: "root=cowfs:UUID=vol-ext-test ro systemd.volatile=yes".into(),
                root_target: abi::boot::RootTarget::CowfsLocal {
                    volume_uuid: Some("vol-ext-test".into()),
                    subvol: "@".into(),
                    read_only: true,
                },
                volatile_mode: true,
                init_path: "/usr/bin/init".into(),
                locked_at_stage: "stage1".into(),
                attempt_id: None,
                sysext_selectors: Vec::new(),
                confext_selectors: Vec::new(),
                homed_signer_pins: Vec::new(),
            };
            let extra_mem = crate::ext_ctl::build_verified_stage1_extra_memfs(
                &sidecar_specs,
                &extra_policy,
                Box::new(|| (1, 0)),
            )
            .await
            .expect("build_verified_stage1_extra_memfs");
            actor.stage1_extra_fs = Some(extra_mem);

            // B8 + H7: Stage 1 early confext verification (with `release = None` -> `empty_v4_trust()`!)
            actor
                .prepare_stage1_sysroot_early_confexts()
                .await
                .expect("Stage 1 early confext verification must succeed");
            let lowers = String::from_utf8(
                read_vfs_file_as_root(&actor.vfs, crate::ext_ctl::EARLY_CONFEXT_LOWERS_PATH)
                    .await
                    .expect("early-confext-lowers must exist"),
            )
            .unwrap();
            assert_eq!(lowers.trim(), "/run/os/early-confexts/10-early/etc");

            // B6 + H20: Stage 1 mounts `/sysroot/etc` volatile overlay via unified `VOLATILE_ETC_DIR`!
            actor.vfs.mkdirat(1, StartAnchor::Root, "/run/os", 0o755).await.ok();
            actor
                .vfs
                .mkdirat(1, StartAnchor::Root, crate::ext_ctl::VOLATILE_ETC_DIR, 0o700)
                .await
                .unwrap();
            actor
                .vfs
                .mkdirat(
                    1,
                    StartAnchor::Root,
                    &format!("{}/upper", crate::ext_ctl::VOLATILE_ETC_DIR),
                    0o700,
                )
                .await
                .unwrap();
            actor
                .vfs
                .mkdirat(
                    1,
                    StartAnchor::Root,
                    &format!("{}/work", crate::ext_ctl::VOLATILE_ETC_DIR),
                    0o700,
                )
                .await
                .unwrap();
            let opts = format!(
                "lowerdir=/run/os/early-confexts/10-early/etc:/sysroot/etc,upperdir={0}/upper,workdir={0}/work",
                crate::ext_ctl::VOLATILE_ETC_DIR
            );
            actor
                .mount_checked(1, "overlay", "/sysroot/etc", Some("overlay"), 0, Some(&opts))
                .await
                .expect("Stage 1 /sysroot/etc overlay mount");

            // B8: `/sysroot/etc/crypttab` from early confext IS visible BEFORE `switch_root`!
            let ct = read_vfs_file_as_root(&actor.vfs, "/sysroot/etc/crypttab")
                .await
                .expect("early confext /sysroot/etc/crypttab must be visible");
            assert!(String::from_utf8_lossy(&ct).contains("var_enc"));

            // B6: Locked `/sysroot/etc/os-release` and `/sysroot/etc/os/homed-keys` return EROFS,
            // while regular `/sysroot/etc/mutable.conf` IS writable in volatile upper!
            assert_eq!(
                actor
                    .vfs
                    .openat(
                        1,
                        StartAnchor::Root,
                        "/sysroot/etc/os-release",
                        abi::O_WRONLY | abi::O_TRUNC,
                        0,
                    )
                    .await
                    .unwrap_err(),
                Errno::EROFS
            );
            assert_eq!(
                actor
                    .vfs
                    .openat(
                        1,
                        StartAnchor::Root,
                        "/sysroot/etc/os/homed-keys/evil.json",
                        abi::O_WRONLY | abi::O_CREAT,
                        0o644,
                    )
                    .await
                    .unwrap_err(),
                Errno::EROFS
            );
            write_file_on_vfs(&actor.vfs, "/sysroot/etc/mutable.conf", b"kept-across-ops=1\n", 0o644)
                .await
                .expect("volatile upper write must succeed");

            // Execute the real `switch_root` sequence: move `/run` -> `/sysroot/run`,
            // `chdir("/sysroot")`, `MS_MOVE "." "/"`, `chroot(".")` (which automatically invokes
            // `apply_stage2_amutable_layout` once PID 1's root points to Stage 2 `/`), `chdir("/")`!
            actor
                .mount_checked(1, "/run", "/sysroot/run", None, mount_flags::MS_MOVE, None)
                .await
                .unwrap();
            actor
                .vfs
                .mount_on_namespace(
                    &actor.vfs.system_namespace(),
                    &rcred,
                    Rc::new(MountBacking::new(
                        Rc::clone(&actor.dev_fs) as Rc<dyn Filesystem>,
                        FsType::DevTmpFs,
                    )),
                    None,
                    "devtmpfs",
                    "/sysroot/dev",
                    MountFlags::default(),
                    0,
                    None,
                )
                .await
                .unwrap();
            actor.vfs.chdir(1, "/sysroot").await.unwrap();
            actor
                .mount_checked(1, ".", "/", None, mount_flags::MS_MOVE, None)
                .await
                .unwrap();
            let (ch_tx, ch_rx) = tokio::sync::oneshot::channel();
            actor
                .handle_cmd(KernelCmd::Chroot {
                    pid: 1,
                    path: ".".into(),
                    reply: ch_tx,
                })
                .await;
            ch_rx
                .await
                .unwrap()
                .expect("switch_root chroot('.') + Stage 2 Amutable layout");
            actor.vfs.chdir(1, "/").await.unwrap();
            assert!(actor.stage2_amutable_applied);

            // B6: Protection & volatile edits survive `switch_root` + Stage 2!
            assert_eq!(
                actor
                    .vfs
                    .openat(
                        1,
                        StartAnchor::Root,
                        "/etc/os-release",
                        abi::O_WRONLY | abi::O_TRUNC,
                        0,
                    )
                    .await
                    .unwrap_err(),
                Errno::EROFS
            );
            assert_eq!(
                read_vfs_file_as_root(&actor.vfs, "/etc/mutable.conf").await.unwrap(),
                b"kept-across-ops=1\n"
            );

            // H21 + H8: Write marker file inside `/opt/private`, stage `/opt`+`/usr` sysext, merge!
            write_file_on_vfs(&actor.vfs, "/opt/private/carrier.txt", b"opt-private-alive", 0o644)
                .await
                .unwrap();
            for (fname, data) in [
                ("/var/lib/extensions/20-opttools_1.0.0.raw", &sys_raw),
                ("/var/lib/extensions/20-opttools_1.0.0.manifest.json", &sys_man),
                ("/var/lib/extensions/20-opttools_1.0.0.sig.json", &sys_sig),
            ] {
                write_file_on_vfs(&actor.vfs, fname, data, 0o644).await.unwrap();
            }
            let ext_rw = actor
                .vfs
                .openat(1, StartAnchor::Root, "/dev/ext-ctl", abi::O_RDWR, 0)
                .await
                .unwrap();
            actor
                .ext
                .handle_ioctl(
                    &actor.vfs,
                    1,
                    ext_rw,
                    abi::ext_ctl::EXT_IOC_MERGE,
                    json!({ "class": "sysext" }),
                    None,
                    Rc::clone(&actor.clock),
                    true,
                    &[],
                    &[],
                    now_u64,
                )
                .await
                .expect("EXT_IOC_MERGE sysext");

            // Sysext files visible, `/opt/private/carrier.txt` preserved via `MS_MOVE`, and `/usr`+`/opt` have `nosuid` (`H8`)!
            assert_eq!(
                read_vfs_file_as_root(&actor.vfs, "/opt/ext/tool").await.unwrap(),
                b"opt-sysext-tool\n"
            );
            assert_eq!(
                read_vfs_file_as_root(&actor.vfs, "/usr/bin/ext-bin").await.unwrap(),
                b"#!/bin/sh\necho ext\n"
            );
            assert_eq!(
                read_vfs_file_as_root(&actor.vfs, "/opt/private/carrier.txt").await.unwrap(),
                b"opt-private-alive"
            );
            assert!(actor.ext.overlay_mounts["/usr"].flags.nosuid);
            assert!(actor.ext.overlay_mounts["/opt"].flags.nosuid);

            // H21: Failing `EXT_IOC_REFRESH` (missing pinned version) preserves prior sysext + `/opt/private`!
            assert_eq!(
                actor
                    .ext
                    .handle_ioctl(
                        &actor.vfs,
                        1,
                        ext_rw,
                        abi::ext_ctl::EXT_IOC_REFRESH,
                        json!({ "class": "sysext", "selector": ["20-opttools@9.9.9"] }),
                        None,
                        Rc::clone(&actor.clock),
                        true,
                        &[],
                        &[],
                        now_u64,
                    )
                    .await
                    .unwrap_err()
                    .errno,
                Errno::EACCES
            );
            assert_eq!(
                read_vfs_file_as_root(&actor.vfs, "/opt/ext/tool").await.unwrap(),
                b"opt-sysext-tool\n"
            );
            assert_eq!(
                read_vfs_file_as_root(&actor.vfs, "/opt/private/carrier.txt").await.unwrap(),
                b"opt-private-alive"
            );

            // H21: `EXT_IOC_UNMERGE` sysext removes `/opt/ext/tool` while preserving `/opt/private/carrier.txt`!
            actor
                .ext
                .handle_ioctl(
                    &actor.vfs,
                    1,
                    ext_rw,
                    abi::ext_ctl::EXT_IOC_UNMERGE,
                    json!({ "class": "sysext" }),
                    None,
                    Rc::clone(&actor.clock),
                    true,
                    &[],
                    &[],
                    now_u64,
                )
                .await
                .expect("EXT_IOC_UNMERGE sysext");
            assert_eq!(
                actor
                    .vfs
                    .statat(1, StartAnchor::Root, "/opt/ext/tool", false)
                    .await
                    .unwrap_err(),
                Errno::ENOENT
            );
            assert_eq!(
                read_vfs_file_as_root(&actor.vfs, "/opt/private/carrier.txt").await.unwrap(),
                b"opt-private-alive"
            );

            // H20 + B6: `EXT_IOC_UNMERGE` confext preserves `/etc/mutable.conf` AND `/etc/os-release` lock!
            actor
                .ext
                .handle_ioctl(
                    &actor.vfs,
                    1,
                    ext_rw,
                    abi::ext_ctl::EXT_IOC_UNMERGE,
                    json!({ "class": "confext" }),
                    None,
                    Rc::clone(&actor.clock),
                    true,
                    &[],
                    &[],
                    now_u64,
                )
                .await
                .expect("EXT_IOC_UNMERGE confext");
            assert_eq!(
                read_vfs_file_as_root(&actor.vfs, "/etc/mutable.conf").await.unwrap(),
                b"kept-across-ops=1\n"
            );
            assert_eq!(
                actor
                    .vfs
                    .openat(
                        1,
                        StartAnchor::Root,
                        "/etc/os-release",
                        abi::O_WRONLY | abi::O_TRUNC,
                        0,
                    )
                    .await
                    .unwrap_err(),
                Errno::EROFS
            );

            // H20: Missing volatile upper fails closed with `EROFS`!
            actor.ext.volatile_etc_upper = None;
            actor
                .vfs
                .unlinkat(
                    1,
                    StartAnchor::Root,
                    &format!("{}/upper/mutable.conf", crate::ext_ctl::VOLATILE_ETC_DIR),
                    false,
                )
                .await
                .ok();
            actor
                .vfs
                .unlinkat(
                    1,
                    StartAnchor::Root,
                    &format!("{}/upper", crate::ext_ctl::VOLATILE_ETC_DIR),
                    true,
                )
                .await
                .unwrap();
            assert_eq!(
                actor
                    .ext
                    .handle_ioctl(
                        &actor.vfs,
                        1,
                        ext_rw,
                        abi::ext_ctl::EXT_IOC_MERGE,
                        json!({ "class": "confext" }),
                        None,
                        Rc::clone(&actor.clock),
                        true,
                        &[],
                        &[],
                        now_u64,
                    )
                    .await
                    .unwrap_err()
                    .errno,
                Errno::EROFS
            );

            actor.vfs.close(1, ext_rw).await.unwrap();
        }));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn phase4_r2_h4_h5_h18_h19_volatile_esp_revoked_signer_fstab_override_and_etc_sha384() {
        let dir = unique_test_dir("h4-h5-h18-h19");
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let hs = Rc::new(NativeSqliteHeadStore::open(&dir).unwrap());
            let ps = Rc::new(NativePackStore::open(&dir).unwrap());
            let clk: Rc<dyn Fn() -> Timespec> = Rc::new(now_timespec);
            let now = now_timespec();
            let mut rcred = Cred::root();
            rcred.umask = 0;
            let mut wo = OpenOptions::new();
            wo.write(true).create_new(true);

            // 1. H19: Seed `amutable-v1` root CowFS, verify SHA-384, tamper `/etc`, verify EACCES!
            let root_uuid = "h19-root-vol";
            CowFs::format_volume_with_role(
                &*hs,
                &*ps,
                VolumeId(root_uuid.into()),
                0,
                0,
                0o755,
                now,
                None,
                Some("root"),
            )
            .await
            .unwrap();
            let root_fs = Rc::new(
                CowFs::open(
                    Rc::clone(&hs),
                    Rc::clone(&ps),
                    VolumeId(root_uuid.into()),
                    CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                    CowFsConfig::local_native(Rc::clone(&clk)),
                )
                .await
                .unwrap(),
            );
            let tpl = Image {
                format: "os-image-v2".into(),
                version: 2,
                kind: os_image::Kind::RootTemplate,
                name: "h19-root".into(),
                revision: "1".into(),
                abi: 1,
                features: Vec::new(),
                level: 0,
                provenance: BTreeMap::new(),
                entries: vec![
                    os_image::Entry {
                        path: "/".into(),
                        mode: 0o755,
                        uid: 0,
                        gid: 0,
                        node: Node::Directory,
                    },
                    os_image::Entry {
                        path: "/var".into(),
                        mode: 0o755,
                        uid: 0,
                        gid: 0,
                        node: Node::Directory,
                    },
                    os_image::Entry {
                        path: "/home".into(),
                        mode: 0o755,
                        uid: 0,
                        gid: 0,
                        node: Node::Directory,
                    },
                    os_image::Entry {
                        path: "/root".into(),
                        mode: 0o700,
                        uid: 0,
                        gid: 0,
                        node: Node::Directory,
                    },
                    os_image::Entry {
                        path: "/opt".into(),
                        mode: 0o755,
                        uid: 0,
                        gid: 0,
                        node: Node::Directory,
                    },
                    os_image::Entry {
                        path: "/opt/private".into(),
                        mode: 0o755,
                        uid: 0,
                        gid: 0,
                        node: Node::Directory,
                    },
                    os_image::Entry {
                        path: "/run".into(),
                        mode: 0o755,
                        uid: 0,
                        gid: 0,
                        node: Node::Directory,
                    },
                ],
            };
            let blobs = LocalFileBlobStore::new(dir.join("blobs"));
            seed_root_template_cowfs(&root_fs, &tpl, &blobs, root_uuid)
                .await
                .expect("seed amutable root");
            verify_amutable_root_layout_errno(&root_fs, root_uuid)
                .await
                .expect("freshly seeded root must match etc_sha384");

            // Create clean snapshot before tampering, then tamper `/etc/tampered` WITHOUT updating xattr!
            root_fs.create_snapshot("clean-snap").await.unwrap();
            let etc_h = root_fs
                .lookup(&rcred, &root_fs.root(), "etc")
                .await
                .unwrap()
                .handle;
            let (_, oh) = root_fs
                .create(&rcred, &etc_h, "tampered.conf", 0o644, &wo)
                .await
                .unwrap();
            root_fs
                .write_at(&oh, b"evil=1\n", WriteAt::Offset(0))
                .await
                .unwrap();
            root_fs.release(&oh).await.unwrap();
            root_fs.commit_tx_group().await.unwrap();

            let (tamper_errno, tamper_msg) =
                verify_amutable_root_layout_errno(&root_fs, root_uuid)
                    .await
                    .expect_err("tampered /etc must fail etc_sha384 verification");
            assert_eq!(tamper_errno, Errno::EACCES);
            assert!(tamper_msg.contains("etc_sha384"), "msg={tamper_msg}");

            // Clean snapshot still passes `verify_amutable_root_layout_errno` while tampered snapshot fails!
            root_fs.create_snapshot("tampered-snap").await.unwrap();
            let clean_snap = CowFs::open(
                Rc::clone(&hs),
                Rc::clone(&ps),
                VolumeId(root_uuid.into()),
                CowFsOpenMode::Snapshot("clean-snap".into()),
                CowFsConfig::local_native(Rc::clone(&clk)),
            )
            .await
            .unwrap();
            verify_amutable_root_layout_errno(&clean_snap, "h19@clean-snap")
                .await
                .expect("clean snapshot must pass etc_sha384 check");
            clean_snap.close_clean().await.unwrap();

            let tampered_snap = CowFs::open(
                Rc::clone(&hs),
                Rc::clone(&ps),
                VolumeId(root_uuid.into()),
                CowFsOpenMode::Snapshot("tampered-snap".into()),
                CowFsConfig::local_native(Rc::clone(&clk)),
            )
            .await
            .unwrap();
            assert_eq!(
                verify_amutable_root_layout_errno(&tampered_snap, "h19@tampered-snap")
                    .await
                    .unwrap_err()
                    .0,
                Errno::EACCES
            );
            tampered_snap.close_clean().await.unwrap();

            // Non-`@` subvol (`@var`) lacking `amutable-v1` + `etc_sha384` fails `verify_amutable_root_fs_errno`!
            let var_view = root_fs.open_subvol_view("@var").unwrap();
            assert_eq!(
                verify_amutable_root_fs_errno(var_view.as_ref(), "h19:@var")
                    .await
                    .unwrap_err()
                    .0,
                Errno::EPROTONOSUPPORT
            );
            drop(var_view);

            // Clean up tamper, write `/etc/fstab` overriding `/var` and `/home` (`H18`), re-stamp `etc_sha384`.
            root_fs.unlink(&rcred, &etc_h, "tampered.conf").await.unwrap();
            let _ = root_fs.unlink(&rcred, &etc_h, "fstab").await;
            let (_, oh) = root_fs
                .create(&rcred, &etc_h, "fstab", 0o644, &wo)
                .await
                .unwrap();
            root_fs
                .write_at(
                    &oh,
                    b"/dev/mapper/var_enc /var cowfs rw 0 0\n/dev/mapper/home_enc /home cowfs rw 0 0\n",
                    WriteAt::Offset(0),
                )
                .await
                .unwrap();
            root_fs.release(&oh).await.unwrap();
            let updated_etc_sha = compute_cowfs_etc_sha384(root_fs.as_ref()).await.unwrap();
            root_fs.set_etc_sha384(&updated_etc_sha).await.unwrap();
            root_fs.commit_tx_group().await.unwrap();
            verify_amutable_root_layout_errno(&root_fs, root_uuid)
                .await
                .expect("restamped root with fstab must pass");

            // 2. H18: `apply_stage2_amutable_layout` honors `/etc/fstab` overrides — MUST NOT
            //    hijack `/var` or `/home` with `@var`/`@home` subvols!
            let (mut actor, _, _) = build_minimal_actor(
                &dir,
                Rc::new(
                    MountBacking::new(Rc::clone(&root_fs) as Rc<dyn Filesystem>, FsType::Cowfs)
                        .with_ceilings(true, false),
                ),
                None,
            )
            .await;
            *actor.root_cowfs.borrow_mut() = Some(Rc::clone(&root_fs));
            *actor.root_volume_uuid.borrow_mut() = Some(root_uuid.to_string());
            actor.boot_volatile_mode = false;
            let root_dev = actor
                .vfs
                .statat(1, StartAnchor::Root, "/", false)
                .await
                .unwrap()
                .dev;
            actor
                .apply_stage2_amutable_layout()
                .await
                .expect("apply_stage2_amutable_layout with fstab overrides");
            let var_st = actor.vfs.statat(1, StartAnchor::Root, "/var", false).await.unwrap();
            let home_st = actor.vfs.statat(1, StartAnchor::Root, "/home", false).await.unwrap();
            let root_home_st = actor.vfs.statat(1, StartAnchor::Root, "/root", false).await.unwrap();
            assert_eq!(
                var_st.dev, root_dev,
                "H18: @var subvol MUST NOT hijack /var when /etc/fstab overrides /var"
            );
            assert_eq!(
                home_st.dev, root_dev,
                "H18: @home subvol MUST NOT hijack /home when /etc/fstab overrides /home"
            );
            // Non-overridden `/root` STILL mounts `@root` subvol cleanly!
            assert_ne!(root_home_st.dev, root_dev);

            // 3. H4 + H5: Volatile RO ESP + revoked ESP homed signer skipped cleanly (never aborts boot)!
            let (esp_rw, _) = open_or_create_native_esp_with_mode(
                Rc::clone(&hs),
                Rc::clone(&ps),
                Some(root_uuid),
                "3",
                Rc::clone(&clk),
                NativeEspSeed::default(),
                None,
                false,
            )
            .await
            .unwrap();
            let keys_dir = match esp_rw.lookup(&rcred, &esp_rw.root(), "homed-keys").await {
                Ok(e) => e.handle,
                Err(_) => esp_rw
                    .mkdir(&rcred, &esp_rw.root(), "homed-keys", 0o755)
                    .await
                    .unwrap()
                    .handle,
            };
            let (_, active_signer) = make_homed_signer(0x81, false);
            let (_, revoked_signer) = make_homed_signer(0x82, true);
            for (fname, s) in [
                ("01-active.json", &active_signer),
                ("02-revoked.json", &revoked_signer),
            ] {
                let raw = serde_json::to_vec(s).unwrap();
                let (_, oh) = esp_rw.create(&rcred, &keys_dir, fname, 0o644, &wo).await.unwrap();
                esp_rw.write_at(&oh, &raw, WriteAt::Offset(0)).await.unwrap();
                esp_rw.release(&oh).await.unwrap();
            }
            esp_rw.commit_tx_group().await.unwrap();
            esp_rw.close_clean().await.unwrap();

            // Reopen ESP with `prefer_ro = true` (`systemd.volatile=yes` -> `H4`)!
            let (esp_ro, _) = open_or_create_native_esp_with_mode(
                Rc::clone(&hs),
                Rc::clone(&ps),
                Some(root_uuid),
                "3",
                Rc::clone(&clk),
                NativeEspSeed::default(),
                None,
                true,
            )
            .await
            .unwrap();
            assert!(esp_ro.is_read_only(), "H4: volatile ESP MUST be ReadOnly");
            assert_eq!(
                esp_ro
                    .mkdir(&rcred, &esp_ro.root(), "should-fail-ro", 0o755)
                    .await
                    .unwrap_err(),
                Errno::EROFS
            );

            // H5: Loading ESP `/homed-keys/*.json` loads active signer & skips revoked signer without error!
            let mut store = crate::homed_seam::TrustedHomedSignerStore::default();
            let kdir_ro = esp_ro
                .lookup(&rcred, &esp_ro.root(), "homed-keys")
                .await
                .unwrap()
                .handle;
            for de in esp_ro.read_dir(&rcred, &kdir_ro).await.unwrap() {
                if !de.name.ends_with(".json") {
                    continue;
                }
                let raw = native_cowfs_read_file(&esp_ro, &["homed-keys", &de.name])
                    .await
                    .unwrap();
                match store.add_signer_json(&raw) {
                    Ok(_) | Err(crate::homed_seam::HomedError::RevokedSigner(_)) => {}
                    Err(e) => panic!("unexpected signer load error for {}: {e}", de.name),
                }
            }
            assert!(store.is_trusted(&active_signer.key_id));
            assert!(!store.is_trusted(&revoked_signer.key_id));

            esp_ro.close_clean().await.unwrap();
            root_fs.close_clean().await.unwrap();
        }));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn r2_b3_stage2_preserves_early_confext_fstab_mounts_mnt_and_merges_on_ext_ioc_stage2_auto_merge()
     {
        use os_cowfs::{
            CowPackEntry, CowPackEntryKind, CowPackOptions, pack_entries_to_cowpack_vec,
        };
        use os_image::{CatalogDdiManifestV4, CatalogScope, DdiKind, PublisherPin};

        let dir = std::env::temp_dir().join(format!(
            "os-native-r2-b3-stage2-{}",
            crate::dev_backend::new_uuid_v4()
        ));
        fs::create_dir_all(&dir).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let mldsa_seed = [0x91u8; 32];
            let slh_sk: [u8; os_image::SLH_DSA_SHA2_256S_SECRET_KEY_LEN] = os_image::unhex::<128>(
                "1635547392b1d0ef0e2d4c6b8aa9c8e70625446382a1c0dffe1d3c5b7a99b8d7f\
                 61534537291b0cfee0d2c4b6a89a8c7e60524436281a0bfdefd1c3b5a7998b7d\
                 6f51433527190afceed0c2b4a6988a7c6e504234261809fbeddfc1b3a5978970b\
                 a60f68a6b44ee491e7dded3de1eda5ac3d5a4851097cbccd8717961edffc8b",
            )
            .expect("valid test SLH-DSA secret key");
            let mldsa_pk = os_image::mldsa87_public_key_from_seed(&mldsa_seed);
            let slh_pk = os_image::slh_dsa_public_key_from_secret(&slh_sk).unwrap();
            let pub_key_id = "r2-b3-pub-k1".to_string();
            let now_u64 = now_secs();
            let pin = PublisherPin {
                key_id: pub_key_id.clone(),
                mldsa_87_pk_b64: os_image::b64url_encode(&mldsa_pk),
                slh_dsa_sha2_256s_pk_b64: os_image::b64url_encode(&slh_pk),
                scope: CatalogScope::Private,
                publisher: "r2-b3-pub".into(),
                revoked: false,
            };
            let pins_json = serde_json::to_vec(&vec![pin]).unwrap();
            let mk_file = |path: &str, mode: u16, content: &[u8]| CowPackEntry {
                path: path.to_string(),
                kind: CowPackEntryKind::File(content.to_vec()),
                mode,
                uid: 0,
                gid: 0,
                mtime: Timespec { sec: 0, nsec: 0 },
                xattrs: BTreeMap::new(),
            };
            let build_ddi = |kind: DdiKind, slug: &str, version: &str, entries: &[CowPackEntry]| {
                let (raw, res) =
                    pack_entries_to_cowpack_vec(entries, &CowPackOptions::default()).unwrap();
                let manifest = CatalogDdiManifestV4 {
                    schema_version: os_image::CATALOG_DDI_VERSION,
                    publisher: "r2-b3-pub".into(),
                    scope: CatalogScope::Private,
                    kind,
                    slug: slug.into(),
                    version: version.into(),
                    publisher_key_id: pub_key_id.clone(),
                    key_epoch: 1,
                    root_digest_sha384: res.root_digest.to_hex(),
                    encryption_mode: None,
                    oci_ref: None,
                    volume_id: None,
                    tenant: None,
                    description: None,
                    architecture: Some("wasm32".into()),
                    size_bytes: Some(raw.len() as u64),
                    created_at: Some(now_u64),
                    release_seq: None,
                };
                let manifest_json = serde_json::to_vec(&manifest).unwrap();
                let sig =
                    os_image::sign_catalog_ddi_v4(&manifest_json, &mldsa_seed, &slh_sk).unwrap();
                let sig_json = serde_json::to_vec(&sig).unwrap();
                (raw, manifest_json, sig_json)
            };

            // Initrd-ONLY early confext supplying `/etc/fstab` (for encrypted `/var`!).
            let (early_raw, early_man, early_sig) = build_ddi(
                DdiKind::Confext,
                "10-early-fstab",
                "1.0.0",
                &[
                    mk_file(
                        "/etc/extension-release.d/extension-release.10-early-fstab",
                        0o644,
                        b"ID=os\nVERSION_ID=3\nSYSEXT_SCOPE=initrd\nARCHITECTURE=wasm32\n",
                    ),
                    mk_file(
                        "/etc/fstab",
                        0o644,
                        b"/dev/mapper/var_enc /var cowfs defaults 0 0\n",
                    ),
                ],
            );
            // System sysext residing ONLY on the later-mounted `/var` volume!
            let (var_sys_raw, var_sys_man, var_sys_sig) = build_ddi(
                DdiKind::Sysext,
                "20-var-tool",
                "1.0.0",
                &[
                    mk_file(
                        "/usr/lib/extension-release.d/extension-release.20-var-tool",
                        0o644,
                        b"ID=os\nVERSION_ID=3\nSYSEXT_SCOPE=system\nARCHITECTURE=wasm32\n",
                    ),
                    mk_file("/usr/bin/from-var-ext", 0o755, b"#!/bin/sh\necho var-ext\n"),
                ],
            );

            let stage1_mem = Rc::new(MemFs::new(
                FsId("mem:stage1-r2-b3".into()),
                731,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let mut rcred = Cred::root();
            rcred.umask = 0;
            for d in ["sysroot", "run", "dev"] {
                stage1_mem
                    .mkdir(&rcred, &stage1_mem.root(), d, 0o755)
                    .await
                    .unwrap();
            }
            let (mut actor, _, _) = build_minimal_actor(
                &dir,
                Rc::new(MountBacking::new(
                    stage1_mem as Rc<dyn Filesystem>,
                    FsType::TmpFs,
                )),
                None,
            )
            .await;
            actor.boot_volatile_mode = false;
            actor.vfs.set_volatile_overlay_allowed(false);

            let run_mem = Rc::new(MemFs::new(
                FsId("tmpfs:stage1-run-b3".into()),
                732,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            actor
                .vfs
                .mount_on_namespace(
                    &actor.vfs.system_namespace(),
                    &rcred,
                    Rc::new(MountBacking::new(
                        run_mem as Rc<dyn Filesystem>,
                        FsType::TmpFs,
                    )),
                    None,
                    "tmpfs",
                    "/run",
                    MountFlags::default(),
                    0,
                    None,
                )
                .await
                .unwrap();

            // Build `/sysroot` base filesystem with `/etc`, `/usr`, `/opt`, `/var`, `/mnt`, `/run`, `/dev`.
            let sysroot_mem = Rc::new(MemFs::new(
                FsId("mem:sysroot-r2-b3".into()),
                733,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            for d in [
                "etc", "usr", "opt", "var", "mnt", "run", "dev", "home", "root",
            ] {
                sysroot_mem
                    .mkdir(&rcred, &sysroot_mem.root(), d, 0o755)
                    .await
                    .unwrap();
            }
            let etc_h = sysroot_mem
                .lookup(&rcred, &sysroot_mem.root(), "etc")
                .await
                .unwrap()
                .handle;
            let trust_h = sysroot_mem
                .mkdir(&rcred, &etc_h, "os-trust", 0o755)
                .await
                .unwrap()
                .handle;
            let mut wo = abi::fs::OpenOptions::new();
            wo.write(true).create_new(true);
            let (_, oh) = sysroot_mem
                .create(&rcred, &etc_h, "os-release", 0o444, &wo)
                .await
                .unwrap();
            sysroot_mem
                .write_at(
                    &oh,
                    crate::ext_ctl::UNIFIED_HOST_OS_RELEASE.as_bytes(),
                    abi::fs::WriteAt::Offset(0),
                )
                .await
                .unwrap();
            sysroot_mem.release(&oh).await.unwrap();
            let (_, oh) = sysroot_mem
                .create(&rcred, &trust_h, "publisher-pins.json", 0o444, &wo)
                .await
                .unwrap();
            sysroot_mem
                .write_at(&oh, &pins_json, abi::fs::WriteAt::Offset(0))
                .await
                .unwrap();
            sysroot_mem.release(&oh).await.unwrap();

            actor
                .vfs
                .mount_on_namespace(
                    &actor.vfs.system_namespace(),
                    &rcred,
                    Rc::new(MountBacking::new(
                        sysroot_mem as Rc<dyn Filesystem>,
                        FsType::TmpFs,
                    )),
                    None,
                    "sysroot",
                    "/sysroot",
                    MountFlags::default(),
                    0,
                    None,
                )
                .await
                .unwrap();

            let sidecar_specs: Vec<(abi::boot::ExtraSidecarEntry, Vec<u8>)> = vec![
                ("10-early-fstab_1.0.0.confext.raw", "confext", early_raw),
                ("10-early-fstab_1.0.0.manifest.json", "manifest", early_man),
                ("10-early-fstab_1.0.0.sig.json", "sig", early_sig),
            ]
            .into_iter()
            .map(|(name, kind, bytes)| {
                (
                    abi::boot::ExtraSidecarEntry {
                        name: name.into(),
                        path: format!("/loader/entries/os-local.conf.extra.d/{name}"),
                        kind: kind.into(),
                        sha384: os_image::digest(&bytes),
                    },
                    bytes,
                )
            })
            .collect();
            let extra_policy = abi::boot::LockedBootPolicy {
                version: abi::boot::LOCKED_BOOT_POLICY_VERSION,
                qualified_id: "local:os-local.conf".into(),
                source: abi::boot::BlsEntrySource::Local,
                entry_id: "os-local.conf".into(),
                uki_sha384: "aa".repeat(48),
                initrd_sha384: None,
                default_cmdline: None,
                expected_root_sha384: None,
                extra_sidecars: sidecar_specs.iter().map(|(e, _)| e.clone()).collect(),
                effective_cmdline: "root=cowfs:UUID=vol-b3 ro os.sysext=20-var-tool".into(),
                root_target: abi::boot::RootTarget::CowfsLocal {
                    volume_uuid: Some("vol-b3".into()),
                    subvol: "@".into(),
                    read_only: true,
                },
                volatile_mode: false,
                init_path: "/usr/bin/init".into(),
                locked_at_stage: "stage1".into(),
                attempt_id: None,
                sysext_selectors: vec!["20-var-tool".into()],
                confext_selectors: Vec::new(),
                homed_signer_pins: Vec::new(),
            };
            let extra_mem = crate::ext_ctl::build_verified_stage1_extra_memfs(
                &sidecar_specs,
                &extra_policy,
                Box::new(|| (1, 0)),
            )
            .await
            .unwrap();
            actor.stage1_extra_fs = Some(extra_mem);

            // Stage 1: prepare early confext + mount RO `/sysroot/etc` overlay with early confext!
            actor.prepare_stage1_sysroot_early_confexts().await.unwrap();
            actor
                .mount_checked(
                    1,
                    "overlay",
                    "/sysroot/etc",
                    Some("overlay"),
                    mount_flags::MS_RDONLY,
                    Some("lowerdir=/run/os/early-confexts/10-early-fstab/etc:/sysroot/etc"),
                )
                .await
                .unwrap();

            // Execute `switch_root` -> `chroot(".")`:
            // MUST succeed even though mandatory sysext `20-var-tool` is NOT mounted yet (because
            // `/var` hasn't been mounted yet!), MUST mount `/mnt` tmpfs, and MUST preserve the
            // Stage 1 initrd-only early confext `/etc/fstab`!
            actor
                .mount_checked(1, "/run", "/sysroot/run", None, mount_flags::MS_MOVE, None)
                .await
                .unwrap();
            actor
                .vfs
                .mount_on_namespace(
                    &actor.vfs.system_namespace(),
                    &rcred,
                    Rc::new(MountBacking::new(
                        Rc::clone(&actor.dev_fs) as Rc<dyn Filesystem>,
                        FsType::DevTmpFs,
                    )),
                    None,
                    "devtmpfs",
                    "/sysroot/dev",
                    MountFlags::default(),
                    0,
                    None,
                )
                .await
                .unwrap();
            actor.vfs.chdir(1, "/sysroot").await.unwrap();
            actor
                .mount_checked(1, ".", "/", None, mount_flags::MS_MOVE, None)
                .await
                .unwrap();
            let (ch_tx, ch_rx) = tokio::sync::oneshot::channel();
            actor
                .handle_cmd(KernelCmd::Chroot {
                    pid: 1,
                    path: ".".into(),
                    reply: ch_tx,
                })
                .await;
            ch_rx
                .await
                .unwrap()
                .expect("R2-B3: chroot must succeed before /var is mounted");
            actor.vfs.chdir(1, "/").await.unwrap();
            assert!(actor.stage2_amutable_applied);
            assert!(!actor.ext.stage2_auto_merge_done);

            // 1. `/mnt` is now a writable tmpfs with standard carrier subdirs.
            let mnt_sf = actor
                .vfs
                .statfs(1, StartAnchor::Root, "/mnt")
                .await
                .unwrap();
            assert_eq!(mnt_sf.f_type, fs_magic::TMPFS_MAGIC);
            for sub in ["local", "shared", "public", "sysroots"] {
                assert!(
                    actor
                        .vfs
                        .statat(1, StartAnchor::Root, &format!("/mnt/{sub}"), false)
                        .await
                        .is_ok()
                );
            }

            // 2. Initrd-only early confext `/etc/fstab` is STILL preserved after `chroot` so PID 1
            //    reads it in `mount_system_fstab(false)`!
            let fstab_after_chroot = read_vfs_file_as_root(&actor.vfs, "/etc/fstab")
                .await
                .expect("early confext /etc/fstab must survive chroot (R2-B3)");
            assert!(String::from_utf8_lossy(&fstab_after_chroot).contains("/dev/mapper/var_enc"));

            // 3. Simulate PID 1 mounting `/var` (carrying `/var/lib/extensions/20-var-tool`)!
            let var_mem = Rc::new(MemFs::new(
                FsId("tmpfs:mounted-var-b3".into()),
                734,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            actor
                .vfs
                .mount_on_namespace(
                    &actor.vfs.system_namespace(),
                    &rcred,
                    Rc::new(MountBacking::new(
                        var_mem as Rc<dyn Filesystem>,
                        FsType::TmpFs,
                    )),
                    None,
                    "/dev/mapper/var_enc",
                    "/var",
                    MountFlags::default(),
                    0,
                    None,
                )
                .await
                .unwrap();
            actor
                .vfs
                .mkdirat(1, StartAnchor::Root, "/var/lib", 0o755)
                .await
                .unwrap();
            actor
                .vfs
                .mkdirat(1, StartAnchor::Root, "/var/lib/extensions", 0o755)
                .await
                .unwrap();
            for (p, data) in [
                ("/var/lib/extensions/20-var-tool_1.0.0.raw", &var_sys_raw),
                (
                    "/var/lib/extensions/20-var-tool_1.0.0.manifest.json",
                    &var_sys_man,
                ),
                (
                    "/var/lib/extensions/20-var-tool_1.0.0.sig.json",
                    &var_sys_sig,
                ),
            ] {
                write_file_on_vfs(&actor.vfs, p, data, 0o644).await.unwrap();
            }

            // 4. Non-root caller MUST be rejected (`EPERM`) on `EXT_IOC_STAGE2_AUTO_MERGE`!
            actor.vfs.fork_process(1, 2, 0).unwrap();
            actor
                .vfs
                .set_cred(
                    2,
                    Cred {
                        identity: Identity {
                            id: 1000,
                            group: 1000,
                            groups: BTreeSet::from([1000]),
                        },
                        umask: 0o022,
                        token: None,
                    },
                )
                .unwrap();
            let p2_ro = actor
                .vfs
                .openat(2, StartAnchor::Root, "/dev/ext-ctl", abi::O_RDONLY, 0)
                .await
                .unwrap();
            assert_eq!(
                actor
                    .ext
                    .handle_ioctl(
                        &actor.vfs,
                        2,
                        p2_ro,
                        abi::ext_ctl::EXT_IOC_STAGE2_AUTO_MERGE,
                        json!({}),
                        None,
                        Rc::clone(&actor.clock),
                        false,
                        &extra_policy.sysext_selectors,
                        &extra_policy.confext_selectors,
                        now_u64,
                    )
                    .await
                    .unwrap_err()
                    .errno,
                Errno::EBADF
            );
            actor.vfs.close(2, p2_ro).await.unwrap();

            // 5. PID 1 (`uid == 0`, `O_RDWR`) issues `EXT_IOC_STAGE2_AUTO_MERGE`: discovers `/var`
            //    sysext, transitions initrd-only confext out of `/etc`, and is idempotent!
            let ext_rw = actor
                .vfs
                .openat(1, StartAnchor::Root, "/dev/ext-ctl", abi::O_RDWR, 0)
                .await
                .unwrap();
            let resp1 = actor
                .ext
                .handle_ioctl(
                    &actor.vfs,
                    1,
                    ext_rw,
                    abi::ext_ctl::EXT_IOC_STAGE2_AUTO_MERGE,
                    json!({}),
                    None,
                    Rc::clone(&actor.clock),
                    false,
                    &extra_policy.sysext_selectors,
                    &extra_policy.confext_selectors,
                    now_u64,
                )
                .await
                .expect("EXT_IOC_STAGE2_AUTO_MERGE must succeed once /var is mounted");
            assert_eq!(resp1, json!({ "merged": true }));
            assert!(actor.ext.stage2_auto_merge_done);
            assert_eq!(
                read_vfs_file_as_root(&actor.vfs, "/usr/bin/from-var-ext")
                    .await
                    .unwrap(),
                b"#!/bin/sh\necho var-ext\n"
            );
            // Initrd-only confext `/etc/fstab` is now transitioned out after PID 1 already read it!
            assert_eq!(
                actor
                    .vfs
                    .statat(1, StartAnchor::Root, "/etc/fstab", false)
                    .await
                    .unwrap_err(),
                Errno::ENOENT
            );
            // Second call is an idempotent no-op!
            let resp2 = actor
                .ext
                .handle_ioctl(
                    &actor.vfs,
                    1,
                    ext_rw,
                    abi::ext_ctl::EXT_IOC_STAGE2_AUTO_MERGE,
                    json!({}),
                    None,
                    Rc::clone(&actor.clock),
                    false,
                    &extra_policy.sysext_selectors,
                    &extra_policy.confext_selectors,
                    now_u64,
                )
                .await
                .expect("idempotent second EXT_IOC_STAGE2_AUTO_MERGE must succeed");
            assert_eq!(resp2, json!({ "merged": false }));
            actor.vfs.close(1, ext_rw).await.unwrap();
        }));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn r2_h5_and_r2_m17_stage2_failure_not_recorded_and_fstab_errors_fail_closed() {
        let dir = std::env::temp_dir().join(format!(
            "os-native-r2-h5-m17-{}",
            crate::dev_backend::new_uuid_v4()
        ));
        fs::create_dir_all(&dir).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let stage1_mem = Rc::new(MemFs::new(
                FsId("mem:r2-h5-stage1".into()),
                740,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let mut rcred = Cred::root();
            rcred.umask = 0;
            stage1_mem
                .mkdir(&rcred, &stage1_mem.root(), "sysroot", 0o755)
                .await
                .unwrap();

            let root_mem = Rc::new(MemFs::new(
                FsId("mem:r2-h5-root".into()),
                741,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            for d in ["etc", "usr", "opt", "var", "mnt", "home", "root"] {
                root_mem
                    .mkdir(&rcred, &root_mem.root(), d, 0o755)
                    .await
                    .unwrap();
            }
            let etc_h = root_mem
                .lookup(&rcred, &root_mem.root(), "etc")
                .await
                .unwrap()
                .handle;
            let mut wo = abi::fs::OpenOptions::new();
            wo.write(true).create_new(true);
            // Write invalid UTF-8 `/etc/fstab` to force `apply_stage2_amutable_layout` failure (`R2-M17`).
            let (_, oh) = root_mem
                .create(&rcred, &etc_h, "fstab", 0o644, &wo)
                .await
                .unwrap();
            root_mem
                .write_at(&oh, &[0xff, 0xfe, 0x00], abi::fs::WriteAt::Offset(0))
                .await
                .unwrap();
            root_mem.release(&oh).await.unwrap();

            let (mut actor, hs, ps) = build_minimal_actor(
                &dir,
                Rc::new(MountBacking::new(
                    stage1_mem as Rc<dyn Filesystem>,
                    FsType::TmpFs,
                )),
                None,
            )
            .await;
            // Capture `base_etc` so `apply_stage2_amutable_layout` executes real Stage 2 layout
            // (instead of taking the bare synthetic-actor fast path).
            actor.ext.base_etc = Some(vfs::OverlayLayer {
                fs: Rc::clone(&root_mem) as Rc<dyn Filesystem>,
                root: etc_h.clone(),
                label: "base:/etc".into(),
            });
            // Perform real Stage 1 -> Stage 2 `MS_MOVE "." "/"` so `is_root_switched()` is true.
            actor
                .vfs
                .mount_on_namespace(
                    &actor.vfs.system_namespace(),
                    &rcred,
                    Rc::new(MountBacking::new(
                        Rc::clone(&root_mem) as Rc<dyn Filesystem>,
                        FsType::TmpFs,
                    )),
                    None,
                    "sysroot",
                    "/sysroot",
                    MountFlags::default(),
                    0,
                    None,
                )
                .await
                .unwrap();
            actor.vfs.chdir(1, "/sysroot").await.unwrap();
            actor
                .mount_checked(1, ".", "/", None, mount_flags::MS_MOVE, None)
                .await
                .unwrap();

            // 1. R2-H5 + R2-M17: Invalid UTF-8 `/etc/fstab` fails Stage 2 AND leaves
            //    `stage2_amutable_applied == false` so retry runs!
            let (tx1, rx1) = tokio::sync::oneshot::channel();
            actor
                .handle_cmd(KernelCmd::Chroot {
                    pid: 1,
                    path: ".".into(),
                    reply: tx1,
                })
                .await;
            assert_eq!(rx1.await.unwrap().unwrap_err(), Errno::EINVAL);
            assert!(
                !actor.stage2_amutable_applied,
                "R2-H5: failed apply_stage2_amutable_layout MUST NOT set stage2_amutable_applied"
            );

            // 2. R2-M17: Replace `/etc/fstab` with empty and write `/etc/crypttab` with mapper
            //    name `"var"` -> MUST NOT suppress DPS `role=var` volume!
            root_mem.unlink(&rcred, &etc_h, "fstab").await.unwrap();
            let (_, oh) = root_mem
                .create(&rcred, &etc_h, "crypttab", 0o644, &wo)
                .await
                .unwrap();
            root_mem
                .write_at(
                    &oh,
                    b"var /dev/vd1 none luks\n",
                    abi::fs::WriteAt::Offset(0),
                )
                .await
                .unwrap();
            root_mem.release(&oh).await.unwrap();

            // Provision a DPS `role=var` volume on `hs`/`ps`.
            let var_vid = VolumeId("vol-dps-var-m17".into());
            let now = Timespec {
                sec: 1_700_000_000,
                nsec: 0,
            };
            CowFs::format_volume_with_role(
                &*hs,
                &*ps,
                var_vid,
                0,
                0,
                0o755,
                now,
                None,
                Some("var"),
            )
            .await
            .unwrap();

            let root_dev = actor
                .vfs
                .statat(1, StartAnchor::Root, "/", false)
                .await
                .unwrap()
                .dev;
            let (tx2, rx2) = tokio::sync::oneshot::channel();
            actor
                .handle_cmd(KernelCmd::Chroot {
                    pid: 1,
                    path: ".".into(),
                    reply: tx2,
                })
                .await;
            rx2.await
                .unwrap()
                .expect("retry chroot after fixing /etc/fstab must succeed");
            actor.vfs.chdir(1, "/").await.unwrap();
            assert!(actor.stage2_amutable_applied);
            let var_st = actor
                .vfs
                .statat(1, StartAnchor::Root, "/var", false)
                .await
                .unwrap();
            assert_ne!(
                var_st.dev, root_dev,
                "R2-M17: crypttab mapper name 'var' must NOT suppress DPS role=var mount"
            );
        }));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn r2_b5_mount_checked_canonical_target_blocks_aliases_relative_and_root() {
        let dir = std::env::temp_dir().join(format!(
            "os-native-r2-b5-{}",
            crate::dev_backend::new_uuid_v4()
        ));
        fs::create_dir_all(&dir).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let stage1_mem = Rc::new(MemFs::new(
                FsId("mem:r2-b5-stage1".into()),
                744,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let mut rcred = Cred::root();
            rcred.umask = 0;
            stage1_mem
                .mkdir(&rcred, &stage1_mem.root(), "sysroot", 0o755)
                .await
                .unwrap();

            let root_mem = Rc::new(MemFs::new(
                FsId("mem:r2-b5-root".into()),
                742,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            for d in ["etc", "usr", "opt", "tmp", "mnt"] {
                root_mem
                    .mkdir(&rcred, &root_mem.root(), d, 0o755)
                    .await
                    .unwrap();
            }
            let etc_h = root_mem
                .lookup(&rcred, &root_mem.root(), "etc")
                .await
                .unwrap()
                .handle;
            let os_h = root_mem
                .mkdir(&rcred, &etc_h, "os", 0o755)
                .await
                .unwrap()
                .handle;
            root_mem
                .mkdir(&rcred, &os_h, "homed-keys", 0o755)
                .await
                .unwrap();
            root_mem
                .mkdir(&rcred, &etc_h, "os-trust", 0o755)
                .await
                .unwrap();
            let mut wo = abi::fs::OpenOptions::new();
            wo.write(true).create_new(true);
            let (_, oh) = root_mem
                .create(&rcred, &etc_h, "os-release", 0o444, &wo)
                .await
                .unwrap();
            root_mem
                .write_at(
                    &oh,
                    crate::ext_ctl::UNIFIED_HOST_OS_RELEASE.as_bytes(),
                    abi::fs::WriteAt::Offset(0),
                )
                .await
                .unwrap();
            root_mem.release(&oh).await.unwrap();
            let tmp_h = root_mem
                .lookup(&rcred, &root_mem.root(), "tmp")
                .await
                .unwrap()
                .handle;
            root_mem.mkdir(&rcred, &tmp_h, "u", 0o755).await.unwrap();
            root_mem.mkdir(&rcred, &tmp_h, "w", 0o755).await.unwrap();

            let (mut actor, _, _) = build_minimal_actor(
                &dir,
                Rc::new(MountBacking::new(
                    stage1_mem as Rc<dyn Filesystem>,
                    FsType::TmpFs,
                )),
                None,
            )
            .await;
            actor.boot_volatile_mode = false;
            actor.vfs.set_volatile_overlay_allowed(false);
            actor
                .vfs
                .mount_on_namespace(
                    &actor.vfs.system_namespace(),
                    &rcred,
                    Rc::new(MountBacking::new(
                        root_mem as Rc<dyn Filesystem>,
                        FsType::TmpFs,
                    )),
                    None,
                    "sysroot",
                    "/sysroot",
                    MountFlags::default(),
                    0,
                    None,
                )
                .await
                .unwrap();
            actor.vfs.chdir(1, "/sysroot").await.unwrap();
            actor
                .mount_checked(1, ".", "/", None, mount_flags::MS_MOVE, None)
                .await
                .unwrap();
            actor.vfs.chroot(1, ".").await.unwrap();
            actor.vfs.chdir(1, "/").await.unwrap();

            // 1. Direct & aliased non-overlay mounts over `/`, `/etc`, `/etc/.`, `//etc`, `/etc/./os-release` -> EPERM.
            for target in [
                "/",
                "//etc",
                "/etc/.",
                "/etc/./os-release",
                "/etc/os/homed-keys",
            ] {
                assert_eq!(
                    actor
                        .mount_checked(1, "tmpfs", target, Some("tmpfs"), 0, None)
                        .await
                        .unwrap_err(),
                    Errno::EPERM,
                    "target={target} must be blocked with EPERM (R2-B5)"
                );
            }

            // 2. Relative `.` from `cwd=/etc` MUST be blocked for BOTH tmpfs (`EPERM`) and
            //    writable overlay (`EROFS`)!
            actor.vfs.chdir(1, "/etc").await.unwrap();
            assert_eq!(
                actor
                    .mount_checked(1, "tmpfs", ".", Some("tmpfs"), 0, None)
                    .await
                    .unwrap_err(),
                Errno::EPERM,
                "relative '.' in /etc must be blocked with EPERM"
            );
            assert_eq!(
                actor
                    .mount_checked(
                        1,
                        "overlay",
                        ".",
                        Some("overlay"),
                        0,
                        Some("lowerdir=/etc,upperdir=/tmp/u,workdir=/tmp/w"),
                    )
                    .await
                    .unwrap_err(),
                Errno::EROFS,
                "relative '.' writable overlay in non-volatile mode must return EROFS"
            );
            actor.vfs.chdir(1, "/").await.unwrap();

            // 3. Aliased writable overlay `//etc/.` -> EROFS, overlay on `/` -> EPERM!
            assert_eq!(
                actor
                    .mount_checked(
                        1,
                        "overlay",
                        "//etc/.",
                        Some("overlay"),
                        0,
                        Some("lowerdir=/etc,upperdir=/tmp/u,workdir=/tmp/w"),
                    )
                    .await
                    .unwrap_err(),
                Errno::EROFS
            );
            assert_eq!(
                actor
                    .mount_checked(1, "overlay", "/", Some("overlay"), 0, Some("lowerdir=/etc"))
                    .await
                    .unwrap_err(),
                Errno::EPERM
            );
        }));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn r2_h9_homed_sudo_evaluates_etc_sudoers_with_merged_userdb() {
        let dir = std::env::temp_dir().join(format!(
            "os-native-r2-h9-sudo-{}",
            crate::dev_backend::new_uuid_v4()
        ));
        fs::create_dir_all(&dir).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let root_mem = Rc::new(MemFs::new(
                FsId("mem:r2-h9-sudo".into()),
                743,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let mut rcred = Cred::root();
            rcred.umask = 0;
            for d in ["etc", "home", "root"] {
                root_mem
                    .mkdir(&rcred, &root_mem.root(), d, 0o755)
                    .await
                    .unwrap();
            }
            let (mut actor, _, _) = build_minimal_actor(
                &dir,
                Rc::new(MountBacking::new(root_mem as Rc<dyn Filesystem>, FsType::TmpFs)),
                None,
            )
            .await;

            // Seed `/etc/{passwd,group,shadow,sudoers}` where:
            // - `%wheel` is granted ALL, EXCEPT `alice` is explicitly denied (`alice ALL=(ALL:ALL) !ALL`)!
            // - `%ops` (non-wheel!) is granted ALL (password required)!
            write_file_on_vfs(&actor.vfs, "/etc/passwd", os_kernel::accounts::DEFAULT_PASSWD.as_bytes(), 0o644)
                .await
                .unwrap();
            let group_text = format!("{}ops:x:105:\n", os_kernel::accounts::DEFAULT_GROUP);
            write_file_on_vfs(&actor.vfs, "/etc/group", group_text.as_bytes(), 0o644)
                .await
                .unwrap();
            write_file_on_vfs(&actor.vfs, "/etc/shadow", os_kernel::accounts::DEFAULT_SHADOW.as_bytes(), 0o600)
                .await
                .unwrap();
            let sudoers = "root ALL=(ALL:ALL) ALL\n%wheel ALL=(ALL:ALL) ALL\nalice ALL=(ALL:ALL) !ALL\n%ops ALL=(ALL:ALL) ALL\n";
            write_file_on_vfs(&actor.vfs, "/etc/sudoers", sudoers.as_bytes(), 0o440)
                .await
                .unwrap();

            let (sk, signer) = make_homed_signer(0x71, false);
            let pw_alice = "alice-sudo-pass";
            let pw_bob = "bob-sudo-pass";
            let (rec_a, priv_a) = make_alice_record(
                1,
                "Alice Wheel Denied",
                60001,
                vec!["wheel"],
                "/bin/sh",
                make_argon2id_phc(pw_alice, [0x71u8; 16]),
            );
            let signed_a = sign_homed_record(&sk, &signer.key_id, rec_a, Some(priv_a));
            let priv_b = abi::homed::HomedPrivileged {
                hashed_password: vec![make_argon2id_phc(pw_bob, [0x72u8; 16])],
            };
            let rec_b = abi::homed::HomedRecord {
                format: abi::homed::HOMED_RECORD_FORMAT.into(),
                version: abi::homed::HOMED_RECORD_VERSION,
                user_name: "bob".into(),
                uid: 60002,
                gid: 60002,
                real_name: "Bob Ops Allowed".into(),
                home_directory: "/home/bob".into(),
                shell: "/bin/sh".into(),
                member_of: vec!["ops".into()],
                environment: Vec::new(),
                storage: abi::homed::HomedStorage::Luks2 {
                    image_path: "/home/bob.home".into(),
                    luks_uuid: "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeee2".into(),
                    luks_cipher: abi::homed::HOMED_LUKS_CIPHER.into(),
                    luks_volume_key_size: abi::homed::HOMED_LUKS_VOLUME_KEY_SIZE,
                },
                quota_bytes: None,
                pqc_pubkey_b64: None,
                revision: 1,
                last_change_usec: 1_700_000_000_000_000,
                privileged_hash_sha384: crate::homed_seam::compute_privileged_hash_sha384(&priv_b)
                    .unwrap(),
            };
            let signed_b = sign_homed_record(&sk, &signer.key_id, rec_b, Some(priv_b));

            let static_pw = os_kernel::accounts::parse_passwd(os_kernel::accounts::DEFAULT_PASSWD).unwrap();
            let static_gr = os_kernel::accounts::parse_group(&group_text).unwrap();
            actor
                .homed
                .registry
                .register_active(signed_a, &static_pw, &static_gr, "/home/alice")
                .unwrap();
            actor
                .homed
                .registry
                .register_active(signed_b, &static_pw, &static_gr, "/home/bob")
                .unwrap();

            // Fork pid for `alice` (uid 60001, in `wheel` but denied in `/etc/sudoers`) and `bob` (uid 60002, in `ops`, NOT in `wheel`).
            let id_alice = Identity {
                id: 60001,
                group: 60001,
                groups: BTreeSet::from([60001, 10]),
            };
            let mut spec_alice = SpawnSpec::new(
                "sh",
                LocalCred::local_only(id_alice.clone(), 0o022),
                HOST_LABEL,
            );
            spec_alice.ppid = Some(1);
            let pid_alice = actor
                .proc_table
                .borrow_mut()
                .spawn(spec_alice, now_secs())
                .unwrap()
                .pid;
            actor.vfs.fork_process(1, pid_alice, 0).unwrap();
            actor
                .vfs
                .set_cred(
                    pid_alice,
                    Cred {
                        identity: id_alice,
                        umask: 0o022,
                        token: None,
                    },
                )
                .unwrap();

            let id_bob = Identity {
                id: 60002,
                group: 60002,
                groups: BTreeSet::from([60002, 105]),
            };
            let mut spec_bob = SpawnSpec::new(
                "sh",
                LocalCred::local_only(id_bob.clone(), 0o022),
                HOST_LABEL,
            );
            spec_bob.ppid = Some(1);
            let pid_bob = actor
                .proc_table
                .borrow_mut()
                .spawn(spec_bob, now_secs())
                .unwrap()
                .pid;
            actor.vfs.fork_process(1, pid_bob, 0).unwrap();
            actor
                .vfs
                .set_cred(
                    pid_bob,
                    Cred {
                        identity: id_bob,
                        umask: 0o022,
                        token: None,
                    },
                )
                .unwrap();

            // 1. `eval_getcreds` reflects `/etc/sudoers`, NOT hardcoded `"wheel"`!
            let creds_a = actor.eval_getcreds(pid_alice).await.unwrap();
            assert!(!creds_a.can_sudo, "alice denied in /etc/sudoers must have can_sudo=false");
            let creds_b = actor.eval_getcreds(pid_bob).await.unwrap();
            assert!(creds_b.can_sudo, "bob allowed via %ops in /etc/sudoers must have can_sudo=true");

            // 2. `Call::Sudo` for `alice` (in `wheel`, denied in `/etc/sudoers`) -> EPERM even with valid password!
            let (tx, rx) = tokio::sync::oneshot::channel();
            actor
                .handle_cmd(KernelCmd::SysBatch {
                    pid: pid_alice,
                    umask: 0o022,
                    calls: vec![abi::Call::Sudo {
                        password: pw_alice.into(),
                        revoke: false,
                    }],
                    guest_fds: BTreeMap::new(),
                    reply: tx,
                })
                .await;
            let (res_a, _) = rx.await.unwrap();
            assert_eq!(
                res_a[0].clone().into_result().unwrap_err().errno,
                Errno::EPERM,
                "R2-H9: wheel member denied by /etc/sudoers must fail EPERM"
            );

            // 3. `Call::Sudo` for `bob` (non-wheel, allowed via `%ops`) -> EACCES on empty/wrong pw, Ok on right pw -> uid 0!
            let (tx, rx) = tokio::sync::oneshot::channel();
            actor
                .handle_cmd(KernelCmd::SysBatch {
                    pid: pid_bob,
                    umask: 0o022,
                    calls: vec![abi::Call::Sudo {
                        password: String::new(),
                        revoke: false,
                    }],
                    guest_fds: BTreeMap::new(),
                    reply: tx,
                })
                .await;
            assert_eq!(
                rx.await.unwrap().0[0].clone().into_result().unwrap_err().errno,
                Errno::EACCES
            );
            let (tx, rx) = tokio::sync::oneshot::channel();
            actor
                .handle_cmd(KernelCmd::SysBatch {
                    pid: pid_bob,
                    umask: 0o022,
                    calls: vec![abi::Call::Sudo {
                        password: pw_bob.into(),
                        revoke: false,
                    }],
                    guest_fds: BTreeMap::new(),
                    reply: tx,
                })
                .await;
            rx.await
                .unwrap()
                .0[0]
                .clone()
                .into_result()
                .expect("R2-H9: non-wheel homed user allowed via %ops in /etc/sudoers must succeed");
            assert_eq!(actor.vfs.process_cred(pid_bob).unwrap().identity.id, 0);
        }));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn r2_h10_and_r2_m16_ephemeral_ro_cmdline_and_volatile_oneshot_not_committed() {
        let dir = std::env::temp_dir().join(format!(
            "os-native-r2-h10-m16-{}",
            crate::dev_backend::new_uuid_v4()
        ));
        fs::create_dir_all(&dir).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let hs = Rc::new(NativeSqliteHeadStore::open(&dir).unwrap());
            let ps = Rc::new(NativePackStore::open(&dir).unwrap());
            let clk: Rc<dyn Fn() -> Timespec> = Rc::new(|| Timespec {
                sec: 1_700_000_000,
                nsec: 0,
            });

            // Seed ESP cleanly.
            let (esp_rw, _) = open_or_create_native_esp_with_mode(
                Rc::clone(&hs),
                Rc::clone(&ps),
                None,
                "3",
                Rc::clone(&clk),
                NativeEspSeed::default(),
                None,
                false,
            )
            .await
            .unwrap();
            let mut rcred = Cred::root();
            rcred.umask = 0;
            let mut wo = abi::fs::OpenOptions::new();
            wo.write(true).create_new(true);

            // 1. R2-H10: Non-volatile `NativeRootSpec::Ephemeral` generates `root=tmpfs:ephemeral ro`!
            esp_rw.close_clean().await.unwrap();
            let eph_ro_profile = NativeBootProfile {
                root: NativeRootSpec::Ephemeral,
                volatile: false,
                ..NativeBootProfile::default()
            };
            let res_eph_ro = resolve_native_stage1_esp_with_policy(
                Rc::clone(&hs),
                Rc::clone(&ps),
                &eph_ro_profile,
                Rc::clone(&clk),
                None,
                None,
                None,
                None,
            )
            .await
            .unwrap();
            assert!(
                res_eph_ro.cmdline.contains("root=tmpfs:ephemeral ro"),
                "non-volatile ephemeral cmdline must use ro (R2-H10): {}",
                res_eph_ro.cmdline
            );
            assert!(!res_eph_ro.locked_policy.volatile_mode);
            assert_eq!(
                res_eph_ro.boot_esp_publisher_pins,
                crate::ext_ctl::BootEspPublisherPinsState::Absent
            );
            res_eph_ro.esp.close_clean().await.unwrap();

            // 2. R2-M16: Volatile BLS oneshot entry (`systemd.volatile=yes` in BLS cmdline while
            //    `boot_profile.volatile == false`) MUST NOT unlink or commit `loader/oneshot`!
            let (esp_rw2, _) = open_or_create_native_esp_with_mode(
                Rc::clone(&hs),
                Rc::clone(&ps),
                None,
                "3",
                Rc::clone(&clk),
                NativeEspSeed::default(),
                None,
                false,
            )
            .await
            .unwrap();
            let loader_h = esp_rw2.lookup(&rcred, &esp_rw2.root(), "loader").await.unwrap().handle;
            let entries_h = esp_rw2.lookup(&rcred, &loader_h, "entries").await.unwrap().handle;
            let (_, oh) = esp_rw2
                .create(&rcred, &entries_h, "os-vol.conf", 0o644, &wo)
                .await
                .unwrap();
            esp_rw2
                .write_at(
                    &oh,
                    b"title Volatile Oneshot\nlinux /vmlinuz-os-wasm\noptions root=tmpfs:ephemeral rw systemd.volatile=yes os.usr=current init=/usr/bin/init\n",
                    abi::fs::WriteAt::Offset(0),
                )
                .await
                .unwrap();
            esp_rw2.release(&oh).await.unwrap();
            let (_, oh) = esp_rw2
                .create(&rcred, &loader_h, "oneshot", 0o644, &wo)
                .await
                .unwrap();
            esp_rw2
                .write_at(&oh, b"os-vol.conf\n", abi::fs::WriteAt::Offset(0))
                .await
                .unwrap();
            esp_rw2.release(&oh).await.unwrap();
            esp_rw2.commit_tx_group().await.unwrap();
            esp_rw2.close_clean().await.unwrap();

            let res_vol = resolve_native_stage1_esp_with_policy(
                Rc::clone(&hs),
                Rc::clone(&ps),
                &NativeBootProfile::default(),
                Rc::clone(&clk),
                None,
                None,
                None,
                None,
            )
            .await
            .unwrap();
            assert!(res_vol.locked_policy.volatile_mode);
            assert!(res_vol.esp_ro, "volatile boot must reopen ESP strictly RO");
            assert!(res_vol.active.oneshot_used);
            // `loader/oneshot` MUST still exist on ESP (zero persistent ESP commit in volatile mode)!
            let still_present =
                esp::native_fs_read_file(&*res_vol.esp.as_fs(), &["loader", "oneshot"])
                    .await
                    .expect("R2-M16: volatile boot must NOT unlink or commit loader/oneshot");
            assert_eq!(String::from_utf8_lossy(&still_present).trim(), "os-vol.conf");
            res_vol.esp.close_clean().await.unwrap();
        }));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn r3_b1_fresh_overlay_on_protected_ancestor_rejects_foreign_bottom_lower() {
        let dir = std::env::temp_dir().join(format!(
            "os-native-r3-b1-{}",
            crate::dev_backend::new_uuid_v4()
        ));
        fs::create_dir_all(&dir).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let stage1_mem = Rc::new(MemFs::new(
                FsId("mem:r3-b1-stage1".into()),
                750,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let mut rcred = Cred::root();
            rcred.umask = 0;
            for d in ["sysroot", "tmp"] {
                stage1_mem
                    .mkdir(&rcred, &stage1_mem.root(), d, 0o755)
                    .await
                    .unwrap();
            }
            let s1_tmp = stage1_mem
                .lookup(&rcred, &stage1_mem.root(), "tmp")
                .await
                .unwrap()
                .handle;
            stage1_mem
                .mkdir(&rcred, &s1_tmp, "fake_etc", 0o755)
                .await
                .unwrap();

            let root_mem = Rc::new(MemFs::new(
                FsId("mem:r3-b1-root".into()),
                751,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            for d in ["etc", "usr", "opt", "tmp", "mnt"] {
                root_mem
                    .mkdir(&rcred, &root_mem.root(), d, 0o755)
                    .await
                    .unwrap();
            }
            let etc_h = root_mem
                .lookup(&rcred, &root_mem.root(), "etc")
                .await
                .unwrap()
                .handle;
            let os_h = root_mem
                .mkdir(&rcred, &etc_h, "os", 0o755)
                .await
                .unwrap()
                .handle;
            root_mem
                .mkdir(&rcred, &os_h, "homed-keys", 0o755)
                .await
                .unwrap();
            root_mem
                .mkdir(&rcred, &etc_h, "os-trust", 0o755)
                .await
                .unwrap();
            let usr_h = root_mem
                .lookup(&rcred, &root_mem.root(), "usr")
                .await
                .unwrap()
                .handle;
            root_mem.mkdir(&rcred, &usr_h, "lib", 0o755).await.unwrap();
            let mut wo = abi::fs::OpenOptions::new();
            wo.write(true).create_new(true);
            let (_, oh) = root_mem
                .create(&rcred, &etc_h, "os-release", 0o444, &wo)
                .await
                .unwrap();
            root_mem
                .write_at(
                    &oh,
                    crate::ext_ctl::UNIFIED_HOST_OS_RELEASE.as_bytes(),
                    abi::fs::WriteAt::Offset(0),
                )
                .await
                .unwrap();
            root_mem.release(&oh).await.unwrap();
            let tmp_h = root_mem
                .lookup(&rcred, &root_mem.root(), "tmp")
                .await
                .unwrap()
                .handle;
            let fake_etc = root_mem
                .mkdir(&rcred, &tmp_h, "fake_etc", 0o755)
                .await
                .unwrap()
                .handle;
            let (_, foh) = root_mem
                .create(&rcred, &fake_etc, "os-release", 0o644, &wo)
                .await
                .unwrap();
            root_mem
                .write_at(&foh, b"ID=forged\n", abi::fs::WriteAt::Offset(0))
                .await
                .unwrap();
            root_mem.release(&foh).await.unwrap();

            let (mut actor, _, _) = build_minimal_actor(
                &dir,
                Rc::new(MountBacking::new(
                    stage1_mem as Rc<dyn Filesystem>,
                    FsType::TmpFs,
                )),
                None,
            )
            .await;
            actor.boot_volatile_mode = false;
            actor.vfs.set_volatile_overlay_allowed(false);
            actor
                .vfs
                .mount_on_namespace(
                    &actor.vfs.system_namespace(),
                    &rcred,
                    Rc::new(MountBacking::new(
                        root_mem as Rc<dyn Filesystem>,
                        FsType::TmpFs,
                    )),
                    None,
                    "sysroot",
                    "/sysroot",
                    MountFlags::default(),
                    0,
                    None,
                )
                .await
                .unwrap();

            // 1. Stage 1 `/sysroot/etc` overlay with foreign bottom lower MUST fail `EPERM`!
            assert_eq!(
                actor
                    .mount_checked(
                        1,
                        "overlay",
                        "/sysroot/etc",
                        Some("overlay"),
                        0,
                        Some("lowerdir=/tmp/fake_etc"),
                    )
                    .await
                    .unwrap_err(),
                Errno::EPERM,
                "Stage 1 /sysroot/etc overlay with foreign bottom lower must fail EPERM"
            );

            // Switch to Stage 2 root.
            actor.vfs.chdir(1, "/sysroot").await.unwrap();
            actor
                .mount_checked(1, ".", "/", None, mount_flags::MS_MOVE, None)
                .await
                .unwrap();
            actor.vfs.chroot(1, ".").await.unwrap();
            actor.vfs.chdir(1, "/").await.unwrap();

            // 2. Stage 2 `mount -t overlay -o lowerdir=/tmp/fake_etc /etc` MUST fail `EPERM`!
            for (target, opts) in [
                ("/etc", "lowerdir=/tmp/fake_etc"),
                ("//etc/.", "lowerdir=/tmp/fake_etc"),
                ("/etc", "lowerdir=/etc:/tmp/fake_etc"),
                ("/etc/os", "lowerdir=/tmp/fake_etc"),
                ("/usr", "lowerdir=/tmp/fake_etc"),
                ("/usr/lib", "lowerdir=/tmp/fake_etc"),
            ] {
                assert_eq!(
                    actor
                        .mount_checked(1, "overlay", target, Some("overlay"), 0, Some(opts))
                        .await
                        .unwrap_err(),
                    Errno::EPERM,
                    "R3-B1: overlay mount on {target} with {opts} must fail EPERM"
                );
            }

            // 3. Relative `.` from `cwd=/etc` with foreign bottom lower MUST also fail `EPERM`!
            actor.vfs.chdir(1, "/etc").await.unwrap();
            assert_eq!(
                actor
                    .mount_checked(
                        1,
                        "overlay",
                        ".",
                        Some("overlay"),
                        0,
                        Some("lowerdir=/tmp/fake_etc"),
                    )
                    .await
                    .unwrap_err(),
                Errno::EPERM
            );
            actor.vfs.chdir(1, "/").await.unwrap();

            // 4. Genuine `/etc/os-release` remains untouched!
            let os_rel = read_vfs_file_as_root(&actor.vfs, "/etc/os-release")
                .await
                .unwrap();
            assert_eq!(os_rel, crate::ext_ctl::UNIFIED_HOST_OS_RELEASE.as_bytes());
        }));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn r3_m8_dm_cowfs_handle_dropped_from_dm_cowfs_mounts_on_unmount() {
        let dir = std::env::temp_dir().join(format!(
            "os-native-r3-m8-{}",
            crate::dev_backend::new_uuid_v4()
        ));
        fs::create_dir_all(&dir).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let root_mem = Rc::new(MemFs::new(
                FsId("mem:r3-m8-root".into()),
                752,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let mut rcred = Cred::root();
            rcred.umask = 0;
            for d in ["mnt", "img"] {
                root_mem
                    .mkdir(&rcred, &root_mem.root(), d, 0o755)
                    .await
                    .unwrap();
            }
            let mnt_h = root_mem
                .lookup(&rcred, &root_mem.root(), "mnt")
                .await
                .unwrap()
                .handle;
            root_mem.mkdir(&rcred, &mnt_h, "enc", 0o755).await.unwrap();

            let (mut actor, _, _) = build_minimal_actor(
                &dir,
                Rc::new(MountBacking::new(
                    root_mem as Rc<dyn Filesystem>,
                    FsType::TmpFs,
                )),
                None,
            )
            .await;

            // Create a 4 MiB LUKS2 backing file, unlock via `DmCryptRegistry`, format CowFs inside.
            let img_len = crate::homed_ctl::HOMED_MIN_IMAGE_BYTES;
            let mut raw = vec![0u8; img_len as usize];
            {
                let mut cur = std::io::Cursor::new(raw.as_mut_slice());
                os_luks2::format_to_writer(
                    &mut cur,
                    b"r3-m8-pass",
                    &os_luks2::FormatOptions {
                        data_offset: Some(1024 * 1024),
                        hdr_size: Some(65_536),
                        kdf: os_luks2::kdf::KdfParams::Argon2id {
                            time: 1,
                            memory_kib: 47_104,
                            cpus: 1,
                        },
                        ..os_luks2::FormatOptions::default()
                    },
                )
                .unwrap();
            }
            write_file_on_vfs(&actor.vfs, "/img/enc.luks", &raw, 0o600)
                .await
                .unwrap();
            let fd = actor
                .vfs
                .openat(1, StartAnchor::Root, "/img/enc.luks", abi::O_RDWR, 0)
                .await
                .unwrap();
            let backing_file = actor.vfs.get_file(1, fd).unwrap();
            let unlocked = os_luks2::open_from_reader(
                &mut std::io::Cursor::new(raw.as_slice()),
                b"r3-m8-pass",
                &os_luks2::kdf::KdfLimits::default(),
            )
            .unwrap();
            actor.vfs.close(1, fd).await.unwrap();

            let dm_reg = Arc::clone(actor.dev_fs.backend().dm_reg());
            dm_reg
                .create_mapping_from_unlocked(
                    &rcred,
                    backing_file,
                    "r3-m8-vol".into(),
                    "/img/enc.luks".into(),
                    unlocked,
                    false,
                )
                .await
                .unwrap();
            let (dm_dev, dm_guard) = dm_reg.acquire_mount("r3-m8-vol", true).unwrap();
            let blk = Rc::new(os_cowfs::DmCryptBlockBacking(dm_dev));
            let store = os_cowfs::format_block_store(blk, VolumeId("vol-r3-m8".into()))
                .await
                .unwrap();
            let vid = store.volume_id();
            CowFs::format_volume(
                &store,
                &store,
                vid.clone(),
                0,
                0,
                0o755,
                Timespec {
                    sec: 1_700_000_000,
                    nsec: 0,
                },
            )
            .await
            .unwrap();
            let dm_fs: crate::homed_ctl::DmCowFs = Rc::new(
                CowFs::open(
                    Rc::new(store.clone()),
                    Rc::new(store),
                    vid,
                    CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                    CowFsConfig::local_native(Rc::clone(&actor.clock)),
                )
                .await
                .unwrap(),
            );
            let weak_fs = Rc::downgrade(&dm_fs);
            let backing = build_dm_cowfs_mount_backing(
                &actor.dm_cowfs_mounts,
                &actor.detached_dm_cowfs_to_close,
                dm_fs,
                false,
                dm_guard,
            );
            actor
                .vfs
                .mount_on_namespace(
                    &actor.vfs.system_namespace(),
                    &rcred,
                    backing,
                    None,
                    "/dev/mapper/r3-m8-vol",
                    "/mnt/enc",
                    MountFlags::default(),
                    0,
                    None,
                )
                .await
                .unwrap();
            assert_eq!(actor.dm_cowfs_mounts.borrow().len(), 1);
            assert!(weak_fs.upgrade().is_some());

            // Unmount `/mnt/enc` -> strong handle MUST be dropped immediately from `dm_cowfs_mounts`!
            actor.vfs.umount2(1, "/mnt/enc", 0).await.unwrap();
            assert!(
                actor.dm_cowfs_mounts.borrow().is_empty(),
                "R3-M8: dm_cowfs_mounts must drop strong Rc<DmCowFs> on unmount"
            );
            assert!(
                weak_fs.upgrade().is_none(),
                "R3-M8: unmounted DmCowFs must not be retained alive by dm_cowfs_mounts"
            );
            // `dm_guard` was released on unmount, so removing the dm-crypt mapping succeeds immediately!
            dm_reg.remove_mapping(&rcred, "r3-m8-vol").await.unwrap();
            assert!(actor.close_all_cowfs_clean().await.unwrap());
        }));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn r3_m18_failed_stage1_early_confext_prep_cleans_up_run_mounts_and_cached_bases() {
        use os_cowfs::{
            CowPackEntry, CowPackEntryKind, CowPackOptions, pack_entries_to_cowpack_vec,
        };
        use os_image::{CatalogDdiManifestV4, CatalogScope, DdiKind, PublisherPin};

        let dir = std::env::temp_dir().join(format!(
            "os-native-r3-m18-{}",
            crate::dev_backend::new_uuid_v4()
        ));
        fs::create_dir_all(&dir).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let mldsa_seed = [0x93u8; 32];
            let slh_sk: [u8; os_image::SLH_DSA_SHA2_256S_SECRET_KEY_LEN] = os_image::unhex::<128>(
                "1635547392b1d0ef0e2d4c6b8aa9c8e70625446382a1c0dffe1d3c5b7a99b8d7f\
                 61534537291b0cfee0d2c4b6a89a8c7e60524436281a0bfdefd1c3b5a7998b7d\
                 6f51433527190afceed0c2b4a6988a7c6e504234261809fbeddfc1b3a5978970b\
                 a60f68a6b44ee491e7dded3de1eda5ac3d5a4851097cbccd8717961edffc8b",
            )
            .unwrap();
            let mldsa_pk = os_image::mldsa87_public_key_from_seed(&mldsa_seed);
            let slh_pk = os_image::slh_dsa_public_key_from_secret(&slh_sk).unwrap();
            let now_u64 = now_secs();
            let pin = PublisherPin {
                key_id: "r3-m18-k1".into(),
                mldsa_87_pk_b64: os_image::b64url_encode(&mldsa_pk),
                slh_dsa_sha2_256s_pk_b64: os_image::b64url_encode(&slh_pk),
                scope: CatalogScope::Private,
                publisher: "r3-m18-pub".into(),
                revoked: false,
            };
            let pins_json = serde_json::to_vec(&vec![pin]).unwrap();
            let mk_file = |path: &str, mode: u16, content: &[u8]| CowPackEntry {
                path: path.to_string(),
                kind: CowPackEntryKind::File(content.to_vec()),
                mode,
                uid: 0,
                gid: 0,
                mtime: Timespec { sec: 0, nsec: 0 },
                xattrs: BTreeMap::new(),
            };
            let (raw, res) = pack_entries_to_cowpack_vec(
                &[
                    mk_file(
                        "/etc/extension-release.d/extension-release.10-early-m18",
                        0o644,
                        b"ID=os\nVERSION_ID=3\nSYSEXT_SCOPE=initrd\nARCHITECTURE=wasm32\n",
                    ),
                    mk_file("/etc/early-m18.conf", 0o644, b"ok=1\n"),
                ],
                &CowPackOptions::default(),
            )
            .unwrap();
            let manifest = CatalogDdiManifestV4 {
                schema_version: os_image::CATALOG_DDI_VERSION,
                publisher: "r3-m18-pub".into(),
                scope: CatalogScope::Private,
                kind: DdiKind::Confext,
                slug: "10-early-m18".into(),
                version: "1.0.0".into(),
                publisher_key_id: "r3-m18-k1".into(),
                key_epoch: 1,
                root_digest_sha384: res.root_digest.to_hex(),
                encryption_mode: None,
                oci_ref: None,
                volume_id: None,
                tenant: None,
                description: None,
                architecture: Some("wasm32".into()),
                size_bytes: Some(raw.len() as u64),
                created_at: Some(now_u64),
                release_seq: None,
            };
            let man_json = serde_json::to_vec(&manifest).unwrap();
            let sig_json = serde_json::to_vec(
                &os_image::sign_catalog_ddi_v4(&man_json, &mldsa_seed, &slh_sk).unwrap(),
            )
            .unwrap();

            let mut rcred = Cred::root();
            rcred.umask = 0;
            let mut wo = abi::fs::OpenOptions::new();
            wo.write(true).create_new(true);

            let stage1_mem = Rc::new(MemFs::new(
                FsId("mem:r3-m18-stage1".into()),
                753,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            for d in ["sysroot", "run"] {
                stage1_mem
                    .mkdir(&rcred, &stage1_mem.root(), d, 0o755)
                    .await
                    .unwrap();
            }
            let run_h = stage1_mem
                .lookup(&rcred, &stage1_mem.root(), "run")
                .await
                .unwrap()
                .handle;
            let run_os = stage1_mem
                .mkdir(&rcred, &run_h, "os", 0o755)
                .await
                .unwrap()
                .handle;
            // Obstruct `/run/os/early-confext-lowers` with a DIRECTORY so writing the lowers file
            // fails AFTER the early confext is mounted into `/run/os/early-confexts/10-early-m18`
            // and `base_etc`/`base_opt`/`host_os_release` are cached!
            stage1_mem
                .mkdir(&rcred, &run_os, "early-confext-lowers", 0o755)
                .await
                .unwrap();

            let sysroot_mem = Rc::new(MemFs::new(
                FsId("mem:r3-m18-sysroot".into()),
                754,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let etc_h = sysroot_mem
                .mkdir(&rcred, &sysroot_mem.root(), "etc", 0o755)
                .await
                .unwrap()
                .handle;
            sysroot_mem
                .mkdir(&rcred, &sysroot_mem.root(), "opt", 0o755)
                .await
                .unwrap();
            let trust_h = sysroot_mem
                .mkdir(&rcred, &etc_h, "os-trust", 0o755)
                .await
                .unwrap()
                .handle;
            let (_, oh) = sysroot_mem
                .create(&rcred, &etc_h, "os-release", 0o444, &wo)
                .await
                .unwrap();
            sysroot_mem
                .write_at(
                    &oh,
                    crate::ext_ctl::UNIFIED_HOST_OS_RELEASE.as_bytes(),
                    abi::fs::WriteAt::Offset(0),
                )
                .await
                .unwrap();
            sysroot_mem.release(&oh).await.unwrap();
            let (_, ph) = sysroot_mem
                .create(&rcred, &trust_h, "publisher-pins.json", 0o444, &wo)
                .await
                .unwrap();
            sysroot_mem
                .write_at(&ph, &pins_json, abi::fs::WriteAt::Offset(0))
                .await
                .unwrap();
            sysroot_mem.release(&ph).await.unwrap();

            let extra_fs = Rc::new(MemFs::new(
                FsId("mem:r3-m18-extra".into()),
                755,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let cdir = extra_fs
                .mkdir(&rcred, &extra_fs.root(), "confext", 0o755)
                .await
                .unwrap()
                .handle;
            for (n, b) in [
                ("10-early-m18_1.0.0.raw", &raw),
                ("10-early-m18_1.0.0.manifest.json", &man_json),
                ("10-early-m18_1.0.0.sig.json", &sig_json),
            ] {
                let (_, eh) = extra_fs.create(&rcred, &cdir, n, 0o644, &wo).await.unwrap();
                extra_fs
                    .write_at(&eh, b, abi::fs::WriteAt::Offset(0))
                    .await
                    .unwrap();
                extra_fs.release(&eh).await.unwrap();
            }

            let (mut actor, _, _) = build_minimal_actor(
                &dir,
                Rc::new(MountBacking::new(
                    stage1_mem as Rc<dyn Filesystem>,
                    FsType::TmpFs,
                )),
                None,
            )
            .await;
            actor.stage1_extra_fs = Some(extra_fs);
            actor
                .vfs
                .mount_on_namespace(
                    &actor.vfs.system_namespace(),
                    &rcred,
                    Rc::new(MountBacking::new(
                        sysroot_mem as Rc<dyn Filesystem>,
                        FsType::TmpFs,
                    )),
                    None,
                    "sysroot",
                    "/sysroot",
                    MountFlags::default(),
                    0,
                    None,
                )
                .await
                .unwrap();

            // 1. Failing Stage 1 prep MUST clean up `/run` per-extension mounts AND cached base handles!
            actor
                .prepare_stage1_sysroot_early_confexts()
                .await
                .expect_err("obstructed early-confext-lowers must fail Stage 1 prep");
            assert!(
                actor.ext.early_confext_mount_ids.is_empty(),
                "R3-M18: /run per-extension mount tracking must be cleaned up on failure"
            );
            assert!(
                actor.ext.base_etc.is_none()
                    && actor.ext.base_opt.is_none()
                    && actor.ext.host_os_release.is_none(),
                "R3-M18: cached base handles and host_os_release must be cleared on failure"
            );
            assert!(
                actor.ext.stage1_satisfied_initrd_confexts.is_empty() && !actor.ext.confext_merged
            );
            assert_eq!(
                actor
                    .vfs
                    .statat(
                        1,
                        StartAnchor::Root,
                        "/run/os/early-confexts/10-early-m18",
                        false,
                    )
                    .await
                    .unwrap_err(),
                Errno::ENOENT,
                "R3-M18: per-extension mountpoint dir must be unmounted and removed on failure"
            );

            // 2. Remove obstruction and retry -> succeeds cleanly with zero stale mounts!
            actor
                .vfs
                .unlinkat(1, StartAnchor::Root, "/run/os/early-confext-lowers", true)
                .await
                .unwrap();
            actor
                .prepare_stage1_sysroot_early_confexts()
                .await
                .expect("retry after cleaning up obstruction must succeed cleanly");
            assert_eq!(actor.ext.early_confext_mount_ids.len(), 1);
            assert!(actor.ext.base_etc.is_some());
            assert_eq!(
                actor
                    .ext
                    .stage1_satisfied_initrd_confexts
                    .get("10-early-m18")
                    .map(String::as_str),
                Some("1.0.0")
            );
        }));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn r3_m19_stage2_skips_mnt_tmpfs_when_fstab_defines_mnt() {
        let dir = std::env::temp_dir().join(format!(
            "os-native-r3-m19-{}",
            crate::dev_backend::new_uuid_v4()
        ));
        fs::create_dir_all(&dir).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let mut rcred = Cred::root();
            rcred.umask = 0;
            let mut wo = abi::fs::OpenOptions::new();
            wo.write(true).create_new(true);

            // Boot with `/etc/fstab` explicitly defining an active `/mnt` mount!
            let root_mem = Rc::new(MemFs::new(
                FsId("mem:r3-m19-root".into()),
                756,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            for d in ["etc", "usr", "opt", "var", "mnt", "run", "tmp"] {
                root_mem
                    .mkdir(&rcred, &root_mem.root(), d, 0o755)
                    .await
                    .unwrap();
            }
            let etc_h = root_mem
                .lookup(&rcred, &root_mem.root(), "etc")
                .await
                .unwrap()
                .handle;
            let (_, fh) = root_mem
                .create(&rcred, &etc_h, "fstab", 0o644, &wo)
                .await
                .unwrap();
            root_mem
                .write_at(
                    &fh,
                    b"/dev/vd1 /mnt cowfs defaults 0 0\n",
                    abi::fs::WriteAt::Offset(0),
                )
                .await
                .unwrap();
            root_mem.release(&fh).await.unwrap();

            let (mut actor, _, _) = build_minimal_actor(
                &dir,
                Rc::new(MountBacking::new(
                    root_mem as Rc<dyn Filesystem>,
                    FsType::TmpFs,
                )),
                None,
            )
            .await;
            let root_dev = actor
                .vfs
                .statat(1, StartAnchor::Root, "/", false)
                .await
                .unwrap()
                .dev;
            actor.apply_stage2_amutable_layout().await.unwrap();
            let mnt_st = actor
                .vfs
                .statat(1, StartAnchor::Root, "/mnt", false)
                .await
                .unwrap();
            assert_eq!(
                mnt_st.dev, root_dev,
                "R3-M19: Stage 2 must NOT auto-mount tmpfs on /mnt when /etc/fstab defines /mnt"
            );
        }));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn r3_m20_sudoers_account_snapshot_includes_etc_hostname() {
        let dir = std::env::temp_dir().join(format!(
            "os-native-r3-m20-{}",
            crate::dev_backend::new_uuid_v4()
        ));
        fs::create_dir_all(&dir).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let root_mem = Rc::new(MemFs::new(
                FsId("mem:r3-m20-sudo".into()),
                757,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let mut rcred = Cred::root();
            rcred.umask = 0;
            for d in ["etc", "home", "root"] {
                root_mem
                    .mkdir(&rcred, &root_mem.root(), d, 0o755)
                    .await
                    .unwrap();
            }
            let (mut actor, _, _) = build_minimal_actor(
                &dir,
                Rc::new(MountBacking::new(root_mem as Rc<dyn Filesystem>, FsType::TmpFs)),
                None,
            )
            .await;

            // Seed `/etc/hostname` = `workstation.internal` and host-qualified `/etc/sudoers`:
            // - `alice` is granted on `workstation` AND denied on foreign `otherhost` (previously
            //   BOTH broke when `/etc/hostname` was omitted from `VfsAccountFs`!).
            // - `bob` is granted ONLY on foreign `otherhost` (must remain denied on `workstation`!).
            write_file_on_vfs(
                &actor.vfs,
                "/etc/passwd",
                os_kernel::accounts::DEFAULT_PASSWD.as_bytes(),
                0o644,
            )
            .await
            .unwrap();
            write_file_on_vfs(
                &actor.vfs,
                "/etc/group",
                os_kernel::accounts::DEFAULT_GROUP.as_bytes(),
                0o644,
            )
            .await
            .unwrap();
            write_file_on_vfs(
                &actor.vfs,
                "/etc/shadow",
                os_kernel::accounts::DEFAULT_SHADOW.as_bytes(),
                0o600,
            )
            .await
            .unwrap();
            write_file_on_vfs(&actor.vfs, "/etc/hostname", b"workstation.internal\n", 0o644)
                .await
                .unwrap();
            let sudoers = "root ALL=(ALL:ALL) ALL\nalice workstation=(ALL:ALL) ALL\nalice otherhost=(ALL:ALL) !ALL\nbob otherhost=(ALL:ALL) ALL\n";
            write_file_on_vfs(&actor.vfs, "/etc/sudoers", sudoers.as_bytes(), 0o440)
                .await
                .unwrap();

            // Verify `VfsAccountFs::load` snapshots `/etc/hostname`.
            let snap = VfsAccountFs::load(&actor.vfs, &[]).await.unwrap();
            assert_eq!(
                os_kernel::accounts::AccountFs::read_file(&snap, "/etc/hostname").unwrap(),
                b"workstation.internal\n"
            );

            let (sk, signer) = make_homed_signer(0x75, false);
            let pw_alice = "alice-host-pass";
            let pw_bob = "bob-host-pass";
            let (rec_a, priv_a) = make_alice_record(
                1,
                "Alice Host Allowed",
                60001,
                vec![],
                "/bin/sh",
                make_argon2id_phc(pw_alice, [0x75u8; 16]),
            );
            let signed_a = sign_homed_record(&sk, &signer.key_id, rec_a, Some(priv_a));
            let priv_b = abi::homed::HomedPrivileged {
                hashed_password: vec![make_argon2id_phc(pw_bob, [0x76u8; 16])],
            };
            let rec_b = abi::homed::HomedRecord {
                format: abi::homed::HOMED_RECORD_FORMAT.into(),
                version: abi::homed::HOMED_RECORD_VERSION,
                user_name: "bob".into(),
                uid: 60002,
                gid: 60002,
                real_name: "Bob Foreign Host".into(),
                home_directory: "/home/bob".into(),
                shell: "/bin/sh".into(),
                member_of: vec![],
                environment: Vec::new(),
                storage: abi::homed::HomedStorage::Luks2 {
                    image_path: "/home/bob.home".into(),
                    luks_uuid: "bbbbbbbb-cccc-4ddd-8eee-fffffffffff2".into(),
                    luks_cipher: abi::homed::HOMED_LUKS_CIPHER.into(),
                    luks_volume_key_size: abi::homed::HOMED_LUKS_VOLUME_KEY_SIZE,
                },
                quota_bytes: None,
                pqc_pubkey_b64: None,
                revision: 1,
                last_change_usec: 1_700_000_000_000_000,
                privileged_hash_sha384: crate::homed_seam::compute_privileged_hash_sha384(&priv_b)
                    .unwrap(),
            };
            let signed_b = sign_homed_record(&sk, &signer.key_id, rec_b, Some(priv_b));
            let static_pw = os_kernel::accounts::parse_passwd(os_kernel::accounts::DEFAULT_PASSWD).unwrap();
            let static_gr = os_kernel::accounts::parse_group(os_kernel::accounts::DEFAULT_GROUP).unwrap();
            actor
                .homed
                .registry
                .register_active(signed_a, &static_pw, &static_gr, "/home/alice")
                .unwrap();
            actor
                .homed
                .registry
                .register_active(signed_b, &static_pw, &static_gr, "/home/bob")
                .unwrap();

            for (uid, name) in [(60001u32, "alice"), (60002u32, "bob")] {
                let id = Identity {
                    id: uid,
                    group: uid,
                    groups: BTreeSet::from([uid]),
                };
                let mut spec = SpawnSpec::new(
                    name,
                    LocalCred::local_only(id.clone(), 0o022),
                    HOST_LABEL,
                );
                spec.ppid = Some(1);
                let pid = actor
                    .proc_table
                    .borrow_mut()
                    .spawn(spec, now_secs())
                    .unwrap()
                    .pid;
                actor.vfs.fork_process(1, pid, 0).unwrap();
                actor
                    .vfs
                    .set_cred(
                        pid,
                        Cred {
                            identity: id,
                            umask: 0o022,
                            token: None,
                        },
                    )
                    .unwrap();
                let creds = actor.eval_getcreds(pid).await.unwrap();
                if uid == 60001 {
                    assert!(
                        creds.can_sudo,
                        "R3-M20: alice granted on workstation (and denied only on otherhost) must have can_sudo=true"
                    );
                } else {
                    assert!(
                        !creds.can_sudo,
                        "R3-M20: bob granted only on otherhost must have can_sudo=false on workstation"
                    );
                }
            }
        }));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn r4_h7_lazy_mnt_detach_dirty_dm_cowfs_preserves_committed_data() {
        let dir = std::env::temp_dir().join(format!(
            "os-native-r4-h7-{}",
            crate::dev_backend::new_uuid_v4()
        ));
        fs::create_dir_all(&dir).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let root_mem = Rc::new(MemFs::new(
                FsId("mem:r4-h7-root".into()),
                761,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let mut rcred = Cred::root();
            rcred.umask = 0;
            for d in ["mnt", "img"] {
                root_mem
                    .mkdir(&rcred, &root_mem.root(), d, 0o755)
                    .await
                    .unwrap();
            }
            let mnt_h = root_mem
                .lookup(&rcred, &root_mem.root(), "mnt")
                .await
                .unwrap()
                .handle;
            root_mem.mkdir(&rcred, &mnt_h, "enc", 0o755).await.unwrap();

            let (mut actor, _, _) = build_minimal_actor(
                &dir,
                Rc::new(MountBacking::new(
                    root_mem as Rc<dyn Filesystem>,
                    FsType::TmpFs,
                )),
                None,
            )
            .await;

            // Create a 4 MiB LUKS2 backing file, unlock via `DmCryptRegistry`, format CowFs inside.
            let img_len = crate::homed_ctl::HOMED_MIN_IMAGE_BYTES;
            let mut raw = vec![0u8; img_len as usize];
            {
                let mut cur = std::io::Cursor::new(raw.as_mut_slice());
                os_luks2::format_to_writer(
                    &mut cur,
                    b"r4-h7-pass",
                    &os_luks2::FormatOptions {
                        data_offset: Some(1024 * 1024),
                        hdr_size: Some(65_536),
                        kdf: os_luks2::kdf::KdfParams::Argon2id {
                            time: 1,
                            memory_kib: 47_104,
                            cpus: 1,
                        },
                        ..os_luks2::FormatOptions::default()
                    },
                )
                .unwrap();
            }
            write_file_on_vfs(&actor.vfs, "/img/enc.luks", &raw, 0o600)
                .await
                .unwrap();
            let fd = actor
                .vfs
                .openat(1, StartAnchor::Root, "/img/enc.luks", abi::O_RDWR, 0)
                .await
                .unwrap();
            let backing_file = actor.vfs.get_file(1, fd).unwrap();
            let unlocked = os_luks2::open_from_reader(
                &mut std::io::Cursor::new(raw.as_slice()),
                b"r4-h7-pass",
                &os_luks2::kdf::KdfLimits::default(),
            )
            .unwrap();
            actor.vfs.close(1, fd).await.unwrap();

            let dm_reg = Arc::clone(actor.dev_fs.backend().dm_reg());
            dm_reg
                .create_mapping_from_unlocked(
                    &rcred,
                    backing_file,
                    "r4-h7-vol".into(),
                    "/img/enc.luks".into(),
                    unlocked,
                    false,
                )
                .await
                .unwrap();

            // Format the CowFs volume inside the dm-crypt container once.
            {
                let (dm_dev, dm_guard) = dm_reg.acquire_mount("r4-h7-vol", true).unwrap();
                let blk = Rc::new(os_cowfs::DmCryptBlockBacking(dm_dev));
                let store = os_cowfs::format_block_store(blk, VolumeId("vol-r4-h7".into()))
                    .await
                    .unwrap();
                let vid = store.volume_id();
                CowFs::format_volume(
                    &store,
                    &store,
                    vid,
                    0,
                    0,
                    0o755,
                    Timespec {
                        sec: 1_700_000_000,
                        nsec: 0,
                    },
                )
                .await
                .unwrap();
                drop(dm_guard);
            }

            // Helper to open & mount the RW DmCowFs at `/mnt/enc`.
            async fn mount_dm(
                actor: &KernelActor,
                dm_reg: &Arc<vfs::drivers::dmcrypt::DmCryptRegistry>,
                rcred: &Cred,
            ) -> crate::homed_ctl::DmCowFs {
                let (dm_dev, dm_guard) = dm_reg.acquire_mount("r4-h7-vol", true).unwrap();
                let blk = Rc::new(os_cowfs::DmCryptBlockBacking(dm_dev));
                let store = os_cowfs::open_block_store(blk).await.unwrap();
                let vid = store.volume_id();
                let dm_fs: crate::homed_ctl::DmCowFs = Rc::new(
                    CowFs::open(
                        Rc::new(store.clone()),
                        Rc::new(store),
                        vid,
                        CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                        CowFsConfig::local_native(Rc::clone(&actor.clock)),
                    )
                    .await
                    .unwrap(),
                );
                let backing = build_dm_cowfs_mount_backing(
                    &actor.dm_cowfs_mounts,
                    &actor.detached_dm_cowfs_to_close,
                    Rc::clone(&dm_fs),
                    false,
                    dm_guard,
                );
                actor
                    .vfs
                    .mount_on_namespace(
                        &actor.vfs.system_namespace(),
                        rcred,
                        backing,
                        None,
                        "/dev/mapper/r4-h7-vol",
                        "/mnt/enc",
                        MountFlags::default(),
                        0,
                        None,
                    )
                    .await
                    .unwrap();
                dm_fs
            }

            // 1. Lazy `MNT_DETACH` (flags=2) with NO open FDs after writing uncommitted data:
            //    `on_release` MUST queue the dirty `DmCowFs` into `detached_dm_cowfs_to_close`
            //    (NOT drop it dirty!), and draining MUST commit all data before releasing `dm_guard`!
            let dm_fs1 = mount_dm(&actor, &dm_reg, &rcred).await;
            let f1 = actor
                .vfs
                .openat(
                    1,
                    StartAnchor::Root,
                    "/mnt/enc/lazy1.txt",
                    abi::O_CREAT | abi::O_WRONLY,
                    0o644,
                )
                .await
                .unwrap();
            actor
                .vfs
                .pwrite(1, f1, b"lazy-detach-data-1", 0)
                .await
                .unwrap();
            actor.vfs.close(1, f1).await.unwrap();
            assert!(dm_fs1.has_dirty_overlay());
            drop(dm_fs1);

            actor.vfs.umount2(1, "/mnt/enc", 2).await.unwrap();
            assert!(actor.dm_cowfs_mounts.borrow().is_empty());
            assert_eq!(
                actor.detached_dm_cowfs_to_close.borrow().len(),
                1,
                "R4-H7: dirty DmCowFs detached via MNT_DETACH must be queued for async flush/close"
            );
            actor.drain_detached_dm_cowfs_to_close().await.unwrap();
            assert!(actor.detached_dm_cowfs_to_close.borrow().is_empty());

            // 2. Lazy `MNT_DETACH` WITH an open writable FD, writing MORE bytes AFTER `MNT_DETACH`,
            //    then closing the FD -> `on_release` captures dirty `DmCowFs`, and `close_all_cowfs_clean`
            //    commits it before shutting down!
            let dm_fs2 = mount_dm(&actor, &dm_reg, &rcred).await;
            // First verify `lazy1.txt` survived reopen from disk!
            let read1 = read_vfs_file_as_root(&actor.vfs, "/mnt/enc/lazy1.txt")
                .await
                .expect("R4-H7: lazy1.txt must survive MNT_DETACH and reopen");
            assert_eq!(read1, b"lazy-detach-data-1");

            let f2 = actor
                .vfs
                .openat(
                    1,
                    StartAnchor::Root,
                    "/mnt/enc/lazy2.txt",
                    abi::O_CREAT | abi::O_WRONLY,
                    0o644,
                )
                .await
                .unwrap();
            actor.vfs.umount2(1, "/mnt/enc", 2).await.unwrap();
            // Write AFTER `MNT_DETACH` returned, then close!
            actor
                .vfs
                .pwrite(1, f2, b"post-detach-open-fd-write", 0)
                .await
                .unwrap();
            drop(dm_fs2);
            actor.vfs.close(1, f2).await.unwrap();
            assert_eq!(
                actor.detached_dm_cowfs_to_close.borrow().len(),
                1,
                "R4-H7: final FD close on lazy-detached dirty DmCowFs must queue flush/close"
            );
            // Drain & verify `lazy2.txt` persisted durably to the LUKS2 block store!
            actor.drain_detached_dm_cowfs_to_close().await.unwrap();

            let (dm_dev_chk, dm_guard_chk) = dm_reg.acquire_mount("r4-h7-vol", false).unwrap();
            let blk_chk = Rc::new(os_cowfs::DmCryptBlockBacking(dm_dev_chk));
            let store_chk = os_cowfs::open_block_store(blk_chk).await.unwrap();
            let vid_chk = store_chk.volume_id();
            let ro_fs = CowFs::open(
                Rc::new(store_chk.clone()),
                Rc::new(store_chk),
                vid_chk,
                CowFsOpenMode::ReadOnly,
                CowFsConfig::local_native(Rc::clone(&actor.clock)),
            )
            .await
            .unwrap();
            let ent2 = ro_fs
                .lookup(&rcred, &ro_fs.root(), "lazy2.txt")
                .await
                .unwrap();
            let mut ro_opts = abi::fs::OpenOptions::new();
            ro_opts.read(true);
            let open2 = ro_fs.open(&rcred, &ent2.handle, &ro_opts).await.unwrap();
            let mut buf = vec![0u8; 64];
            let n = ro_fs.read_at(&open2, &mut buf, 0).await.unwrap();
            ro_fs.release(&open2).await.unwrap();
            ro_fs.close_clean().await.unwrap();
            drop(dm_guard_chk);
            assert_eq!(
                &buf[..n],
                b"post-detach-open-fd-write",
                "R4-H7: post-MNT_DETACH open-FD write must be durably committed on release"
            );

            assert!(actor.close_all_cowfs_clean().await.unwrap());
        }));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn r4_m11_rollback_stage1_early_confexts_retains_failed_detach_tracking() {
        let dir = std::env::temp_dir().join(format!(
            "os-native-r4-m11-{}",
            crate::dev_backend::new_uuid_v4()
        ));
        fs::create_dir_all(&dir).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let mut rcred = Cred::root();
            rcred.umask = 0;
            let root_mem = Rc::new(MemFs::new(
                FsId("mem:r4-m11-root".into()),
                762,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let run_h = root_mem.mkdir(&rcred, &root_mem.root(), "run", 0o755).await.unwrap().handle;
            let os_h = root_mem.mkdir(&rcred, &run_h, "os", 0o755).await.unwrap().handle;
            let ec_h = root_mem.mkdir(&rcred, &os_h, "early-confexts", 0o700).await.unwrap().handle;
            root_mem.mkdir(&rcred, &ec_h, "10-early", 0o700).await.unwrap();

            let (mut actor, _, _) = build_minimal_actor(
                &dir,
                Rc::new(MountBacking::new(
                    root_mem as Rc<dyn Filesystem>,
                    FsType::TmpFs,
                )),
                None,
            )
            .await;

            let mnt_path = "/run/os/early-confexts/10-early".to_string();
            let sys_ns = actor.vfs.system_namespace();
            let conf_mem = Rc::new(MemFs::new(
                FsId("mem:r4-m11-conf".into()),
                763,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let mid = actor
                .vfs
                .mount_on_namespace(
                    &sys_ns,
                    &rcred,
                    Rc::new(MountBacking::new(conf_mem as Rc<dyn Filesystem>, FsType::TmpFs)),
                    None,
                    "early-confext:10-early",
                    &mnt_path,
                    MountFlags::default(),
                    0,
                    None,
                )
                .await
                .unwrap();
            actor.ext.early_confext_mount_ids.push((mnt_path.clone(), mid));

            // Stack an obstructing over-mount on top of `mnt_path` so `umount2_expected(..., Some(mid))`
            // does NOT detach `mid` (the underlying mount stays attached in `sys_ns`).
            let obstruct_mem = Rc::new(MemFs::new(
                FsId("mem:r4-m11-obstruct".into()),
                764,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let obstruct_mid = actor
                .vfs
                .mount_on_namespace(
                    &sys_ns,
                    &rcred,
                    Rc::new(MountBacking::new(
                        obstruct_mem as Rc<dyn Filesystem>,
                        FsType::TmpFs,
                    )),
                    None,
                    "obstruct",
                    &mnt_path,
                    MountFlags::default(),
                    0,
                    None,
                )
                .await
                .unwrap();

            actor
                .rollback_stage1_early_confexts(std::slice::from_ref(&mnt_path))
                .await;
            assert!(
                sys_ns.borrow().contains_mount(mid),
                "obstructed early confext mount is still attached"
            );
            assert_eq!(
                actor.ext.early_confext_mount_ids,
                vec![(mnt_path.clone(), mid)],
                "R4-M11: rollback_stage1_early_confexts must retain mount ID whose detach did not complete"
            );

            // Remove the obstructing over-mount and retry rollback -> now detaches cleanly!
            actor
                .vfs
                .umount2_expected(1, &mnt_path, 2, Some(obstruct_mid))
                .await
                .unwrap();
            actor
                .rollback_stage1_early_confexts(std::slice::from_ref(&mnt_path))
                .await;
            assert!(
                !sys_ns.borrow().contains_mount(mid),
                "retry rollback must detach the retained early confext mount"
            );
            assert!(
                actor.ext.early_confext_mount_ids.is_empty(),
                "tracking must clear once detach actually succeeds"
            );

            // R5-L9: An already-gone mount ID (`!sys_ns.contains_mount(mid)`) MUST be dropped
            // cleanly during rollback instead of being retained forever when `umount2_expected`
            // would fail on the missing path!
            let gone_path = "/run/os/early-confexts/99-already-gone".to_string();
            actor
                .ext
                .early_confext_mount_ids
                .push((gone_path, vfs::MountId(999_999)));
            actor.rollback_stage1_early_confexts(&[]).await;
            assert!(
                actor.ext.early_confext_mount_ids.is_empty(),
                "R5-L9: rollback_stage1_early_confexts must drop mount IDs no longer in sys_ns"
            );
        }));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn r5_h7_transient_detached_dm_close_clean_error_retains_dirty_fs_and_retries() {
        let dir = std::env::temp_dir().join(format!(
            "os-native-r5-h7-{}",
            crate::dev_backend::new_uuid_v4()
        ));
        fs::create_dir_all(&dir).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let mut rcred = Cred::root();
            rcred.umask = 0;
            let root_mem = Rc::new(MemFs::new(
                FsId("mem:r5-h7-root".into()),
                765,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let mnt_h = root_mem
                .mkdir(&rcred, &root_mem.root(), "mnt", 0o755)
                .await
                .unwrap()
                .handle;
            root_mem.mkdir(&rcred, &mnt_h, "enc", 0o755).await.unwrap();
            let (mut actor, _, _) = build_minimal_actor(
                &dir,
                Rc::new(MountBacking::new(
                    root_mem as Rc<dyn Filesystem>,
                    FsType::TmpFs,
                )),
                None,
            )
            .await;

            // Create a formatted LUKS2 + CowFs image and open dm-crypt mapping.
            let img_fd = actor
                .vfs
                .openat(
                    1,
                    StartAnchor::Root,
                    "/r5-h7.img",
                    abi::O_CREAT | abi::O_RDWR | abi::O_TRUNC,
                    0o600,
                )
                .await
                .unwrap();
            let img_size = crate::homed_ctl::HOMED_MIN_IMAGE_BYTES;
            let mut raw = vec![0u8; img_size as usize];
            {
                let mut cur = std::io::Cursor::new(raw.as_mut_slice());
                let fmt = os_luks2::FormatOptions {
                    data_offset: Some(1024 * 1024),
                    hdr_size: Some(65_536),
                    kdf: os_luks2::kdf::KdfParams::Argon2id {
                        time: 1,
                        memory_kib: 47_104,
                        cpus: 1,
                    },
                    ..os_luks2::FormatOptions::default()
                };
                let _ = os_luks2::format_to_writer(&mut cur, b"r5-h7-pass", &fmt).unwrap();
            }
            actor.vfs.ftruncate(1, img_fd, img_size).await.unwrap();
            actor
                .vfs
                .pwrite(1, img_fd, &raw[..1024 * 1024], 0)
                .await
                .unwrap();
            let backing_file = actor.vfs.get_file(1, img_fd).unwrap();
            let unlocked = os_luks2::open_from_reader(
                &mut std::io::Cursor::new(&raw[..1024 * 1024]),
                b"r5-h7-pass",
                &os_luks2::kdf::KdfLimits::default(),
            )
            .unwrap();
            actor.vfs.close(1, img_fd).await.unwrap();

            let dm_reg = Arc::clone(actor.dev_fs.backend().dm_reg());
            dm_reg
                .create_mapping_from_unlocked(
                    &rcred,
                    backing_file,
                    "r5-h7-vol".into(),
                    "/r5-h7.img".into(),
                    unlocked,
                    false,
                )
                .await
                .unwrap();
            {
                let (dm_dev0, dm_guard0) = dm_reg.acquire_mount("r5-h7-vol", true).unwrap();
                let blk0 = Rc::new(os_cowfs::DmCryptBlockBacking(dm_dev0));
                let store0 = os_cowfs::format_block_store(blk0, VolumeId("vol-r5-h7".into()))
                    .await
                    .unwrap();
                let vid0 = store0.volume_id();
                CowFs::format_volume(
                    &store0,
                    &store0,
                    vid0,
                    0,
                    0,
                    0o755,
                    Timespec {
                        sec: 1_700_000_000,
                        nsec: 0,
                    },
                )
                .await
                .unwrap();
                drop(dm_guard0);
            }

            let (dm_dev, dm_guard) = dm_reg.acquire_mount("r5-h7-vol", true).unwrap();
            let blk = Rc::new(os_cowfs::DmCryptBlockBacking(dm_dev));
            let store = os_cowfs::open_block_store(blk).await.unwrap();
            let vid = store.volume_id();
            let dm_fs: crate::homed_ctl::DmCowFs = Rc::new(
                CowFs::open(
                    Rc::new(store.clone()),
                    Rc::new(store),
                    vid,
                    CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                    CowFsConfig::local_native(Rc::clone(&actor.clock)),
                )
                .await
                .unwrap(),
            );
            let backing = build_dm_cowfs_mount_backing(
                &actor.dm_cowfs_mounts,
                &actor.detached_dm_cowfs_to_close,
                Rc::clone(&dm_fs),
                false,
                dm_guard,
            );
            actor
                .vfs
                .mount_on_namespace(
                    &actor.vfs.system_namespace(),
                    &rcred,
                    backing,
                    None,
                    "/dev/mapper/r5-h7-vol",
                    "/mnt/enc",
                    MountFlags::default(),
                    0,
                    None,
                )
                .await
                .unwrap();

            // Write uncommitted data to the RW DmCowFs and drop local Rc before MNT_DETACH.
            let fd = actor
                .vfs
                .openat(
                    1,
                    StartAnchor::Root,
                    "/mnt/enc/transient.txt",
                    abi::O_CREAT | abi::O_WRONLY,
                    0o644,
                )
                .await
                .unwrap();
            actor
                .vfs
                .pwrite(1, fd, b"r5-h7-survives-transient-close-err", 0)
                .await
                .unwrap();
            actor.vfs.close(1, fd).await.unwrap();
            assert!(dm_fs.has_dirty_overlay());
            drop(dm_fs);

            // 1. Call::Umount2 with MNT_DETACH while a transient close_clean error is injected:
            //    MUST surface Err(EIO), re-queue (fs, dm_guard), keep dirty overlay intact, AND
            //    keep dm_guard alive (pinning the dm-crypt mapper EBUSY)!
            actor.fail_detached_dm_close_clean.set(Some(Errno::EIO));
            let umount_ret = actor
                .eval_single_call(
                    1,
                    0,
                    Call::Umount2 {
                        target: "/mnt/enc".into(),
                        flags: 2,
                    },
                    &BTreeMap::new(),
                    &mut HashMap::new(),
                )
                .await;
            let umount_err = umount_ret
                .into_result()
                .expect_err("R5-H7: Call::Umount2 must surface detached DmCowFs drain error");
            assert_eq!(umount_err.errno, Errno::EIO);
            assert_eq!(
                actor.detached_dm_cowfs_to_close.borrow().len(),
                1,
                "R5-H7: failed close_clean must re-queue dirty (DmCowFs, dm_guard) for retry"
            );
            assert!(
                actor.detached_dm_cowfs_to_close.borrow()[0]
                    .0
                    .has_dirty_overlay(),
                "R5-H7: re-queued DmCowFs must still retain uncommitted dirty overlay"
            );
            assert_eq!(
                dm_reg
                    .remove_mapping(&rcred, "r5-h7-vol")
                    .await
                    .unwrap_err(),
                Errno::EBUSY,
                "R5-H7: dm_guard must remain alive while dirty DmCowFs awaits retry"
            );

            // 2. close_all_cowfs_clean while transient error recurs: MUST propagate Err, refuse to
            //    mark actor.closed = true, and still retain (fs, dm_guard)!
            actor.fail_detached_dm_close_clean.set(Some(Errno::EIO));
            let close_err = actor
                .close_all_cowfs_clean()
                .await
                .expect_err("R5-H7: close_all_cowfs_clean must fail if detached DmCowFs flush fails");
            assert!(
                close_err.contains("detached dm cowfs close_clean"),
                "unexpected close error: {close_err}"
            );
            assert!(!actor.closed, "R5-H7: failed shutdown must not set actor.closed = true");
            assert_eq!(actor.detached_dm_cowfs_to_close.borrow().len(), 1);
            assert_eq!(
                dm_reg
                    .remove_mapping(&rcred, "r5-h7-vol")
                    .await
                    .unwrap_err(),
                Errno::EBUSY,
                "R5-H7: dm_guard must remain alive after failed shutdown attempt"
            );

            // 3. Retry succeeds cleanly, commits dirty data durably, and releases dm_guard!
            actor
                .drain_detached_dm_cowfs_to_close()
                .await
                .expect("R5-H7: retry drain must succeed once transient error clears");
            assert!(actor.detached_dm_cowfs_to_close.borrow().is_empty());

            // Verify uncommitted data actually survived the transient error and committed to disk!
            let (dm_dev_chk, dm_guard_chk) = dm_reg.acquire_mount("r5-h7-vol", false).unwrap();
            let blk_chk = Rc::new(os_cowfs::DmCryptBlockBacking(dm_dev_chk));
            let store_chk = os_cowfs::open_block_store(blk_chk).await.unwrap();
            let vid_chk = store_chk.volume_id();
            let ro_fs = CowFs::open(
                Rc::new(store_chk.clone()),
                Rc::new(store_chk),
                vid_chk,
                CowFsOpenMode::ReadOnly,
                CowFsConfig::local_native(Rc::clone(&actor.clock)),
            )
            .await
            .unwrap();
            let ent = ro_fs
                .lookup(&rcred, &ro_fs.root(), "transient.txt")
                .await
                .unwrap();
            let mut ro_opts = abi::fs::OpenOptions::new();
            ro_opts.read(true);
            let open = ro_fs.open(&rcred, &ent.handle, &ro_opts).await.unwrap();
            let mut buf = vec![0u8; 64];
            let n = ro_fs.read_at(&open, &mut buf, 0).await.unwrap();
            ro_fs.release(&open).await.unwrap();
            ro_fs.close_clean().await.unwrap();
            drop(dm_guard_chk);
            assert_eq!(
                &buf[..n],
                b"r5-h7-survives-transient-close-err",
                "R5-H7: uncommitted writes must survive transient close_clean error and commit on retry"
            );

            assert!(actor.close_all_cowfs_clean().await.unwrap());
            assert!(actor.closed);
        }));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn r6_m20_unrelated_umount2_does_not_inherit_prior_detached_drain_error() {
        let dir = std::env::temp_dir().join(format!(
            "os-native-r6-m20-{}",
            crate::dev_backend::new_uuid_v4()
        ));
        fs::create_dir_all(&dir).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let mut rcred = Cred::root();
            rcred.umask = 0;
            let root_mem = Rc::new(MemFs::new(
                FsId("mem:r6-m20-root".into()),
                766,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let mnt_h = root_mem
                .mkdir(&rcred, &root_mem.root(), "mnt", 0o755)
                .await
                .unwrap()
                .handle;
            root_mem.mkdir(&rcred, &mnt_h, "enc", 0o755).await.unwrap();
            root_mem.mkdir(&rcred, &mnt_h, "enc2", 0o755).await.unwrap();
            root_mem.mkdir(&rcred, &mnt_h, "other", 0o755).await.unwrap();
            let (mut actor, _, _) = build_minimal_actor(
                &dir,
                Rc::new(MountBacking::new(
                    root_mem as Rc<dyn Filesystem>,
                    FsType::TmpFs,
                )),
                None,
            )
            .await;

            // Helper to format + map + mount a RW DmCowFs volume onto `mount_path`.
            let dm_reg = Arc::clone(actor.dev_fs.backend().dm_reg());
            let make_dm_mount = async |img_path: &str,
                                           mapper: &str,
                                           vol_id: &str,
                                           mount_path: &str|
                   -> crate::homed_ctl::DmCowFs {
                let img_fd = actor
                    .vfs
                    .openat(
                        1,
                        StartAnchor::Root,
                        img_path,
                        abi::O_CREAT | abi::O_RDWR | abi::O_TRUNC,
                        0o600,
                    )
                    .await
                    .unwrap();
                let img_size = crate::homed_ctl::HOMED_MIN_IMAGE_BYTES;
                let mut raw = vec![0u8; img_size as usize];
                {
                    let mut cur = std::io::Cursor::new(raw.as_mut_slice());
                    let fmt = os_luks2::FormatOptions {
                        data_offset: Some(1024 * 1024),
                        hdr_size: Some(65_536),
                        kdf: os_luks2::kdf::KdfParams::Argon2id {
                            time: 1,
                            memory_kib: 47_104,
                            cpus: 1,
                        },
                        ..os_luks2::FormatOptions::default()
                    };
                    let _ = os_luks2::format_to_writer(&mut cur, b"r6-m20-pass", &fmt).unwrap();
                }
                actor.vfs.ftruncate(1, img_fd, img_size).await.unwrap();
                actor
                    .vfs
                    .pwrite(1, img_fd, &raw[..1024 * 1024], 0)
                    .await
                    .unwrap();
                let backing_file = actor.vfs.get_file(1, img_fd).unwrap();
                let unlocked = os_luks2::open_from_reader(
                    &mut std::io::Cursor::new(&raw[..1024 * 1024]),
                    b"r6-m20-pass",
                    &os_luks2::kdf::KdfLimits::default(),
                )
                .unwrap();
                actor.vfs.close(1, img_fd).await.unwrap();
                dm_reg
                    .create_mapping_from_unlocked(
                        &rcred,
                        backing_file,
                        mapper.into(),
                        img_path.into(),
                        unlocked,
                        false,
                    )
                    .await
                    .unwrap();
                {
                    let (dm_dev0, dm_guard0) = dm_reg.acquire_mount(mapper, true).unwrap();
                    let blk0 = Rc::new(os_cowfs::DmCryptBlockBacking(dm_dev0));
                    let store0 = os_cowfs::format_block_store(blk0, VolumeId(vol_id.into()))
                        .await
                        .unwrap();
                    let vid0 = store0.volume_id();
                    CowFs::format_volume(
                        &store0,
                        &store0,
                        vid0,
                        0,
                        0,
                        0o755,
                        Timespec {
                            sec: 1_700_000_000,
                            nsec: 0,
                        },
                    )
                    .await
                    .unwrap();
                    drop(dm_guard0);
                }
                let (dm_dev, dm_guard) = dm_reg.acquire_mount(mapper, true).unwrap();
                let blk = Rc::new(os_cowfs::DmCryptBlockBacking(dm_dev));
                let store = os_cowfs::open_block_store(blk).await.unwrap();
                let vid = store.volume_id();
                let dm_fs: crate::homed_ctl::DmCowFs = Rc::new(
                    CowFs::open(
                        Rc::new(store.clone()),
                        Rc::new(store),
                        vid,
                        CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                        CowFsConfig::local_native(Rc::clone(&actor.clock)),
                    )
                    .await
                    .unwrap(),
                );
                let dm_backing = build_dm_cowfs_mount_backing(
                    &actor.dm_cowfs_mounts,
                    &actor.detached_dm_cowfs_to_close,
                    Rc::clone(&dm_fs),
                    false,
                    dm_guard,
                );
                let sys_ns = actor.vfs.system_namespace();
                let src = format!("/dev/mapper/{mapper}");
                actor
                    .vfs
                    .mount_on_namespace(
                        &sys_ns,
                        &rcred,
                        dm_backing,
                        None,
                        &src,
                        mount_path,
                        MountFlags::default(),
                        0,
                        None,
                    )
                    .await
                    .unwrap();
                dm_fs
            };

            let dm_fs1 = make_dm_mount("/m20-1.img", "r6-m20-vol1", "vol-m20-1", "/mnt/enc").await;
            let dm_fs2 = make_dm_mount("/m20-2.img", "r6-m20-vol2", "vol-m20-2", "/mnt/enc2").await;
            // Mount an unrelated TmpFs at `/mnt/other`.
            {
                let other_mem = Rc::new(MemFs::new(
                    FsId("mem:r6-m20-other".into()),
                    767,
                    0,
                    0,
                    0o755,
                    Box::new(|| (1, 0)),
                ));
                let sys_ns = actor.vfs.system_namespace();
                actor
                    .vfs
                    .mount_on_namespace(
                        &sys_ns,
                        &rcred,
                        Rc::new(MountBacking::new(
                            other_mem as Rc<dyn Filesystem>,
                            FsType::TmpFs,
                        )),
                        None,
                        "tmpfs",
                        "/mnt/other",
                        MountFlags::default(),
                        0,
                        None,
                    )
                    .await
                    .unwrap();
            }

            // Write uncommitted files to both DmCowFs mounts and drop local Rcs.
            for (path, data) in [
                ("/mnt/enc/a.txt", b"m20-first-payload".as_slice()),
                ("/mnt/enc2/b.txt", b"m20-second-payload".as_slice()),
            ] {
                let fd = actor
                    .vfs
                    .openat(
                        1,
                        StartAnchor::Root,
                        path,
                        abi::O_CREAT | abi::O_WRONLY,
                        0o644,
                    )
                    .await
                    .unwrap();
                actor.vfs.pwrite(1, fd, data, 0).await.unwrap();
                actor.vfs.close(1, fd).await.unwrap();
            }
            assert!(dm_fs1.has_dirty_overlay());
            assert!(dm_fs2.has_dirty_overlay());
            drop(dm_fs1);
            drop(dm_fs2);

            // 1. Detaching `/mnt/enc` with injected EIO MUST propagate EIO to THAT Umount2 call
            //    and keep `/mnt/enc` queued for retry.
            actor.fail_detached_dm_close_clean.set(Some(Errno::EIO));
            let err1 = actor
                .eval_single_call(
                    1,
                    0,
                    Call::Umount2 {
                        target: "/mnt/enc".into(),
                        flags: 2,
                    },
                    &BTreeMap::new(),
                    &mut HashMap::new(),
                )
                .await
                .into_result()
                .expect_err("Umount2 that detached failing mount must return EIO");
            assert_eq!(err1.errno, Errno::EIO);
            assert_eq!(actor.detached_dm_cowfs_to_close.borrow().len(), 1);

            // 2. Unmounting unrelated `/mnt/other` (`Call::Umount2`) while pre-existing `/mnt/enc`
            //    still fails MUST return `Ok` and retain `/mnt/enc` in the queue!
            actor.fail_detached_dm_close_clean.set(Some(Errno::EIO));
            actor
                .eval_single_call(
                    1,
                    0,
                    Call::Umount2 {
                        target: "/mnt/other".into(),
                        flags: 0,
                    },
                    &BTreeMap::new(),
                    &mut HashMap::new(),
                )
                .await
                .into_result()
                .expect("R6-M20: unrelated Call::Umount2 must NOT inherit prior detached drain EIO");
            assert_eq!(
                actor.detached_dm_cowfs_to_close.borrow().len(),
                1,
                "prior failing detached DmCowFs must remain queued for retry"
            );

            // 3. Unmounting `/mnt/enc2` (`KernelCmd::Umount2`) while pre-existing `/mnt/enc` still
            //    fails MUST return `Ok(())` because `/mnt/enc2`'s own drain succeeds, while `/mnt/enc`
            //    remains queued and surfaced by `close_all_cowfs_clean`!
            actor.fail_detached_dm_close_clean.set(Some(Errno::EIO));
            let (tx_u, rx_u) = tokio::sync::oneshot::channel();
            actor
                .handle_cmd(KernelCmd::Umount2 {
                    pid: 1,
                    target: "/mnt/enc2".into(),
                    flags: 2,
                    reply: tx_u,
                })
                .await;
            rx_u.await
                .unwrap()
                .expect("R6-M20: KernelCmd::Umount2 for healthy mount must NOT fail from unrelated queued error");
            assert_eq!(
                actor.detached_dm_cowfs_to_close.borrow().len(),
                1,
                "only previously-failing /mnt/enc should remain queued"
            );

            // 4. `close_all_cowfs_clean` STILL surfaces the remaining dirty `/mnt/enc` failure,
            //    and succeeds once the transient error clears, committing BOTH volumes durably!
            actor.fail_detached_dm_close_clean.set(Some(Errno::EIO));
            assert!(
                actor.close_all_cowfs_clean().await.is_err(),
                "close_all_cowfs_clean must still surface remaining dirty detached mount error"
            );
            assert!(!actor.closed);
            assert!(actor.close_all_cowfs_clean().await.unwrap());
            assert!(actor.closed);
            assert!(actor.detached_dm_cowfs_to_close.borrow().is_empty());
        }));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn r6_m19_terminal_teardown_and_channel_eof_retry_once_on_transient_error() {
        let dir = std::env::temp_dir().join(format!(
            "os-native-r6-m19-{}",
            crate::dev_backend::new_uuid_v4()
        ));
        fs::create_dir_all(&dir).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            async fn setup_actor_with_dirty_detached(
                base_dir: &Path,
                mapper: &str,
                vol_id: &str,
                payload: &[u8],
            ) -> (KernelActor, Arc<DmCryptRegistry>) {
                let mut rcred = Cred::root();
                rcred.umask = 0;
                let root_mem = Rc::new(MemFs::new(
                    FsId(format!("mem:r6-m19-{vol_id}")),
                    768,
                    0,
                    0,
                    0o755,
                    Box::new(|| (1, 0)),
                ));
                let mnt_h = root_mem
                    .mkdir(&rcred, &root_mem.root(), "mnt", 0o755)
                    .await
                    .unwrap()
                    .handle;
                root_mem.mkdir(&rcred, &mnt_h, "enc", 0o755).await.unwrap();
                let (actor, _, _) = build_minimal_actor(
                    base_dir,
                    Rc::new(MountBacking::new(
                        root_mem as Rc<dyn Filesystem>,
                        FsType::TmpFs,
                    )),
                    None,
                )
                .await;
                let img_fd = actor
                    .vfs
                    .openat(
                        1,
                        StartAnchor::Root,
                        "/m19.img",
                        abi::O_CREAT | abi::O_RDWR | abi::O_TRUNC,
                        0o600,
                    )
                    .await
                    .unwrap();
                let img_size = crate::homed_ctl::HOMED_MIN_IMAGE_BYTES;
                let mut raw = vec![0u8; img_size as usize];
                {
                    let mut cur = std::io::Cursor::new(raw.as_mut_slice());
                    let fmt = os_luks2::FormatOptions {
                        data_offset: Some(1024 * 1024),
                        hdr_size: Some(65_536),
                        kdf: os_luks2::kdf::KdfParams::Argon2id {
                            time: 1,
                            memory_kib: 47_104,
                            cpus: 1,
                        },
                        ..os_luks2::FormatOptions::default()
                    };
                    let _ = os_luks2::format_to_writer(&mut cur, b"r6-m19-pass", &fmt).unwrap();
                }
                actor.vfs.ftruncate(1, img_fd, img_size).await.unwrap();
                actor
                    .vfs
                    .pwrite(1, img_fd, &raw[..1024 * 1024], 0)
                    .await
                    .unwrap();
                let backing_file = actor.vfs.get_file(1, img_fd).unwrap();
                let unlocked = os_luks2::open_from_reader(
                    &mut std::io::Cursor::new(&raw[..1024 * 1024]),
                    b"r6-m19-pass",
                    &os_luks2::kdf::KdfLimits::default(),
                )
                .unwrap();
                actor.vfs.close(1, img_fd).await.unwrap();
                let dm_reg = Arc::clone(actor.dev_fs.backend().dm_reg());
                dm_reg
                    .create_mapping_from_unlocked(
                        &rcred,
                        backing_file,
                        mapper.into(),
                        "/m19.img".into(),
                        unlocked,
                        false,
                    )
                    .await
                    .unwrap();
                {
                    let (dm_dev0, dm_guard0) = dm_reg.acquire_mount(mapper, true).unwrap();
                    let blk0 = Rc::new(os_cowfs::DmCryptBlockBacking(dm_dev0));
                    let store0 = os_cowfs::format_block_store(blk0, VolumeId(vol_id.into()))
                        .await
                        .unwrap();
                    let vid0 = store0.volume_id();
                    CowFs::format_volume(
                        &store0,
                        &store0,
                        vid0,
                        0,
                        0,
                        0o755,
                        Timespec {
                            sec: 1_700_000_000,
                            nsec: 0,
                        },
                    )
                    .await
                    .unwrap();
                    drop(dm_guard0);
                }
                let (dm_dev, dm_guard) = dm_reg.acquire_mount(mapper, true).unwrap();
                let blk = Rc::new(os_cowfs::DmCryptBlockBacking(dm_dev));
                let store = os_cowfs::open_block_store(blk).await.unwrap();
                let vid = store.volume_id();
                let dm_fs: crate::homed_ctl::DmCowFs = Rc::new(
                    CowFs::open(
                        Rc::new(store.clone()),
                        Rc::new(store),
                        vid,
                        CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                        CowFsConfig::local_native(Rc::clone(&actor.clock)),
                    )
                    .await
                    .unwrap(),
                );
                let dm_backing = build_dm_cowfs_mount_backing(
                    &actor.dm_cowfs_mounts,
                    &actor.detached_dm_cowfs_to_close,
                    Rc::clone(&dm_fs),
                    false,
                    dm_guard,
                );
                let sys_ns = actor.vfs.system_namespace();
                let src = format!("/dev/mapper/{mapper}");
                actor
                    .vfs
                    .mount_on_namespace(
                        &sys_ns,
                        &rcred,
                        dm_backing,
                        None,
                        &src,
                        "/mnt/enc",
                        MountFlags::default(),
                        0,
                        None,
                    )
                    .await
                    .unwrap();
                let fd = actor
                    .vfs
                    .openat(
                        1,
                        StartAnchor::Root,
                        "/mnt/enc/data.txt",
                        abi::O_CREAT | abi::O_WRONLY,
                        0o644,
                    )
                    .await
                    .unwrap();
                actor.vfs.pwrite(1, fd, payload, 0).await.unwrap();
                actor.vfs.close(1, fd).await.unwrap();
                assert!(dm_fs.has_dirty_overlay());
                drop(dm_fs);
                // Detach so `(dm_fs, dm_guard)` is queued on `detached_dm_cowfs_to_close`.
                actor.vfs.umount2(1, "/mnt/enc", 2).await.unwrap();
                assert_eq!(actor.detached_dm_cowfs_to_close.borrow().len(), 1);
                (actor, dm_reg)
            }

            // 1. `close_all_cowfs_clean_with_retry` (used by oci_runtime / sandbox / Shutdown)
            //    recovers from a single transient close_clean error without dropping dirty state!
            let dir1 = dir.join("retry");
            let _ = fs::create_dir_all(&dir1);
            let (mut actor1, _dm_reg1) = setup_actor_with_dirty_detached(
                &dir1,
                "r6-m19-vol1",
                "vol-m19-1",
                b"m19-teardown-retry-ok",
            )
            .await;
            actor1.fail_detached_dm_close_clean.set(Some(Errno::EIO));
            assert!(
                actor1
                    .close_all_cowfs_clean_with_retry()
                    .await
                    .expect("R6-M19: single transient error must succeed on retry")
            );
            assert!(actor1.closed);
            assert!(actor1.detached_dm_cowfs_to_close.borrow().is_empty());

            // Verify durable data on `/m19.img` after `close_all_cowfs_clean_with_retry`!
            let rcred = Cred::root();
            let fd1 = actor1
                .vfs
                .openat(1, StartAnchor::Root, "/m19.img", abi::O_RDONLY, 0)
                .await
                .unwrap();
            let mut hdr1 = vec![0u8; 1024 * 1024];
            actor1.vfs.pread(1, fd1, &mut hdr1, 0).await.unwrap();
            let unlocked1 = os_luks2::open_from_reader(
                &mut std::io::Cursor::new(&hdr1),
                b"r6-m19-pass",
                &os_luks2::kdf::KdfLimits::default(),
            )
            .unwrap();
            let bf1 = actor1.vfs.get_file(1, fd1).unwrap();
            actor1.vfs.close(1, fd1).await.unwrap();
            let dm_chk1 = DmCryptRegistry::new();
            dm_chk1
                .create_mapping_from_unlocked(
                    &rcred,
                    bf1,
                    "chk1".into(),
                    "/m19.img".into(),
                    unlocked1,
                    true,
                )
                .await
                .unwrap();
            let (dev1, g1) = dm_chk1.acquire_mount("chk1", false).unwrap();
            let st1 = os_cowfs::open_block_store(Rc::new(os_cowfs::DmCryptBlockBacking(dev1)))
                .await
                .unwrap();
            let ro1 = CowFs::open(
                Rc::new(st1.clone()),
                Rc::new(st1.clone()),
                st1.volume_id(),
                CowFsOpenMode::ReadOnly,
                CowFsConfig::local_native(Rc::clone(&actor1.clock)),
            )
            .await
            .unwrap();
            let ent1 = ro1.lookup(&rcred, &ro1.root(), "data.txt").await.unwrap();
            let mut ro_opts = abi::fs::OpenOptions::new();
            ro_opts.read(true);
            let op1 = ro1.open(&rcred, &ent1.handle, &ro_opts).await.unwrap();
            let mut buf1 = vec![0u8; 64];
            let n1 = ro1.read_at(&op1, &mut buf1, 0).await.unwrap();
            ro1.release(&op1).await.unwrap();
            ro1.close_clean().await.unwrap();
            drop(g1);
            assert_eq!(&buf1[..n1], b"m19-teardown-retry-ok");

            // 2. `run_loop` channel-EOF (`None =>`) retries once on a single transient close error
            //    so dirty detached state is durably committed instead of dropped!
            let dir2 = dir.join("eof");
            let _ = fs::create_dir_all(&dir2);
            let (actor2, _dm_reg2) = setup_actor_with_dirty_detached(
                &dir2,
                "r6-m19-vol2",
                "vol-m19-2",
                b"m19-channel-eof-retry-ok",
            )
            .await;
            let vfs_chk2 = actor2.vfs.clone();
            let clk_chk2 = Rc::clone(&actor2.clock);
            actor2.fail_detached_dm_close_clean.set(Some(Errno::EIO));
            let (tx_eof, rx_eof) = mpsc::unbounded_channel();
            drop(tx_eof);
            actor2.run_loop(rx_eof).await;

            // Verify durable data on `/m19.img` after channel-EOF teardown!
            let fd2 = vfs_chk2
                .openat(1, StartAnchor::Root, "/m19.img", abi::O_RDONLY, 0)
                .await
                .unwrap();
            let mut hdr2 = vec![0u8; 1024 * 1024];
            vfs_chk2.pread(1, fd2, &mut hdr2, 0).await.unwrap();
            let unlocked2 = os_luks2::open_from_reader(
                &mut std::io::Cursor::new(&hdr2),
                b"r6-m19-pass",
                &os_luks2::kdf::KdfLimits::default(),
            )
            .unwrap();
            let bf2 = vfs_chk2.get_file(1, fd2).unwrap();
            vfs_chk2.close(1, fd2).await.unwrap();
            let dm_chk2 = DmCryptRegistry::new();
            dm_chk2
                .create_mapping_from_unlocked(
                    &rcred,
                    bf2,
                    "chk2".into(),
                    "/m19.img".into(),
                    unlocked2,
                    true,
                )
                .await
                .unwrap();
            let (dev2, g2) = dm_chk2.acquire_mount("chk2", false).unwrap();
            let st2 = os_cowfs::open_block_store(Rc::new(os_cowfs::DmCryptBlockBacking(dev2)))
                .await
                .unwrap();
            let ro2 = CowFs::open(
                Rc::new(st2.clone()),
                Rc::new(st2.clone()),
                st2.volume_id(),
                CowFsOpenMode::ReadOnly,
                CowFsConfig::local_native(clk_chk2),
            )
            .await
            .unwrap();
            let ent2 = ro2.lookup(&rcred, &ro2.root(), "data.txt").await.unwrap();
            let op2 = ro2.open(&rcred, &ent2.handle, &ro_opts).await.unwrap();
            let mut buf2 = vec![0u8; 64];
            let n2 = ro2.read_at(&op2, &mut buf2, 0).await.unwrap();
            ro2.release(&op2).await.unwrap();
            ro2.close_clean().await.unwrap();
            drop(g2);
            assert_eq!(
                &buf2[..n2],
                b"m19-channel-eof-retry-ok",
                "R6-M19: channel-EOF teardown must retry once and durably commit dirty detached DmCowFs"
            );
        }));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn r8_cowfs_ioc_mkfs_dm_crypt_formats_guards_and_mounts_rw() {
        let dir = unique_test_dir("r8-dm-mkfs");
        fs::create_dir_all(&dir).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let rcred = Cred::root();
            let root_mem = Rc::new(MemFs::new(
                FsId("mem:r8-dm-mkfs".into()),
                91,
                0,
                0,
                0o755,
                Box::new(|| (1_700_000_000, 0)),
            ));
            for d in ["dev", "proc", "sys", "run", "tmp", "mnt", "img"] {
                root_mem
                    .mkdir(&rcred, &root_mem.root(), d, 0o755)
                    .await
                    .unwrap();
            }
            let mnt_h = root_mem
                .lookup(&rcred, &root_mem.root(), "mnt")
                .await
                .unwrap()
                .handle;
            root_mem
                .mkdir(&rcred, &mnt_h, "p4var", 0o755)
                .await
                .unwrap();

            let (mut actor, _, _) = build_minimal_actor(
                &dir,
                Rc::new(MountBacking::new(
                    root_mem as Rc<dyn Filesystem>,
                    FsType::TmpFs,
                )),
                None,
            )
            .await;

            let make_luks = |pass: &[u8]| {
                let mut raw = vec![0u8; 2 * 1024 * 1024];
                {
                    let mut cur = std::io::Cursor::new(raw.as_mut_slice());
                    os_luks2::format_to_writer(
                        &mut cur,
                        pass,
                        &os_luks2::FormatOptions {
                            data_offset: Some(1024 * 1024),
                            hdr_size: Some(65_536),
                            kdf: os_luks2::kdf::KdfParams::Pbkdf2 {
                                hash: "sha512".into(),
                                iterations: 1_000,
                            },
                            ..os_luks2::FormatOptions::default()
                        },
                    )
                    .unwrap();
                }
                raw
            };
            let dm_reg = Arc::clone(actor.dev_fs.backend().dm_reg());
            actor.dev_fs.register_dm_devices().unwrap();
            dm_reg.attach_devfs(Rc::clone(&actor.dev_fs) as Rc<dyn DmNodeManager>);
            actor
                .vfs
                .mount_on_namespace(
                    &actor.vfs.system_namespace(),
                    &rcred,
                    Rc::new(MountBacking::new(
                        Rc::clone(&actor.dev_fs) as Rc<dyn Filesystem>,
                        FsType::DevTmpFs,
                    )),
                    None,
                    "devtmpfs",
                    "/dev",
                    MountFlags::default(),
                    0,
                    None,
                )
                .await
                .unwrap();
            for (path, mapper, pass, ro) in [
                ("/img/p4var.img", "p4var", b"p4var-pass".as_slice(), false),
                ("/img/p4ro.img", "p4ro", b"p4ro-pass".as_slice(), true),
            ] {
                let raw = make_luks(pass);
                write_file_on_vfs(&actor.vfs, path, &raw, 0o600)
                    .await
                    .unwrap();
                let fd = actor
                    .vfs
                    .openat(1, StartAnchor::Root, path, abi::O_RDWR, 0)
                    .await
                    .unwrap();
                let backing_file = actor.vfs.get_file(1, fd).unwrap();
                actor.vfs.close(1, fd).await.unwrap();
                let unlocked = os_luks2::open_from_reader(
                    &mut std::io::Cursor::new(raw.as_slice()),
                    pass,
                    &os_luks2::kdf::KdfLimits::default(),
                )
                .unwrap();
                dm_reg
                    .create_mapping_from_unlocked(
                        &rcred,
                        backing_file,
                        mapper.to_string(),
                        path.to_string(),
                        unlocked,
                        ro,
                    )
                    .await
                    .unwrap();
            }

            let guest_fds = BTreeMap::new();
            let opened_kfds = HashMap::new();

            // 1. `/dev/mapper/control` -> `ENOTBLK` for root.
            let ctl_kfd = actor
                .vfs
                .openat(
                    1,
                    StartAnchor::Root,
                    "/dev/mapper/control",
                    abi::O_RDONLY | abi::O_NOFOLLOW,
                    0,
                )
                .await
                .unwrap();
            let ret = actor
                .eval_ioctl(
                    1,
                    FdRef::Fd(ctl_kfd + SYS_KFD_OFFSET),
                    cowfs_ioctl::COWFS_IOC_MKFS,
                    json!({}),
                    &guest_fds,
                    &opened_kfds,
                )
                .await;
            assert_eq!(ret.into_result().unwrap_err().errno, Errno::ENOTBLK);
            actor.vfs.close(1, ctl_kfd).await.unwrap();

            // 2. `O_PATH` fd -> `EBADF`; non-root -> `EPERM`; read-only dm -> `EROFS`.
            let path_kfd = actor
                .vfs
                .openat(
                    1,
                    StartAnchor::Root,
                    "/dev/mapper/p4var",
                    abi::O_PATH | abi::O_NOFOLLOW,
                    0,
                )
                .await
                .unwrap();
            let ret = actor
                .eval_ioctl(
                    1,
                    FdRef::Fd(path_kfd + SYS_KFD_OFFSET),
                    cowfs_ioctl::COWFS_IOC_MKFS,
                    json!({}),
                    &guest_fds,
                    &opened_kfds,
                )
                .await;
            assert_eq!(ret.into_result().unwrap_err().errno, Errno::EBADF);
            actor.vfs.close(1, path_kfd).await.unwrap();

            let unpriv_pid = 42u32;
            let unpriv_cred = Cred {
                identity: Identity {
                    id: 1000,
                    group: 1000,
                    groups: [1000].into_iter().collect(),
                },
                umask: 0o022,
                token: None,
            };
            actor
                .vfs
                .spawn_process(
                    unpriv_pid,
                    1,
                    unpriv_cred,
                    Some(actor.vfs.system_namespace()),
                    None,
                    None,
                )
                .unwrap();
            actor
                .vfs
                .setattrat(
                    1,
                    StartAnchor::Root,
                    "/dev/mapper/p4var",
                    &SetAttr {
                        mode: Some(0o644),
                        ..SetAttr::default()
                    },
                    true,
                )
                .await
                .unwrap();
            let unpriv_kfd = actor
                .vfs
                .openat(
                    unpriv_pid,
                    StartAnchor::Root,
                    "/dev/mapper/p4var",
                    abi::O_RDONLY | abi::O_NOFOLLOW,
                    0,
                )
                .await
                .unwrap();
            let ret = actor
                .eval_ioctl(
                    unpriv_pid,
                    FdRef::Fd(unpriv_kfd + SYS_KFD_OFFSET),
                    cowfs_ioctl::COWFS_IOC_MKFS,
                    json!({"role": "var"}),
                    &guest_fds,
                    &opened_kfds,
                )
                .await;
            assert_eq!(ret.into_result().unwrap_err().errno, Errno::EPERM);
            actor.vfs.close(unpriv_pid, unpriv_kfd).await.unwrap();
            actor
                .vfs
                .setattrat(
                    1,
                    StartAnchor::Root,
                    "/dev/mapper/p4var",
                    &SetAttr {
                        mode: Some(0o600),
                        ..SetAttr::default()
                    },
                    true,
                )
                .await
                .unwrap();

            let ro_kfd = actor
                .vfs
                .openat(
                    1,
                    StartAnchor::Root,
                    "/dev/mapper/p4ro",
                    abi::O_RDONLY | abi::O_NOFOLLOW,
                    0,
                )
                .await
                .unwrap();
            let ret = actor
                .eval_ioctl(
                    1,
                    FdRef::Fd(ro_kfd + SYS_KFD_OFFSET),
                    cowfs_ioctl::COWFS_IOC_MKFS,
                    json!({"role": "var"}),
                    &guest_fds,
                    &opened_kfds,
                )
                .await;
            assert_eq!(ret.into_result().unwrap_err().errno, Errno::EROFS);
            actor.vfs.close(1, ro_kfd).await.unwrap();

            // 3. Format `/dev/mapper/p4var` with `--role var`, `--label p4-var`.
            let dm_kfd = actor
                .vfs
                .openat(
                    1,
                    StartAnchor::Root,
                    "/dev/mapper/p4var",
                    abi::O_RDONLY | abi::O_NOFOLLOW,
                    0,
                )
                .await
                .unwrap();
            let val = actor
                .eval_ioctl(
                    1,
                    FdRef::Fd(dm_kfd + SYS_KFD_OFFSET),
                    cowfs_ioctl::COWFS_IOC_MKFS,
                    json!({"role": "var", "label": "p4-var"}),
                    &guest_fds,
                    &opened_kfds,
                )
                .await
                .into_result()
                .expect("COWFS_IOC_MKFS on /dev/mapper/p4var must succeed");
            let info: abi::volume::CowfsInfoResp = serde_json::from_value(val).unwrap();
            assert_eq!(info.volume, "dm:p4var");
            assert_eq!(info.format_version, COWFS_FORMAT_VERSION);
            assert_eq!(info.incarnation, 1);
            assert_eq!(info.epoch, 0);
            assert!(!info.read_only);
            assert_eq!(dm_reg.get_device("p4var").unwrap().mount_count(), 0);

            // 4. Without `--force` -> `EEXIST`.
            let ret = actor
                .eval_ioctl(
                    1,
                    FdRef::Fd(dm_kfd + SYS_KFD_OFFSET),
                    cowfs_ioctl::COWFS_IOC_MKFS,
                    json!({"role": "var"}),
                    &guest_fds,
                    &opened_kfds,
                )
                .await;
            assert_eq!(ret.into_result().unwrap_err().errno, Errno::EEXIST);
            assert_eq!(dm_reg.get_device("p4var").unwrap().mount_count(), 0);

            // 5. Mount RW via `DmCryptBlockBacking` + `open_block_store` + `CowFs::open`,
            //    check xattrs + persistence + `EBUSY` while mounted RW & RO.
            let mount_dm_cowfs = |actor: &KernelActor, ro: bool| {
                let dm_reg = Arc::clone(&dm_reg);
                let vfs = actor.vfs.clone();
                let dm_mounts = Rc::clone(&actor.dm_cowfs_mounts);
                let detached_dm = Rc::clone(&actor.detached_dm_cowfs_to_close);
                let clk = Rc::clone(&actor.clock);
                async move {
                    let (dm_dev, dm_guard) = dm_reg.acquire_mount("p4var", !ro).unwrap();
                    let blk = Rc::new(os_cowfs::DmCryptBlockBacking(dm_dev));
                    let store = os_cowfs::open_block_store(blk).await.unwrap();
                    let vid = store.volume_id();
                    let mode = if ro {
                        CowFsOpenMode::ReadOnly
                    } else {
                        CowFsOpenMode::ReadWrite(WriterMode::Exclusive)
                    };
                    let fs: crate::homed_ctl::DmCowFs = Rc::new(
                        CowFs::open(
                            Rc::new(store.clone()),
                            Rc::new(store),
                            vid,
                            mode,
                            CowFsConfig::local_native(clk),
                        )
                        .await
                        .unwrap(),
                    );
                    let backing =
                        build_dm_cowfs_mount_backing(&dm_mounts, &detached_dm, fs, ro, dm_guard);
                    vfs.mount_on_namespace(
                        &vfs.system_namespace(),
                        &Cred::root(),
                        backing,
                        None,
                        "/dev/mapper/p4var",
                        "/mnt/p4var",
                        MountFlags {
                            rdonly: ro,
                            ..MountFlags::default()
                        },
                        if ro { mount_flags::MS_RDONLY } else { 0 },
                        None,
                    )
                    .await
                    .unwrap();
                }
            };

            mount_dm_cowfs(&actor, false).await;
            assert_eq!(
                actor
                    .vfs
                    .getxattrat(
                        1,
                        StartAnchor::Root,
                        "/mnt/p4var",
                        abi::volume::XATTR_COWFS_ROLE,
                        true,
                    )
                    .await
                    .unwrap(),
                b"var"
            );
            assert_eq!(
                actor
                    .vfs
                    .getxattrat(
                        1,
                        StartAnchor::Root,
                        "/mnt/p4var",
                        "trusted.cowfs.label",
                        true,
                    )
                    .await
                    .unwrap(),
                b"p4-var"
            );
            let marker_fd = actor
                .vfs
                .openat(
                    1,
                    StartAnchor::Root,
                    "/mnt/p4var/marker",
                    abi::O_CREAT | abi::O_RDWR | abi::O_TRUNC,
                    0o644,
                )
                .await
                .unwrap();
            actor
                .vfs
                .write(1, marker_fd, b"stage1-extra-var-unlocked\n")
                .await
                .unwrap();
            actor.vfs.fsync(1, marker_fd).await.unwrap();
            actor.vfs.close(1, marker_fd).await.unwrap();
            let ret = actor
                .eval_ioctl(
                    1,
                    FdRef::Fd(dm_kfd + SYS_KFD_OFFSET),
                    cowfs_ioctl::COWFS_IOC_MKFS,
                    json!({"force": true}),
                    &guest_fds,
                    &opened_kfds,
                )
                .await;
            assert_eq!(ret.into_result().unwrap_err().errno, Errno::EBUSY);
            actor.vfs.umount2(1, "/mnt/p4var", 0).await.unwrap();

            mount_dm_cowfs(&actor, true).await;
            assert_eq!(
                read_vfs_file_as_root(&actor.vfs, "/mnt/p4var/marker")
                    .await
                    .unwrap(),
                b"stage1-extra-var-unlocked\n"
            );
            let ret = actor
                .eval_ioctl(
                    1,
                    FdRef::Fd(dm_kfd + SYS_KFD_OFFSET),
                    cowfs_ioctl::COWFS_IOC_MKFS,
                    json!({"force": true}),
                    &guest_fds,
                    &opened_kfds,
                )
                .await;
            assert_eq!(ret.into_result().unwrap_err().errno, Errno::EBUSY);
            actor.vfs.umount2(1, "/mnt/p4var", 0).await.unwrap();

            // 6. `--force` reformat -> bumps incarnation to 2, clears previous files, updates label.
            let val2 = actor
                .eval_ioctl(
                    1,
                    FdRef::Fd(dm_kfd + SYS_KFD_OFFSET),
                    cowfs_ioctl::COWFS_IOC_MKFS,
                    json!({"force": true, "role": "var", "label": "p4-var-v2"}),
                    &guest_fds,
                    &opened_kfds,
                )
                .await
                .into_result()
                .expect("--force reformat must succeed");
            let info2: abi::volume::CowfsInfoResp = serde_json::from_value(val2).unwrap();
            assert_eq!(info2.volume, "dm:p4var");
            assert_eq!(info2.incarnation, 2);
            actor.vfs.close(1, dm_kfd).await.unwrap();

            mount_dm_cowfs(&actor, false).await;
            assert_eq!(
                actor
                    .vfs
                    .statat(1, StartAnchor::Root, "/mnt/p4var/marker", true)
                    .await
                    .unwrap_err(),
                Errno::ENOENT
            );
            assert_eq!(
                actor
                    .vfs
                    .getxattrat(
                        1,
                        StartAnchor::Root,
                        "/mnt/p4var",
                        "trusted.cowfs.label",
                        true,
                    )
                    .await
                    .unwrap(),
                b"p4-var-v2"
            );
            actor.vfs.umount2(1, "/mnt/p4var", 0).await.unwrap();

            dm_reg.remove_mapping(&rcred, "p4var").await.unwrap();
            dm_reg.remove_mapping(&rcred, "p4ro").await.unwrap();
        }));
        let _ = fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod phase5_native_tests {
    use super::*;
    use abi::boot::{BlsEntrySource, LOCKED_BOOT_POLICY_VERSION, LockedBootPolicy, RootTarget};
    use abi::boot_ctl::{
        BOOT_ATTEMPT_RUNTIME_PATH, BOOT_IOC_BLESS, BOOT_IOC_FACTORY_RESET,
        BOOT_IOC_GET_SECURITY_STATE, BOOT_IOC_REGISTER_TRIES, BOOT_IOC_SOFT_REBOOT_CHECK,
        BOOT_IOC_SOFT_REBOOT_EXEC, BOOT_IOC_SOFT_REBOOT_PREPARE, BOOT_IOC_STATUS,
        BOOT_IOC_SYNC_SECURITY_STATE, BootAttemptStatus, BootBlessAction, BootBlessResp,
        BootCandidate, BootEntryAttemptRecord, BootFactoryResetResp, BootFactoryResetScope,
        BootSoftRebootCheckResp, BootSoftRebootExecResp, BootSoftRebootPrepareResp, BootStateStore,
        BootStatusResp, FACTORY_RESET_CONFIRM, SECURITY_STATE_RUNTIME_PATH, SOFT_REBOOT_COUNT_PATH,
        SecurityStateRecord,
    };
    use abi::repart::RepartPartitionType;
    use abi::volume::{RepartGrowResp, RepartListResp};
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use os_image::{
        ROTATION_VERSION, RotationSignatures, SIGNING_DOMAIN_TRUST_ROTATION_V3, Trust,
        TrustRotation, TrustRotationRecord,
    };

    fn unique_p5_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "os-native-p5-{tag}-{}",
            crate::dev_backend::new_uuid_v4()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    async fn build_p5_actor(
        dir: &std::path::Path,
        instance_id: &str,
    ) -> (KernelActor, Rc<NativeSqliteHeadStore>, Rc<NativePackStore>) {
        build_p5_actor_with_gui(dir, instance_id, None).await
    }

    async fn build_p5_actor_with_gui(
        dir: &std::path::Path,
        instance_id: &str,
        gui_event_tx: Option<mpsc::UnboundedSender<crate::gui_host::NativeGuiEvent>>,
    ) -> (KernelActor, Rc<NativeSqliteHeadStore>, Rc<NativePackStore>) {
        let hs = Rc::new(NativeSqliteHeadStore::open(dir).unwrap());
        let ps = Rc::new(NativePackStore::open(dir).unwrap());
        let clk: Rc<dyn Fn() -> Timespec> = Rc::new(now_timespec);
        let clk_pair: Rc<dyn Fn() -> (u64, u32)> = Rc::new(|| {
            let t = now_timespec();
            (t.sec, t.nsec)
        });
        let root_mem = Rc::new(MemFs::new(
            FsId(format!("mem:root-{instance_id}")),
            61,
            0,
            0,
            0o755,
            Box::new(|| (1, 0)),
        ));
        let root_backing = Rc::new(MountBacking::new(root_mem, FsType::TmpFs));
        let factory = Rc::new(DefaultFilesystemFactory::new(clk_pair));
        let vfs = Vfs::boot(instance_id, root_backing, "tmpfs", factory)
            .await
            .unwrap();

        let wake = WakeBus::new();
        let (cmd_tx, _cmd_rx) = mpsc::unbounded_channel::<KernelCmd>();
        let hook_tx = cmd_tx.clone();
        let hangup_tx = cmd_tx.clone();
        let ptys = PtyTable::new(
            Arc::new(move |pgrp, signal| {
                let _ = hook_tx.send(KernelCmd::KillPgrp { pgrp, signal });
            }),
            Arc::new(move |number, pgrp, sid| {
                let _ = hangup_tx.send(KernelCmd::PtyHangup { number, pgrp, sid });
            }),
        );
        let loop_reg = LoopRegistry::new();
        let gui_caller = Rc::new(Cell::new(None));
        let headless_gui = Rc::new(HeadlessHostAdapter::default());
        let gui_state = crate::gui_host::NativeGuiState::new(gui_event_tx.clone());
        let (overlay, tun_sink) =
            NativeOverlayRuntime::new(NativeOverlayConfig::default(), Arc::clone(&wake));
        let gui_sink: Rc<dyn os_gui_proto::GuiHostSink> =
            Rc::new(crate::gui_host::NativeGuiSinkAdapter::new(
                Rc::clone(&headless_gui),
                Rc::clone(&gui_state.pinned_fds),
                Rc::clone(&gui_state.in_flight_scenes),
                gui_event_tx,
                Arc::clone(&wake),
            ));
        let gui_reg = GuiDeviceRegistry::new(gui_sink, Rc::clone(&gui_caller));
        let tun_reg = Rc::new(TunRegistry::with_policy(
            tun_sink,
            Rc::clone(&gui_caller),
            TunPolicy {
                allow_root_open: false,
            },
        ));
        let dev_backend = crate::dev_backend::build_native_dev_backend(
            loop_reg.clone(),
            gui_reg,
            Rc::clone(&tun_reg),
        );
        let dev_fs = Rc::new(DevTmpFs::new(
            FsId(format!("devtmpfs:{instance_id}")),
            62,
            Box::new(|| (1, 0)),
            dev_backend,
        ));
        dev_fs.register_dm_devices().unwrap();
        dev_fs
            .backend()
            .dm_reg()
            .attach_devfs(Rc::clone(&dev_fs) as Rc<dyn DmNodeManager>);
        let gui_reg = Rc::clone(&dev_fs.backend().inner().registry);
        let dev_pts = Rc::new(DevPtsFs::new(
            FsId(format!("devpts:{instance_id}")),
            63,
            Box::new(|| (1, 0)),
            DefaultDeviceBackend,
        ));

        let mut rcred = Cred::root();
        rcred.umask = 0;
        let sys_ns = vfs.system_namespace();
        for d in [
            "/dev", "/proc", "/run", "/sys", "/boot", "/var", "/home", "/tmp", "/etc", "/usr",
            "/usr/bin",
        ] {
            let _ = vfs.mkdirat(1, StartAnchor::Root, d, 0o755).await;
        }
        vfs.mount_on_namespace(
            &sys_ns,
            &rcred,
            Rc::new(MountBacking::new(
                Rc::clone(&dev_fs) as Rc<dyn Filesystem>,
                FsType::DevTmpFs,
            )),
            None,
            "devtmpfs",
            "/dev",
            MountFlags::default(),
            0,
            None,
        )
        .await
        .unwrap();
        // Open stdin/stdout/stderr (`kfd 0, 1, 2`) on `/dev/null` matching real Stage 1/2 PID 1.
        for _ in 0..3 {
            let _ = vfs
                .openat(1, StartAnchor::Root, "/dev/null", abi::O_RDWR, 0)
                .await
                .unwrap();
        }
        let run_mem = Rc::new(MemFs::new(
            FsId(format!("tmpfs:run-{instance_id}")),
            64,
            0,
            0,
            0o755,
            Box::new(|| (1, 0)),
        ));
        vfs.mount_on_namespace(
            &sys_ns,
            &rcred,
            Rc::new(MountBacking::new(run_mem, FsType::TmpFs)),
            None,
            "tmpfs",
            "/run",
            MountFlags::default(),
            0,
            None,
        )
        .await
        .unwrap();
        let proc_fs = Rc::new(ProcFs::new(
            FsId(format!("proc:{instance_id}")),
            Timespec { sec: 1, nsec: 0 },
            vfs::procfs::EmptyProcProvider,
        ));
        vfs.mount_on_namespace(
            &sys_ns,
            &rcred,
            Rc::new(MountBacking::new(proc_fs, FsType::Proc)),
            None,
            "proc",
            "/proc",
            MountFlags::default(),
            0,
            None,
        )
        .await
        .unwrap();

        let proc_table = Rc::new(RefCell::new(LocalProcessTable::new(
            InstanceIdentity {
                instance: instance_id.into(),
                host: HOST_LABEL.into(),
            },
            1,
        )));
        proc_table.borrow_mut().boot_init(HOST_LABEL, 1).unwrap();

        let actor = KernelActor {
            instance_id: instance_id.into(),
            state_dir: dir.to_path_buf(),
            release: None,
            boot_profile: NativeBootProfile::default(),
            vfs,
            proc_table,
            accounts: LocalAccountStore::new(),
            head_store: Rc::clone(&hs),
            pack_store: Rc::clone(&ps),
            cowfs_mounts: Rc::new(RefCell::new(Vec::new())),
            raw_cowfs_mounts: Rc::new(RefCell::new(Vec::new())),
            dm_cowfs_mounts: Rc::new(RefCell::new(Vec::new())),
            detached_dm_cowfs_to_close: Rc::new(RefCell::new(Vec::new())),
            #[cfg(test)]
            fail_detached_dm_close_clean: std::cell::Cell::new(None),
            root_cowfs: Rc::new(RefCell::new(None)),
            root_block_fs: Rc::new(RefCell::new(None)),
            esp_volume: Rc::new(RefCell::new(None)),
            root_volume_uuid: Rc::new(RefCell::new(None)),
            sysroot_pin_ctx: Default::default(),
            ext: crate::ext_ctl::NativeExtController::default(),
            homed: crate::homed_ctl::NativeHomedController::default(),
            boot_ctl: crate::boot_ctl::NativeBootCtlController::new(dir.to_path_buf()),
            tpm_ctl: crate::tpm_ctl::NativeTpmCtlController::software_only(dir.to_path_buf()),
            homed_sudo_timestamps: HashMap::new(),
            stage2_amutable_applied: false,
            boot_volatile_mode: false,
            stage1_extra_fs: None,
            dev_fs,
            dev_pts,
            vblk: Rc::new(VblkRegistry::new()),
            loop_reg,
            gui_reg,
            gui_caller,
            _headless_gui: headless_gui,
            gui_state,
            tun_reg,
            overlay,
            socks: UnixSocketTable::new(),
            mount_host: MountHostServer::new(),
            kubelet_host: crate::kubelet::KubeletHostServer::new(),
            netd_host: crate::netd::NetdHostServer::default(),
            export_bridge: NativeExportBridge::default(),
            exportd_pids: HashSet::new(),
            exportd_sha384: None,
            init_pids: HashSet::new(),
            init_sha384: None,
            kubelet_pids: HashSet::new(),
            kubelet_sha384: None,
            netd_pids: HashSet::new(),
            netd_sha384: None,
            trusted_gui_digests: HashMap::new(),
            verified_gui_images: HashMap::new(),
            gui_unit_images: HashMap::new(),
            sig_ctrls: Rc::new(RefCell::new(HashMap::new())),
            cgroup_rt: NativeCgroupRuntime::new(),
            io_pace: Rc::new(NativeIoPaceControl::default()),
            rights_side_table: HashMap::new(),
            next_rights_handle: 1,
            wake,
            ptys,
            clock: clk,
            concurrency: crate::io_uring_actor::NativeConcurrencyRuntime::new(),
            closed: false,
        };
        (actor, hs, ps)
    }

    async fn write_vfs_file(vfs: &Vfs, path: &str, bytes: &[u8], mode: u16) {
        let fd = vfs
            .openat(
                1,
                StartAnchor::Root,
                path,
                abi::O_CREAT | abi::O_RDWR | abi::O_TRUNC,
                mode,
            )
            .await
            .unwrap();
        let mut off = 0u64;
        while (off as usize) < bytes.len() {
            let n = vfs
                .pwrite(1, fd, &bytes[off as usize..], off)
                .await
                .unwrap();
            off += n as u64;
        }
        vfs.fsync(1, fd).await.unwrap();
        vfs.close(1, fd).await.unwrap();
    }

    #[test]
    fn phase5_boot_counting_and_3x_fallback_on_ro_esp_respects_min_release_seq() {
        let dir = unique_p5_dir("boot-count-fallback");
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let hs = Rc::new(NativeSqliteHeadStore::open(&dir).unwrap());
            let ps = Rc::new(NativePackStore::open(&dir).unwrap());
            let clk: Rc<dyn Fn() -> Timespec> = Rc::new(|| Timespec {
                sec: 1_735_050_000,
                nsec: 0,
            });
            let profile = NativeBootProfile::default();

            // 1. Seed initial ESP, then populate 3 BLS entries:
            //    - os-v3.conf (default, release_seq=3, 3 tries)
            //    - os-v2.conf (blessed Good, release_seq=2)
            //    - os-v1.conf (blessed Good, release_seq=1 — below min_release_seq=2!)
            let seed = resolve_native_stage1_esp_with_boot_state(
                Rc::clone(&hs),
                Rc::clone(&ps),
                &profile,
                Rc::clone(&clk),
                None,
                None,
                None,
                None,
                None,
                Some(dir.as_path()),
            )
            .await
            .unwrap();
            let esp_rw = seed.esp;
            assert!(!seed.esp_ro);

            for (fname, title, ver, seq) in [
                ("os-v3.conf", "OS v3", "3.0.0-os", 3u64),
                ("os-v2.conf", "OS v2", "2.0.0-os", 2u64),
                ("os-v1.conf", "OS v1", "1.0.0-os", 1u64),
            ] {
                let text = format!(
                    "title {title}\nversion {ver}\nlinux /vmlinuz-os-wasm\noptions root=cowfs:UUID=auto ro os.release_seq={seq}\n"
                );
                native_cowfs_write_file(
                    esp_rw.as_sqlite_cowfs().unwrap(),
                    &["loader", "entries"],
                    fname,
                    text.as_bytes(),
                    0o644,
                )
                .await
                .unwrap();
            }
            native_cowfs_write_file(
                esp_rw.as_sqlite_cowfs().unwrap(),
                &["loader"],
                "loader.conf",
                b"default os-v3.conf\ntimeout 0\n",
                0o644,
            )
            .await
            .unwrap();
            esp_rw.commit().await.unwrap();

            // Persist security floor (`min_release_seq = 2`) and initial boot state:
            // os-v3.conf has 3 tries left; os-v2.conf & os-v1.conf are blessed Good.
            let sec = SecurityStateRecord {
                min_release_seq: 2,
                trust_epoch: 2,
                ..SecurityStateRecord::default()
            };
            crate::boot_ctl::merge_and_save_host_security_state(&dir, &sec).unwrap();

            let mut store = BootStateStore::new();
            store
                .register_tries("local:os-v3.conf", 3, Some(3), 1_735_050_000)
                .unwrap();
            for qid in ["local:os-v2.conf", "local:os-v1.conf"] {
                let c = BootCandidate {
                    qualified_id: qid.into(),
                    source: BlsEntrySource::Local,
                    release_seq: Some(if qid.ends_with("v2.conf") { 2 } else { 1 }),
                    uki_sha384: os_image::digest(b"seed-uki"),
                    initrd_sha384: None,
                    signature_valid: true,
                };
                let s = store
                    .begin_attempt_or_fallback(qid, std::slice::from_ref(&c), 1, 1_735_050_000)
                    .unwrap();
                store
                    .bless_attempt(BootBlessAction::Good, s.attempt.attempt_id, 1_735_050_001)
                    .unwrap();
            }
            crate::boot_ctl::save_host_boot_state(&dir, &store).unwrap();

            // Keep `esp_rw` open so EVERY Stage 1 boot below opens the ESP STRICTLY READ-ONLY!
            let mut last_attempt_id = store.next_attempt_id - 1;
            for expected_left in [2u32, 1u32, 0u32] {
                let res = resolve_native_stage1_esp_with_boot_state(
                    Rc::clone(&hs),
                    Rc::clone(&ps),
                    &profile,
                    Rc::clone(&clk),
                    None,
                    None,
                    None,
                    None,
                    None,
                    Some(dir.as_path()),
                )
                .await
                .expect("unblessed boot attempt on RO ESP must persist counter to $STATE");
                assert!(res.esp_ro, "ESP must be RO while exclusive writer lock is held");
                assert_eq!(res.active.qualified_id, "local:os-v3.conf");
                assert!(!res.active.fallback_used);
                let aid = res.locked_policy.attempt_id.unwrap();
                assert!(aid > last_attempt_id);
                last_attempt_id = aid;
                let persisted = crate::boot_ctl::load_host_boot_state(&dir).unwrap();
                let ent = persisted.entries.get("local:os-v3.conf").unwrap();
                assert_eq!(ent.tries_left, expected_left);
                assert_eq!(ent.status, BootAttemptStatus::Unblessed);
            }

            // 4th boot after 3 unblessed crashes on RO ESP -> marks os-v3 Bad & auto-falls back
            // to os-v2.conf (`release_seq=2 >= min_release_seq=2`), NEVER os-v1.conf!
            let fb = resolve_native_stage1_esp_with_boot_state(
                Rc::clone(&hs),
                Rc::clone(&ps),
                &profile,
                Rc::clone(&clk),
                None,
                None,
                None,
                None,
                None,
                Some(dir.as_path()),
            )
            .await
            .expect("4th boot must auto-fallback to blessed os-v2.conf");
            assert!(fb.esp_ro);
            assert!(fb.active.fallback_used);
            assert_eq!(fb.active.qualified_id, "local:os-v2.conf");
            let persisted = crate::boot_ctl::load_host_boot_state(&dir).unwrap();
            assert_eq!(
                persisted.entries.get("local:os-v3.conf").unwrap().status,
                BootAttemptStatus::Bad
            );

            // If min_release_seq rises to 3 while os-v3.conf is Bad, os-v2 (seq=2) and os-v1 (seq=1)
            // are BOTH below the floor -> MUST fail closed!
            let sec_strict = SecurityStateRecord {
                min_release_seq: 3,
                trust_epoch: 3,
                ..SecurityStateRecord::default()
            };
            crate::boot_ctl::merge_and_save_host_security_state(&dir, &sec_strict).unwrap();
            let err = match resolve_native_stage1_esp_with_boot_state(
                Rc::clone(&hs),
                Rc::clone(&ps),
                &profile,
                Rc::clone(&clk),
                None,
                None,
                None,
                None,
                None,
                Some(dir.as_path()),
            )
            .await
            {
                Ok(_) => panic!("fallback below min_release_seq MUST fail closed"),
                Err(e) => e,
            };
            assert!(
                err.contains("boot-state") || err.contains("min_release_seq") || err.contains("fallback"),
                "unexpected error: {err}"
            );

            esp_rw.close_clean().await.unwrap();
        }));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn phase5_boot_ctl_ioctl_gates_exact_attempt_blessing_and_dual_sig_sync() {
        let dir = unique_p5_dir("boot-ctl-ioctls");
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let (mut actor, _hs, _ps) = build_p5_actor(&dir, "p5-ioctl").await;

            // Seed initial trust anchor (epoch 1) and active boot attempt (attempt_id=1).
            let root_seed = [0x11u8; 32];
            let root_slh_sk = crate::release::test_slh_secret_key(0x22);
            let root_pk = os_image::mldsa87_public_key_from_seed(&root_seed);
            let root_slh_pk = os_image::slh_dsa_public_key_from_secret(&root_slh_sk).unwrap();
            let rel_seed = [0x33u8; 32];
            let rel_slh_sk = crate::release::test_slh_secret_key(0x44);
            let rel_pk = os_image::mldsa87_public_key_from_seed(&rel_seed);
            let rel_slh_pk = os_image::slh_dsa_public_key_from_secret(&rel_slh_sk).unwrap();

            let mut t1 = Trust {
                epoch: 1,
                min_release_seq: 2,
                ..Trust::default()
            };
            t1.add_root_mldsa_key(&root_pk).unwrap();
            t1.add_root_slh_key(&root_slh_pk).unwrap();
            let rel_kid = t1.add_release_key(&rel_pk).unwrap();
            t1.add_release_slh_key(&rel_slh_pk).unwrap();
            let raw_t1 = serde_json::to_vec(&t1).unwrap();
            actor.boot_ctl.trusted_anchor = Some(t1.clone());
            actor.boot_ctl.trusted_anchor_raw = Some(raw_t1.clone());
            actor.boot_ctl.security_state =
                crate::boot_ctl::security_state_from_trust(&t1, Some(&raw_t1), 100);
            crate::boot_ctl::save_host_trust_and_security_state(
                &dir,
                &t1,
                &raw_t1,
                &actor.boot_ctl.security_state,
            )
            .unwrap();

            let cand = BootCandidate {
                qualified_id: "local:os-local.conf".into(),
                source: BlsEntrySource::Local,
                release_seq: Some(2),
                uki_sha384: os_image::digest(b"uki-live"),
                initrd_sha384: Some(os_image::digest(b"initrd-live")),
                signature_valid: true,
            };
            let sel = actor
                .boot_ctl
                .boot_state
                .begin_attempt_or_fallback(&cand.qualified_id, std::slice::from_ref(&cand), 2, 100)
                .unwrap();
            let aid = sel.attempt.attempt_id;
            crate::boot_ctl::save_host_boot_state(&dir, &actor.boot_ctl.boot_state).unwrap();
            crate::boot_ctl::project_boot_attempt_json(&actor.vfs, &sel.attempt)
                .await
                .unwrap();
            crate::boot_ctl::project_security_state_json(
                &actor.vfs,
                &actor.boot_ctl.security_state,
            )
            .await
            .unwrap();

            let guest_fds = BTreeMap::new();
            let opened_kfds = HashMap::new();

            // 1. O_PATH fd rejected with EBADF.
            let path_fd = actor
                .vfs
                .openat(1, StartAnchor::Root, "/dev/boot-ctl", abi::O_PATH, 0)
                .await
                .unwrap();
            assert_eq!(
                actor
                    .eval_ioctl(
                        1,
                        FdRef::Fd(path_fd + SYS_KFD_OFFSET),
                        BOOT_IOC_STATUS,
                        json!(null),
                        &guest_fds,
                        &opened_kfds,
                    )
                    .await
                    .into_result()
                    .unwrap_err()
                    .errno,
                Errno::EBADF
            );
            actor.vfs.close(1, path_fd).await.unwrap();

            // 2. O_RDONLY fd allows RO status/security queries, rejects mutating ioctls with EBADF.
            let ro_fd = actor
                .vfs
                .openat(1, StartAnchor::Root, "/dev/boot-ctl", abi::O_RDONLY, 0)
                .await
                .unwrap();
            let st_val = actor
                .eval_ioctl(
                    1,
                    FdRef::Fd(ro_fd + SYS_KFD_OFFSET),
                    BOOT_IOC_STATUS,
                    json!(null),
                    &guest_fds,
                    &opened_kfds,
                )
                .await
                .into_result()
                .unwrap();
            let st: BootStatusResp = serde_json::from_value(st_val).unwrap();
            assert_eq!(st.active_attempt.as_ref().unwrap().attempt_id, aid);
            assert_eq!(
                actor
                    .eval_ioctl(
                        1,
                        FdRef::Fd(ro_fd + SYS_KFD_OFFSET),
                        BOOT_IOC_BLESS,
                        json!({"action": "good", "expected_attempt_id": aid}),
                        &guest_fds,
                        &opened_kfds,
                    )
                    .await
                    .into_result()
                    .unwrap_err()
                    .errno,
                Errno::EBADF
            );
            actor.vfs.close(1, ro_fd).await.unwrap();

            // 3. Non-root process rejected on mutating ioctl with EPERM.
            let unpriv_pid = 99u32;
            actor
                .vfs
                .spawn_process(
                    unpriv_pid,
                    1,
                    Cred {
                        identity: Identity {
                            id: 1000,
                            group: 1000,
                            groups: [1000].into_iter().collect(),
                        },
                        umask: 0o022,
                        token: None,
                    },
                    Some(actor.vfs.system_namespace()),
                    None,
                    None,
                )
                .unwrap();
            actor
                .vfs
                .setattrat(
                    1,
                    StartAnchor::Root,
                    "/dev/boot-ctl",
                    &SetAttr {
                        mode: Some(0o666),
                        ..SetAttr::default()
                    },
                    true,
                )
                .await
                .unwrap();
            let unpriv_rw = actor
                .vfs
                .openat(
                    unpriv_pid,
                    StartAnchor::Root,
                    "/dev/boot-ctl",
                    abi::O_RDWR,
                    0,
                )
                .await
                .unwrap();
            assert_eq!(
                actor
                    .eval_ioctl(
                        unpriv_pid,
                        FdRef::Fd(unpriv_rw + SYS_KFD_OFFSET),
                        BOOT_IOC_BLESS,
                        json!({"action": "good", "expected_attempt_id": aid}),
                        &guest_fds,
                        &opened_kfds,
                    )
                    .await
                    .into_result()
                    .unwrap_err()
                    .errno,
                Errno::EPERM
            );
            actor.vfs.close(unpriv_pid, unpriv_rw).await.unwrap();

            // 4. Exact attempt_id blessing (`ESTALE` on mismatch, succeeds on exact match) &
            //    `BOOT_IOC_REGISTER_TRIES`.
            let rw_fd = actor
                .vfs
                .openat(1, StartAnchor::Root, "/dev/boot-ctl", abi::O_RDWR, 0)
                .await
                .unwrap();
            assert_eq!(
                actor
                    .eval_ioctl(
                        1,
                        FdRef::Fd(rw_fd + SYS_KFD_OFFSET),
                        BOOT_IOC_BLESS,
                        json!({"action": "good", "expected_attempt_id": aid + 10}),
                        &guest_fds,
                        &opened_kfds,
                    )
                    .await
                    .into_result()
                    .unwrap_err()
                    .errno,
                Errno::ESTALE
            );
            let bless_val = actor
                .eval_ioctl(
                    1,
                    FdRef::Fd(rw_fd + SYS_KFD_OFFSET),
                    BOOT_IOC_BLESS,
                    json!({"action": "good", "expected_attempt_id": aid}),
                    &guest_fds,
                    &opened_kfds,
                )
                .await
                .into_result()
                .unwrap();
            let bless: BootBlessResp = serde_json::from_value(bless_val).unwrap();
            assert_eq!(bless.attempt.attempt_id, aid);
            assert_eq!(bless.attempt.status, BootAttemptStatus::Good);
            let attempt_json = read_vfs_file_as_root(&actor.vfs, BOOT_ATTEMPT_RUNTIME_PATH)
                .await
                .unwrap();
            let projected_attempt: abi::boot_ctl::ActiveBootAttempt =
                serde_json::from_slice(&attempt_json).unwrap();
            assert_eq!(projected_attempt.status, BootAttemptStatus::Good);
            let st_attempt = actor
                .vfs
                .statat(1, StartAnchor::Root, BOOT_ATTEMPT_RUNTIME_PATH, false)
                .await
                .unwrap();
            assert_eq!(st_attempt.mode & 0o777, 0o444);

            let reg_val = actor
                .eval_ioctl(
                    1,
                    FdRef::Fd(rw_fd + SYS_KFD_OFFSET),
                    BOOT_IOC_REGISTER_TRIES,
                    json!({"qualified_id": "local:os-next.conf", "tries_left": 4}),
                    &guest_fds,
                    &opened_kfds,
                )
                .await
                .into_result()
                .unwrap();
            let reg: BootEntryAttemptRecord = serde_json::from_value(reg_val).unwrap();
            assert_eq!(reg.tries_left, 4);
            assert_eq!(
                crate::boot_ctl::load_host_boot_state(&dir)
                    .unwrap()
                    .entries
                    .get("local:os-next.conf")
                    .unwrap()
                    .tries_left,
                4
            );

            // 5. Dual-sig verified `BOOT_IOC_SYNC_SECURITY_STATE` advances floor & revocations.
            let mut t2 = t1.clone();
            t2.epoch = 2;
            t2.min_release_seq = 9;
            t2.min_delegation_revocation_seq = 3;
            t2.revoked.insert(rel_kid.clone());
            t2.revoked_delegations.insert("del-compromised".into());
            let raw_t2 = serde_json::to_vec(&t2).unwrap();

            // Unsigned sync fails closed EACCES.
            assert_eq!(
                actor
                    .eval_ioctl(
                        1,
                        FdRef::Fd(rw_fd + SYS_KFD_OFFSET),
                        BOOT_IOC_SYNC_SECURITY_STATE,
                        json!({"trust_json": String::from_utf8(raw_t2.clone()).unwrap()}),
                        &guest_fds,
                        &opened_kfds,
                    )
                    .await
                    .into_result()
                    .unwrap_err()
                    .errno,
                Errno::EACCES
            );

            let rot = TrustRotation {
                format: "os.trust.rotation".into(),
                version: ROTATION_VERSION,
                epoch: 2,
                previous_trust_sha384: os_image::digest(&raw_t1),
                trust_b64: URL_SAFE_NO_PAD.encode(&raw_t2),
                min_delegation_revocation_seq: Some(3),
                revoked_delegations: vec!["del-compromised".into()],
            };
            let raw_rot = serde_json::to_vec(&rot).unwrap();
            let record = TrustRotationRecord {
                payload_b64: URL_SAFE_NO_PAD.encode(&raw_rot),
                signature: RotationSignatures {
                    format: "os.rotation-signatures".into(),
                    version: ROTATION_VERSION,
                    mldsa: os_image::sign_mldsa87(
                        SIGNING_DOMAIN_TRUST_ROTATION_V3,
                        &raw_rot,
                        &root_seed,
                    )
                    .unwrap(),
                    slh: os_image::sign_slh_dsa(
                        SIGNING_DOMAIN_TRUST_ROTATION_V3,
                        &raw_rot,
                        &root_slh_sk,
                    )
                    .unwrap(),
                },
            };
            let sync_val = actor
                .eval_ioctl(
                    1,
                    FdRef::Fd(rw_fd + SYS_KFD_OFFSET),
                    BOOT_IOC_SYNC_SECURITY_STATE,
                    json!({
                        "trust_json": String::from_utf8(raw_t2).unwrap(),
                        "rotation_json": serde_json::to_string(&record).unwrap(),
                    }),
                    &guest_fds,
                    &opened_kfds,
                )
                .await
                .into_result()
                .expect("dual-signed TrustRotation sync must succeed");
            let synced: SecurityStateRecord = serde_json::from_value(sync_val).unwrap();
            assert_eq!(synced.min_release_seq, 9);
            assert_eq!(synced.trust_epoch, 2);
            assert!(synced.is_key_revoked(&rel_kid));
            assert!(synced.is_delegation_revoked("del-compromised"));

            let disk_sec = crate::boot_ctl::load_host_security_state(&dir).unwrap();
            assert_eq!(disk_sec.min_release_seq, 9);
            assert!(disk_sec.is_key_revoked(&rel_kid));
            let rt_sec: SecurityStateRecord = serde_json::from_slice(
                &read_vfs_file_as_root(&actor.vfs, SECURITY_STATE_RUNTIME_PATH)
                    .await
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(rt_sec.min_release_seq, 9);
            let get_val = actor
                .eval_ioctl(
                    1,
                    FdRef::Fd(rw_fd + SYS_KFD_OFFSET),
                    BOOT_IOC_GET_SECURITY_STATE,
                    json!(null),
                    &guest_fds,
                    &opened_kfds,
                )
                .await
                .into_result()
                .unwrap();
            let got_sec: SecurityStateRecord = serde_json::from_value(get_val).unwrap();
            assert_eq!(got_sec.min_release_seq, 9);

            actor.vfs.close(1, rw_fd).await.unwrap();
        }));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn phase5_boot_ctl_crypto_factory_reset_shreds_luks2_var_and_preserves_security_state() {
        let dir = unique_p5_dir("factory-reset");
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let (mut actor, hs, ps) = build_p5_actor(&dir, "p5-reset").await;

            // 1. Seed security floor (`min_release_seq=7`, revocations) & `next_attempt_id=12`.
            let revoked_kid = os_image::digest(b"revoked-key-1");
            actor.boot_ctl.security_state = SecurityStateRecord {
                min_release_seq: 7,
                trust_epoch: 3,
                revoked_keys: [revoked_kid.clone()].into_iter().collect(),
                min_delegation_revocation_seq: 2,
                revoked_delegations: ["revoked-del-1".into()].into_iter().collect(),
                ..SecurityStateRecord::default()
            };
            actor.boot_ctl.boot_state.next_attempt_id = 12;
            crate::boot_ctl::merge_and_save_host_security_state(
                &dir,
                &actor.boot_ctl.security_state,
            )
            .unwrap();
            crate::boot_ctl::save_host_boot_state(&dir, &actor.boot_ctl.boot_state).unwrap();

            // 2. Create LUKS2-encrypted `/run/var-luks2.img`, open `/dev/mapper/var`, format
            //    `BlockStore` `os-cowfs`, mount at `/var`, and populate secret key material.
            let mut raw_luks = vec![0u8; 3 * 1024 * 1024];
            let luks_opts = os_luks2::FormatOptions {
                label: "os-var".into(),
                uuid: Some("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee".into()),
                sector_size: 512,
                kdf: os_luks2::kdf::KdfParams::Pbkdf2 {
                    hash: "sha512".into(),
                    iterations: 1_000,
                },
                digest_iterations: 1_000,
                hdr_size: Some(16_384),
                keyslots_size: Some(524_288),
                data_offset: Some(1024 * 1024),
                ..os_luks2::FormatOptions::default()
            };
            os_luks2::format_to_writer(
                &mut std::io::Cursor::new(raw_luks.as_mut_slice()),
                b"factory-reset-pass",
                &luks_opts,
            )
            .unwrap();
            write_vfs_file(&actor.vfs, "/run/var-luks2.img", &raw_luks, 0o600).await;

            let dm_reg = Arc::clone(actor.dev_fs.backend().dm_reg());
            let rcred = Cred::root();
            let bfd = actor
                .vfs
                .openat(1, StartAnchor::Root, "/run/var-luks2.img", abi::O_RDWR, 0)
                .await
                .unwrap();
            let backing_file = actor.vfs.get_file(1, bfd).unwrap();
            actor.vfs.close(1, bfd).await.unwrap();
            let unlocked = os_luks2::open_from_reader(
                &mut std::io::Cursor::new(raw_luks.as_slice()),
                b"factory-reset-pass",
                &os_luks2::kdf::KdfLimits::default(),
            )
            .unwrap();
            dm_reg
                .create_mapping_from_unlocked(
                    &rcred,
                    backing_file,
                    "var".into(),
                    "/run/var-luks2.img".into(),
                    unlocked,
                    false,
                )
                .await
                .unwrap();

            let guest_fds = BTreeMap::new();
            let opened_kfds = HashMap::new();
            let dm_kfd = actor
                .vfs
                .openat(1, StartAnchor::Root, "/dev/mapper/var", abi::O_RDONLY, 0)
                .await
                .unwrap();
            actor
                .eval_ioctl(
                    1,
                    FdRef::Fd(dm_kfd + SYS_KFD_OFFSET),
                    cowfs_ioctl::COWFS_IOC_MKFS,
                    json!({"role": "var", "label": "os-var", "repart_factory_reset": true}),
                    &guest_fds,
                    &opened_kfds,
                )
                .await
                .into_result()
                .unwrap();
            actor.vfs.close(1, dm_kfd).await.unwrap();

            // Mount `/dev/mapper/var` at `/var` and write secret credstore host key.
            let (dm_dev, dm_guard) = dm_reg.acquire_mount("var", true).unwrap();
            let store = os_cowfs::open_block_store(Rc::new(os_cowfs::DmCryptBlockBacking(dm_dev)))
                .await
                .unwrap();
            let vid = store.volume_id();
            let var_fs: crate::homed_ctl::DmCowFs = Rc::new(
                CowFs::open(
                    Rc::new(store.clone()),
                    Rc::new(store),
                    vid,
                    CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                    CowFsConfig::local_native(Rc::clone(&actor.clock)),
                )
                .await
                .unwrap(),
            );
            // First exercise a shared encrypted root. Only @var may be replaced,
            // even when the mapper itself happens to be named "var".
            var_fs.create_subvol("@var", 0o755).await.unwrap();
            var_fs.create_subvol("@home", 0o755).await.unwrap();
            let previous_uuid = actor
                .root_volume_uuid
                .replace(Some(var_fs.volume_id().0.clone()));
            let previous_root = actor
                .root_block_fs
                .replace(Some(Rc::clone(&var_fs) as Rc<dyn Filesystem>));
            actor.dm_cowfs_mounts.borrow_mut().push(Rc::clone(&var_fs));
            let view = var_fs.open_subvol_view("@var").unwrap();
            let dev = cowfs_volume_device_for_subvol(Rc::clone(&var_fs), "@var");
            let backing = MountBacking::new(view, FsType::Cowfs).with_volume_device(Rc::new(dev));
            actor
                .vfs
                .mount_on_namespace(
                    &actor.vfs.system_namespace(),
                    &rcred,
                    Rc::new(backing),
                    None,
                    "/dev/mapper/var",
                    "/var",
                    MountFlags::default(),
                    0,
                    None,
                )
                .await
                .unwrap();
            write_vfs_file(&actor.vfs, "/var/old", b"old state", 0o600).await;
            let reset = actor
                .handle_boot_factory_reset(&json!({
                    "confirm": FACTORY_RESET_CONFIRM, "scope": "local_var_only", "reboot": false,
                }))
                .await
                .unwrap();
            assert!(reset.local_var_shredded);
            assert!(dm_reg.get_device("var").is_some());
            assert!(var_fs.has_subvol("@home"));
            assert_eq!(
                actor
                    .vfs
                    .statat(1, StartAnchor::Root, "/var/old", false)
                    .await
                    .unwrap_err(),
                Errno::ENOENT
            );
            actor
                .vfs
                .statat(1, StartAnchor::Root, "/var/lib/os", false)
                .await
                .unwrap();
            actor.vfs.umount2(1, "/var", 0).await.unwrap();
            actor
                .dm_cowfs_mounts
                .borrow_mut()
                .retain(|fs| !Rc::ptr_eq(fs, &var_fs));
            actor.root_block_fs.replace(previous_root);
            actor.root_volume_uuid.replace(previous_uuid);

            // Now exercise the dedicated encrypted volume path.
            let var_backing = build_dm_cowfs_mount_backing(
                &actor.dm_cowfs_mounts,
                &actor.detached_dm_cowfs_to_close,
                var_fs,
                false,
                dm_guard,
            );
            actor
                .vfs
                .mount_on_namespace(
                    &actor.vfs.system_namespace(),
                    &rcred,
                    var_backing,
                    None,
                    "/dev/mapper/var",
                    "/var",
                    MountFlags::default(),
                    0,
                    None,
                )
                .await
                .unwrap();
            for p in ["/var/lib", "/var/lib/os", "/var/lib/os/credstore"] {
                let _ = actor.vfs.mkdirat(1, StartAnchor::Root, p, 0o700).await;
            }
            write_vfs_file(
                &actor.vfs,
                "/var/lib/os/credstore/host.mlkem1024.key",
                b"TOP-SECRET-HOST-KEY",
                0o400,
            )
            .await;

            // 3. Wrong confirm string rejected with EINVAL; `/var` & LUKS2 untouched.
            let ctl_fd = actor
                .vfs
                .openat(1, StartAnchor::Root, "/dev/boot-ctl", abi::O_RDWR, 0)
                .await
                .unwrap();
            assert_eq!(
                actor
                    .eval_ioctl(
                        1,
                        FdRef::Fd(ctl_fd + SYS_KFD_OFFSET),
                        BOOT_IOC_FACTORY_RESET,
                        json!({"confirm": "NOPE", "scope": "local_var_only", "reboot": false}),
                        &guest_fds,
                        &opened_kfds,
                    )
                    .await
                    .into_result()
                    .unwrap_err()
                    .errno,
                Errno::EINVAL
            );
            assert!(dm_reg.get_device("var").is_some());

            // 4. Execute Crypto Factory Reset with exact confirmation!
            let resp_val = actor
                .eval_ioctl(
                    1,
                    FdRef::Fd(ctl_fd + SYS_KFD_OFFSET),
                    BOOT_IOC_FACTORY_RESET,
                    json!({
                        "confirm": FACTORY_RESET_CONFIRM,
                        "scope": "local_var_only",
                        "reboot": false,
                    }),
                    &guest_fds,
                    &opened_kfds,
                )
                .await
                .into_result()
                .expect("BOOT_IOC_FACTORY_RESET must succeed");
            let resp: BootFactoryResetResp = serde_json::from_value(resp_val).unwrap();
            assert_eq!(resp.scope, BootFactoryResetScope::LocalVarOnly);
            assert!(resp.local_var_shredded);
            assert!(resp.security_state_preserved);
            assert_eq!(resp.preserved_min_release_seq, 7);
            assert_eq!(resp.preserved_next_attempt_id, 12);

            // `/dev/mapper/var` torn down & LUKS2 header CSPRNG-shredded!
            assert!(dm_reg.get_device("var").is_none());
            let shredded_img = read_vfs_file_as_root(&actor.vfs, "/run/var-luks2.img")
                .await
                .unwrap();
            assert!(
                !os_luks2::is_luks2(&mut std::io::Cursor::new(shredded_img.as_slice())).unwrap(),
                "LUKS2 header MUST be destroyed after crypto factory reset"
            );

            // Blank `/var` re-provisioned without old secret!
            assert_eq!(
                actor
                    .vfs
                    .statat(
                        1,
                        StartAnchor::Root,
                        "/var/lib/os/credstore/host.mlkem1024.key",
                        false,
                    )
                    .await
                    .unwrap_err(),
                Errno::ENOENT
            );
            assert!(
                actor
                    .vfs
                    .statat(1, StartAnchor::Root, "/var/lib/os", false)
                    .await
                    .is_ok()
            );

            // Out-of-`/var` security floor & `next_attempt_id` strictly preserved!
            let sec_after = crate::boot_ctl::load_host_security_state(&dir).unwrap();
            assert_eq!(sec_after.min_release_seq, 7);
            assert_eq!(sec_after.trust_epoch, 3);
            assert!(sec_after.is_key_revoked(&revoked_kid));
            assert!(sec_after.is_delegation_revoked("revoked-del-1"));
            let boot_after = crate::boot_ctl::load_host_boot_state(&dir).unwrap();
            assert_eq!(boot_after.next_attempt_id, 12);

            // The temporary replacement is not evidence of a persistent reset.
            let err = actor
                .handle_boot_factory_reset(&json!({
                    "confirm": FACTORY_RESET_CONFIRM,
                    "scope": "local_var_only",
                    "reboot": false,
                }))
                .await
                .unwrap_err();
            assert_eq!(err.errno, Errno::ENODEV);

            // 5. Also verify dedicated local `os-cowfs` `var` volume factory reset!
            let _ = actor.vfs.umount2(1, "/var", 2).await;
            let var_vid = VolumeId("os-var-dedicated".into());
            CowFs::format_volume_with_role(
                &*hs,
                &*ps,
                var_vid.clone(),
                0,
                0,
                0o755,
                (actor.clock)(),
                Some("var"),
                Some("var"),
            )
            .await
            .unwrap();
            let cf_var = Rc::new(
                CowFs::open(
                    Rc::clone(&hs),
                    Rc::clone(&ps),
                    var_vid.clone(),
                    CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                    CowFsConfig::local_native(Rc::clone(&actor.clock)),
                )
                .await
                .unwrap(),
            );
            let cf_dev = Rc::new(CowFsVolumeDevice::from_mounted(Rc::clone(&cf_var)));
            actor
                .vfs
                .mount_on_namespace(
                    &actor.vfs.system_namespace(),
                    &rcred,
                    Rc::new(
                        MountBacking::new(Rc::clone(&cf_var) as Rc<dyn Filesystem>, FsType::Cowfs)
                            .with_volume_device(cf_dev),
                    ),
                    None,
                    "volume:os-var-dedicated",
                    "/var",
                    MountFlags::default(),
                    0,
                    None,
                )
                .await
                .unwrap();
            actor.cowfs_mounts.borrow_mut().push(cf_var);
            write_vfs_file(&actor.vfs, "/var/stale-secret.txt", b"wipe-me", 0o600).await;

            let resp2_val = actor
                .eval_ioctl(
                    1,
                    FdRef::Fd(ctl_fd + SYS_KFD_OFFSET),
                    BOOT_IOC_FACTORY_RESET,
                    json!({
                        "confirm": FACTORY_RESET_CONFIRM,
                        "scope": "local_var_only",
                        "reboot": true,
                    }),
                    &guest_fds,
                    &opened_kfds,
                )
                .await
                .into_result()
                .unwrap();
            let resp2: BootFactoryResetResp = serde_json::from_value(resp2_val).unwrap();
            assert!(resp2.local_var_shredded);
            assert!(resp2.reboot_armed);
            assert_eq!(resp2.preserved_min_release_seq, 7);
            assert_eq!(
                actor
                    .vfs
                    .statat(1, StartAnchor::Root, "/var/stale-secret.txt", false)
                    .await
                    .unwrap_err(),
                Errno::ENOENT
            );
            actor.vfs.close(1, ctl_fd).await.unwrap();
        }));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn phase5_stage2_soft_reboot_check_prepare_exec_and_kernel_mismatch_exdev() {
        let dir = unique_p5_dir("soft-reboot");
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let (mut actor, _hs, _ps) = build_p5_actor(&dir, "p5-soft-reboot").await;
            let live_uki = os_image::digest(b"live-kernel-v3");
            let live_initrd = os_image::digest(b"live-initrd-v3");
            let mismatched_uki = os_image::digest(b"different-kernel-v4");

            let live_policy = LockedBootPolicy {
                version: LOCKED_BOOT_POLICY_VERSION,
                qualified_id: "local:os-local.conf".into(),
                source: BlsEntrySource::Local,
                entry_id: "os-local.conf".into(),
                uki_sha384: live_uki.clone(),
                initrd_sha384: Some(live_initrd.clone()),
                default_cmdline: None,
                expected_root_sha384: None,
                extra_sidecars: Vec::new(),
                effective_cmdline: "root=cowfs:UUID=auto ro".into(),
                root_target: RootTarget::CowfsLocal {
                    volume_uuid: None,
                    subvol: "@root".into(),
                    read_only: true,
                },
                volatile_mode: false,
                init_path: "/usr/bin/init".into(),
                locked_at_stage: "stage1".into(),
                attempt_id: Some(1),
                sysext_selectors: Vec::new(),
                confext_selectors: Vec::new(),
                homed_signer_pins: Vec::new(),
            };
            actor.lock_boot_policy(live_policy).unwrap();

            // Mount a dedicated `/var` with persistent data, `/run/credentials/demo.service`,
            // `/run/os/boot-healthy`, stray child PID 2, non-system mount namespace, extra FD > 2,
            // and cached sudo timestamp.
            let rcred = Cred::root();
            let var_mem = Rc::new(MemFs::new(
                FsId("tmpfs:p5-var".into()),
                70,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            actor
                .vfs
                .mount_on_namespace(
                    &actor.vfs.system_namespace(),
                    &rcred,
                    Rc::new(MountBacking::new(var_mem, FsType::TmpFs)),
                    None,
                    "tmpfs:var",
                    "/var",
                    MountFlags::default(),
                    0,
                    None,
                )
                .await
                .unwrap();
            write_vfs_file(&actor.vfs, "/var/keep.txt", b"persisted-var", 0o644).await;
            write_vfs_file(
                &actor.vfs,
                "/etc/os-release",
                b"VERSION_ID=old-root\n",
                0o644,
            )
            .await;

            for d in [
                "/run/os",
                "/run/credentials",
                "/run/credentials/demo.service",
                "/run/nextroot",
            ] {
                let _ = actor.vfs.mkdirat(1, StartAnchor::Root, d, 0o755).await;
            }
            write_vfs_file(&actor.vfs, BOOT_HEALTHY_PATH, b"ok\n", 0o444).await;
            let cred_tmp = Rc::new(
                MemFs::from_mount_options(
                    FsId("tmpfs:demo-creds".into()),
                    71,
                    &rcred,
                    Some("mode=0700,size=4m"),
                    Box::new(|| (1, 0)),
                )
                .unwrap(),
            );
            actor
                .vfs
                .mount_on_namespace(
                    &actor.vfs.system_namespace(),
                    &rcred,
                    Rc::new(MountBacking::new(cred_tmp, FsType::TmpFs)),
                    None,
                    "tmpfs:creds",
                    "/run/credentials/demo.service",
                    MountFlags {
                        nosuid: true,
                        nodev: true,
                        noexec: true,
                        ..MountFlags::default()
                    },
                    mount_flags::MS_NOSUID | mount_flags::MS_NODEV | mount_flags::MS_NOEXEC,
                    None,
                )
                .await
                .unwrap();
            write_vfs_file(
                &actor.vfs,
                "/run/credentials/demo.service/dbpass",
                b"ephemeral-secret",
                0o400,
            )
            .await;

            // Spawn stray child PID 2 + non-system mount namespace + sudo timestamp + extra FD.
            let mut sleep_spec = SpawnSpec::new(
                "/usr/bin/sleep",
                LocalCred::local_only(Identity::root(), 0o022),
                HOST_LABEL,
            );
            sleep_spec.ppid = Some(1);
            actor
                .proc_table
                .borrow_mut()
                .spawn(sleep_spec, 100)
                .unwrap();
            let (non_sys_ns, _ns_id) = actor.vfs.clone_namespace(&actor.vfs.system_namespace());
            actor
                .vfs
                .spawn_process(2, 1, Cred::root(), Some(Rc::clone(&non_sys_ns)), None, None)
                .unwrap();
            assert!(!non_sys_ns.borrow().mounts().is_empty());
            actor.homed_sudo_timestamps.insert((1, 0), 999);

            // Stage `/run/nextroot` as a distinct mountpoint with preserve stub dirs + valid init.
            let nextroot_mem = Rc::new(MemFs::new(
                FsId("tmpfs:nextroot".into()),
                72,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            actor
                .vfs
                .mount_on_namespace(
                    &actor.vfs.system_namespace(),
                    &rcred,
                    Rc::new(MountBacking::new(nextroot_mem, FsType::TmpFs)),
                    None,
                    "tmpfs:nextroot",
                    "/run/nextroot",
                    MountFlags::default(),
                    0,
                    None,
                )
                .await
                .unwrap();
            for d in [
                "/run/nextroot/proc",
                "/run/nextroot/dev",
                "/run/nextroot/run",
                "/run/nextroot/sys",
                "/run/nextroot/boot",
                "/run/nextroot/var",
                "/run/nextroot/home",
                "/run/nextroot/tmp",
                "/run/nextroot/etc",
                "/run/nextroot/usr",
                "/run/nextroot/usr/bin",
                "/run/nextroot/usr/lib",
            ] {
                let _ = actor.vfs.mkdirat(1, StartAnchor::Root, d, 0o755).await;
            }
            let next_init_wasm = b"\0asm\x01\x00\x00\x00next-init-payload";
            write_vfs_file(
                &actor.vfs,
                "/run/nextroot/usr/bin/init",
                next_init_wasm,
                0o755,
            )
            .await;
            write_vfs_file(
                &actor.vfs,
                "/run/nextroot/etc/os-release",
                b"VERSION_ID=next-soft-reboot\n",
                0o644,
            )
            .await;

            // A. Kernel SHA-384 mismatch -> CHECK returns eligible=false, PREPARE returns EXDEV!
            let bad_kdesc = json!({
                "abi_version": 1,
                "kind": "os.wasm.uki",
                "name": "vmlinuz-os-wasm",
                "version": "3.0.0-os",
                "architecture": "wasm32",
                "wasm_path": "/vmlinuz-os-wasm",
                "sha384": mismatched_uki,
                "initramfs": "/initramfs.img",
                "initramfs_sha384": live_initrd,
            });
            write_vfs_file(
                &actor.vfs,
                "/run/nextroot/usr/lib/os-kernel.json",
                serde_json::to_vec(&bad_kdesc).unwrap().as_slice(),
                0o444,
            )
            .await;

            let guest_fds = BTreeMap::new();
            let opened_kfds = HashMap::new();
            let ctl_fd = actor
                .vfs
                .openat(1, StartAnchor::Root, "/dev/boot-ctl", abi::O_RDWR, 0)
                .await
                .unwrap();

            let check_bad: BootSoftRebootCheckResp = serde_json::from_value(
                actor
                    .eval_ioctl(
                        1,
                        FdRef::Fd(ctl_fd + SYS_KFD_OFFSET),
                        BOOT_IOC_SOFT_REBOOT_CHECK,
                        json!({"target_qualified_id": null}),
                        &guest_fds,
                        &opened_kfds,
                    )
                    .await
                    .into_result()
                    .unwrap(),
            )
            .unwrap();
            assert!(!check_bad.eligible);
            assert!(!check_bad.kernel_match);

            assert_eq!(
                actor
                    .eval_ioctl(
                        1,
                        FdRef::Fd(ctl_fd + SYS_KFD_OFFSET),
                        BOOT_IOC_SOFT_REBOOT_PREPARE,
                        json!({"target_qualified_id": null, "use_existing_nextroot": true}),
                        &guest_fds,
                        &opened_kfds,
                    )
                    .await
                    .into_result()
                    .unwrap_err()
                    .errno,
                Errno::EXDEV
            );

            // B. Non-PID-1 rejected on BOOT_IOC_SOFT_REBOOT_EXEC with EPERM!
            let pid2_ctl = actor
                .vfs
                .openat(2, StartAnchor::Root, "/dev/boot-ctl", abi::O_RDWR, 0)
                .await
                .unwrap();
            assert_eq!(
                actor
                    .eval_ioctl(
                        2,
                        FdRef::Fd(pid2_ctl + SYS_KFD_OFFSET),
                        BOOT_IOC_SOFT_REBOOT_EXEC,
                        json!(null),
                        &guest_fds,
                        &opened_kfds,
                    )
                    .await
                    .into_result()
                    .unwrap_err()
                    .errno,
                Errno::EPERM
            );
            actor.vfs.close(2, pid2_ctl).await.unwrap();

            // C. Matching kernel + initrd digests -> CHECK -> PREPARE (idempotent) -> EXEC!
            let good_kdesc = json!({
                "abi_version": 1,
                "kind": "os.wasm.uki",
                "name": "vmlinuz-os-wasm",
                "version": "3.0.0-os",
                "architecture": "wasm32",
                "wasm_path": "/vmlinuz-os-wasm",
                "sha384": live_uki,
                "initramfs": "/initramfs.img",
                "initramfs_sha384": live_initrd,
            });
            write_vfs_file(
                &actor.vfs,
                "/run/nextroot/usr/lib/os-kernel.json",
                serde_json::to_vec(&good_kdesc).unwrap().as_slice(),
                0o444,
            )
            .await;

            let check_ok: BootSoftRebootCheckResp = serde_json::from_value(
                actor
                    .eval_ioctl(
                        1,
                        FdRef::Fd(ctl_fd + SYS_KFD_OFFSET),
                        BOOT_IOC_SOFT_REBOOT_CHECK,
                        json!({"target_qualified_id": null}),
                        &guest_fds,
                        &opened_kfds,
                    )
                    .await
                    .into_result()
                    .unwrap(),
            )
            .unwrap();
            assert!(check_ok.eligible);
            assert!(check_ok.kernel_match);
            assert!(check_ok.initrd_match);

            let prep1: BootSoftRebootPrepareResp = serde_json::from_value(
                actor
                    .eval_ioctl(
                        1,
                        FdRef::Fd(ctl_fd + SYS_KFD_OFFSET),
                        BOOT_IOC_SOFT_REBOOT_PREPARE,
                        json!({"target_qualified_id": null, "use_existing_nextroot": true}),
                        &guest_fds,
                        &opened_kfds,
                    )
                    .await
                    .into_result()
                    .unwrap(),
            )
            .unwrap();
            assert!(prep1.prepared);
            let prep2: BootSoftRebootPrepareResp = serde_json::from_value(
                actor
                    .eval_ioctl(
                        1,
                        FdRef::Fd(ctl_fd + SYS_KFD_OFFSET),
                        BOOT_IOC_SOFT_REBOOT_PREPARE,
                        json!({"target_qualified_id": null, "use_existing_nextroot": true}),
                        &guest_fds,
                        &opened_kfds,
                    )
                    .await
                    .into_result()
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(
                prep2.attempt_id, prep1.attempt_id,
                "PREPARE must be idempotent"
            );

            // Open an extra non-stdio FD (`kfd > 2`) on PID 1 to verify EXEC closes it.
            let extra_fd = actor
                .vfs
                .openat(1, StartAnchor::Root, "/var/keep.txt", abi::O_RDONLY, 0)
                .await
                .unwrap();
            assert!(extra_fd > 2);

            let exec_resp: BootSoftRebootExecResp = serde_json::from_value(
                actor
                    .eval_ioctl(
                        1,
                        FdRef::Fd(ctl_fd + SYS_KFD_OFFSET),
                        BOOT_IOC_SOFT_REBOOT_EXEC,
                        json!(null),
                        &guest_fds,
                        &opened_kfds,
                    )
                    .await
                    .into_result()
                    .expect("Stage 2 soft-reboot EXEC must succeed for PID 1"),
            )
            .unwrap();
            assert_eq!(exec_resp.reexec_path, "/usr/bin/init");
            assert_eq!(exec_resp.soft_reboot_count, 1);
            assert_eq!(exec_resp.attempt_id, prep1.attempt_id);

            // Verify every single soft-reboot invariant on the SAME KernelActor:
            assert_eq!(actor.proc_table.borrow().all_pids(), vec![1]);
            assert!(
                non_sys_ns.borrow().mounts().is_empty(),
                "non-system mount namespace must be retired on soft-reboot"
            );
            assert!(
                matches!(actor.vfs.get_file(1, extra_fd), Err(Errno::EBADF)),
                "non-stdio FD must be closed on soft-reboot"
            );
            for stdio_fd in 0..=2u32 {
                assert!(
                    actor.vfs.get_file(1, stdio_fd).is_ok(),
                    "stdio fd {stdio_fd} must survive soft-reboot"
                );
            }
            assert!(actor.homed_sudo_timestamps.is_empty());
            assert_eq!(
                actor
                    .vfs
                    .statat(1, StartAnchor::Root, BOOT_HEALTHY_PATH, false)
                    .await
                    .unwrap_err(),
                Errno::ENOENT
            );
            assert_eq!(
                actor
                    .vfs
                    .statat(1, StartAnchor::Root, "/run/credentials/demo.service", false)
                    .await
                    .unwrap_err(),
                Errno::ENOENT
            );

            // New `/` is live while `/var` survived!
            assert_eq!(
                read_vfs_file_as_root(&actor.vfs, "/etc/os-release")
                    .await
                    .unwrap(),
                b"VERSION_ID=next-soft-reboot\n"
            );
            assert_eq!(
                read_vfs_file_as_root(&actor.vfs, "/var/keep.txt")
                    .await
                    .unwrap(),
                b"persisted-var"
            );
            assert_eq!(
                read_vfs_file_as_root(&actor.vfs, SOFT_REBOOT_COUNT_PATH)
                    .await
                    .unwrap(),
                b"1\n"
            );
            assert_eq!(
                actor.locked_boot_policy().unwrap().attempt_id,
                Some(exec_resp.attempt_id)
            );

            // In-place PID 1 re-exec on the SAME KernelActor succeeds and verifies init digest!
            let loaded = actor
                .prepare_exec(
                    1,
                    &exec_resp.reexec_path,
                    vec![exec_resp.reexec_path.clone()],
                    vec![format!(
                        "OS_SOFT_REBOOT_COUNT={}",
                        exec_resp.soft_reboot_count
                    )],
                    false,
                )
                .await
                .expect("in-place PID 1 re-exec after soft-reboot must succeed");
            assert_eq!(loaded.resolved_path, "/usr/bin/init");
            assert_eq!(loaded.wasm_bytes.as_slice(), next_init_wasm);
            assert!(actor.init_pids.contains(&1));
        }));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn phase5_soft_reboot_prepare_without_exec_preserves_live_attempt_and_bless() {
        let dir = unique_p5_dir("soft-reboot-prepare-no-exec");
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let (mut actor, _hs, _ps) = build_p5_actor(&dir, "p5-sr-no-exec").await;
            let live_uki = os_image::digest(b"live-kernel-h3");
            let live_initrd = os_image::digest(b"live-initrd-h3");

            // Seed a real unblessed live boot attempt (`attempt_id = 1`, `tries_left = 2`) in
            // `$STATE/boot-state.json` and lock the matching `LockedBootPolicy`.
            let cand = BootCandidate {
                qualified_id: "local:os-local.conf".into(),
                source: BlsEntrySource::Local,
                release_seq: Some(1),
                uki_sha384: live_uki.clone(),
                initrd_sha384: Some(live_initrd.clone()),
                signature_valid: true,
            };
            let mut store = BootStateStore::new();
            let sel = store
                .begin_attempt_or_fallback(
                    &cand.qualified_id,
                    std::slice::from_ref(&cand),
                    1,
                    1_735_030_000,
                )
                .unwrap();
            assert_eq!(sel.attempt.attempt_id, 1);
            assert_eq!(store.next_attempt_id, 2);
            assert_eq!(store.entries["local:os-local.conf"].tries_left, 2);
            assert_eq!(store.entries["local:os-local.conf"].tries_done, 1);
            crate::boot_ctl::save_host_boot_state(&dir, &store).unwrap();
            actor.boot_ctl.boot_state = store;

            let live_policy = LockedBootPolicy {
                version: LOCKED_BOOT_POLICY_VERSION,
                qualified_id: "local:os-local.conf".into(),
                source: BlsEntrySource::Local,
                entry_id: "os-local.conf".into(),
                uki_sha384: live_uki.clone(),
                initrd_sha384: Some(live_initrd.clone()),
                default_cmdline: None,
                expected_root_sha384: None,
                extra_sidecars: Vec::new(),
                effective_cmdline: "root=cowfs:UUID=auto ro".into(),
                root_target: RootTarget::CowfsLocal {
                    volume_uuid: None,
                    subvol: "@root".into(),
                    read_only: true,
                },
                volatile_mode: false,
                init_path: "/usr/bin/init".into(),
                locked_at_stage: "stage1".into(),
                attempt_id: Some(1),
                sysext_selectors: Vec::new(),
                confext_selectors: Vec::new(),
                homed_signer_pins: Vec::new(),
            };
            actor.lock_boot_policy(live_policy).unwrap();

            // Stage `/run/nextroot` as a distinct mountpoint with matching kernel descriptor + init.
            let rcred = Cred::root();
            for d in ["/run/os", "/run/nextroot"] {
                let _ = actor.vfs.mkdirat(1, StartAnchor::Root, d, 0o755).await;
            }
            let nextroot_mem = Rc::new(MemFs::new(
                FsId("tmpfs:nextroot-h3".into()),
                73,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            actor
                .vfs
                .mount_on_namespace(
                    &actor.vfs.system_namespace(),
                    &rcred,
                    Rc::new(MountBacking::new(nextroot_mem, FsType::TmpFs)),
                    None,
                    "tmpfs:nextroot",
                    "/run/nextroot",
                    MountFlags::default(),
                    0,
                    None,
                )
                .await
                .unwrap();
            for d in [
                "/run/nextroot/proc",
                "/run/nextroot/dev",
                "/run/nextroot/run",
                "/run/nextroot/sys",
                "/run/nextroot/boot",
                "/run/nextroot/var",
                "/run/nextroot/home",
                "/run/nextroot/tmp",
                "/run/nextroot/etc",
                "/run/nextroot/usr",
                "/run/nextroot/usr/bin",
                "/run/nextroot/usr/lib",
            ] {
                let _ = actor.vfs.mkdirat(1, StartAnchor::Root, d, 0o755).await;
            }
            write_vfs_file(
                &actor.vfs,
                "/run/nextroot/usr/bin/init",
                b"\0asm\x01\x00\x00\x00next-init-h3",
                0o755,
            )
            .await;
            let good_kdesc = json!({
                "abi_version": 1,
                "kind": "os.wasm.uki",
                "name": "vmlinuz-os-wasm",
                "version": "3.0.0-os",
                "architecture": "wasm32",
                "wasm_path": "/vmlinuz-os-wasm",
                "sha384": live_uki,
                "initramfs": "/initramfs.img",
                "initramfs_sha384": live_initrd,
            });
            write_vfs_file(
                &actor.vfs,
                "/run/nextroot/usr/lib/os-kernel.json",
                serde_json::to_vec(&good_kdesc).unwrap().as_slice(),
                0o444,
            )
            .await;

            let guest_fds = BTreeMap::new();
            let opened_kfds = HashMap::new();
            let ctl_fd = actor
                .vfs
                .openat(1, StartAnchor::Root, "/dev/boot-ctl", abi::O_RDWR, 0)
                .await
                .unwrap();

            // 1. Run `BOOT_IOC_SOFT_REBOOT_PREPARE` without `EXEC` (even twice after aborting).
            let prep1: BootSoftRebootPrepareResp = serde_json::from_value(
                actor
                    .eval_ioctl(
                        1,
                        FdRef::Fd(ctl_fd + SYS_KFD_OFFSET),
                        BOOT_IOC_SOFT_REBOOT_PREPARE,
                        json!({"target_qualified_id": null, "use_existing_nextroot": true}),
                        &guest_fds,
                        &opened_kfds,
                    )
                    .await
                    .into_result()
                    .unwrap(),
            )
            .unwrap();
            assert!(prep1.prepared);
            assert_eq!(prep1.attempt_id, 2);

            // Simulate an aborted prepare followed by a second fresh prepare.
            actor.boot_ctl.soft_reboot_plan = None;
            let prep2: BootSoftRebootPrepareResp = serde_json::from_value(
                actor
                    .eval_ioctl(
                        1,
                        FdRef::Fd(ctl_fd + SYS_KFD_OFFSET),
                        BOOT_IOC_SOFT_REBOOT_PREPARE,
                        json!({"target_qualified_id": null, "use_existing_nextroot": true}),
                        &guest_fds,
                        &opened_kfds,
                    )
                    .await
                    .into_result()
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(prep2.attempt_id, 2);

            // Persistent `$STATE/boot-state.json`, `BOOT_IOC_STATUS`, and locked policy MUST remain
            // untouched (live `attempt_id == 1`, zero tries burned!).
            let persisted = crate::boot_ctl::load_host_boot_state(&dir).unwrap();
            assert_eq!(persisted.active_attempt.as_ref().unwrap().attempt_id, 1);
            assert_eq!(
                persisted.active_attempt.as_ref().unwrap().status,
                BootAttemptStatus::Unblessed
            );
            assert_eq!(persisted.next_attempt_id, 2);
            assert_eq!(persisted.entries["local:os-local.conf"].tries_left, 2);
            assert_eq!(persisted.entries["local:os-local.conf"].tries_done, 1);
            assert_eq!(actor.locked_boot_policy().unwrap().attempt_id, Some(1));

            let status: BootStatusResp = serde_json::from_value(
                actor
                    .eval_ioctl(
                        1,
                        FdRef::Fd(ctl_fd + SYS_KFD_OFFSET),
                        BOOT_IOC_STATUS,
                        json!(null),
                        &guest_fds,
                        &opened_kfds,
                    )
                    .await
                    .into_result()
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(status.active_attempt.as_ref().unwrap().attempt_id, 1);
            assert_eq!(status.entries["local:os-local.conf"].tries_left, 2);

            // 2. Live `BOOT_IOC_BLESS` on `attempt_id = 1` MUST succeed (NO `ESTALE`!).
            let blessed: BootBlessResp = serde_json::from_value(
                actor
                    .eval_ioctl(
                        1,
                        FdRef::Fd(ctl_fd + SYS_KFD_OFFSET),
                        BOOT_IOC_BLESS,
                        json!({"action": "good", "expected_attempt_id": 1}),
                        &guest_fds,
                        &opened_kfds,
                    )
                    .await
                    .into_result()
                    .expect(
                        "BOOT_IOC_BLESS on live attempt must succeed after PREPARE without EXEC",
                    ),
            )
            .unwrap();
            assert_eq!(blessed.attempt.attempt_id, 1);
            assert_eq!(blessed.attempt.status, BootAttemptStatus::Good);
            assert_eq!(blessed.entry.last_blessed_attempt_id, Some(1));
            assert_eq!(blessed.entry.tries_left, 2);

            let after_bless = crate::boot_ctl::load_host_boot_state(&dir).unwrap();
            assert_eq!(after_bless.active_attempt.as_ref().unwrap().attempt_id, 1);
            assert_eq!(
                after_bless.active_attempt.as_ref().unwrap().status,
                BootAttemptStatus::Good
            );
            assert_eq!(after_bless.next_attempt_id, 2);

            // 3. Committing `BOOT_IOC_SOFT_REBOOT_EXEC` now advances persistent `$STATE/boot-state.json`
            //    to `attempt_id = 2`, rejecting stale bless `1` (`ESTALE`) and accepting bless `2`.
            let exec_resp: BootSoftRebootExecResp = serde_json::from_value(
                actor
                    .eval_ioctl(
                        1,
                        FdRef::Fd(ctl_fd + SYS_KFD_OFFSET),
                        BOOT_IOC_SOFT_REBOOT_EXEC,
                        json!(null),
                        &guest_fds,
                        &opened_kfds,
                    )
                    .await
                    .into_result()
                    .expect("EXEC must commit prepared soft-reboot attempt"),
            )
            .unwrap();
            assert_eq!(exec_resp.attempt_id, 2);
            assert_eq!(actor.locked_boot_policy().unwrap().attempt_id, Some(2));

            let after_exec = crate::boot_ctl::load_host_boot_state(&dir).unwrap();
            assert_eq!(after_exec.active_attempt.as_ref().unwrap().attempt_id, 2);
            assert_eq!(after_exec.next_attempt_id, 3);
            assert_eq!(after_exec.entries["local:os-local.conf"].tries_done, 2);

            let ctl_fd2 = actor
                .vfs
                .openat(1, StartAnchor::Root, "/dev/boot-ctl", abi::O_RDWR, 0)
                .await
                .unwrap();
            assert_eq!(
                actor
                    .eval_ioctl(
                        1,
                        FdRef::Fd(ctl_fd2 + SYS_KFD_OFFSET),
                        BOOT_IOC_BLESS,
                        json!({"action": "good", "expected_attempt_id": 1}),
                        &guest_fds,
                        &opened_kfds,
                    )
                    .await
                    .into_result()
                    .unwrap_err()
                    .errno,
                Errno::ESTALE
            );
            let blessed2: BootBlessResp = serde_json::from_value(
                actor
                    .eval_ioctl(
                        1,
                        FdRef::Fd(ctl_fd2 + SYS_KFD_OFFSET),
                        BOOT_IOC_BLESS,
                        json!({"action": "good", "expected_attempt_id": 2}),
                        &guest_fds,
                        &opened_kfds,
                    )
                    .await
                    .into_result()
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(blessed2.attempt.attempt_id, 2);
            assert_eq!(blessed2.attempt.status, BootAttemptStatus::Good);
            actor.vfs.close(1, ctl_fd2).await.unwrap();
        }));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn phase5_repart_ioctl_list_grow_and_credentials_ro_tmpfs_remount() {
        let dir = unique_p5_dir("repart-and-tmpfs");
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let (mut actor, hs, ps) = build_p5_actor(&dir, "p5-repart").await;
            let rcred = Cred::root();

            // 1. Test `TmpFs` `MemFs::from_mount_options` + `MS_REMOUNT | MS_RDONLY` for
            //    `/run/credentials/demo.service/` on native!
            actor
                .vfs
                .mkdirat(1, StartAnchor::Root, "/run/credentials", 0o700)
                .await
                .unwrap();
            actor
                .vfs
                .mkdirat(1, StartAnchor::Root, "/run/credentials/demo.service", 0o700)
                .await
                .unwrap();
            let cred_mem = Rc::new(
                MemFs::from_mount_options(
                    FsId("tmpfs:creds-test".into()),
                    80,
                    &rcred,
                    Some("mode=0700,size=4m"),
                    Box::new(|| (1, 0)),
                )
                .unwrap(),
            );
            actor
                .vfs
                .mount_on_namespace(
                    &actor.vfs.system_namespace(),
                    &rcred,
                    Rc::new(MountBacking::new(cred_mem, FsType::TmpFs)),
                    None,
                    "tmpfs:creds",
                    "/run/credentials/demo.service",
                    MountFlags {
                        nosuid: true,
                        nodev: true,
                        noexec: true,
                        ..MountFlags::default()
                    },
                    mount_flags::MS_NOSUID | mount_flags::MS_NODEV | mount_flags::MS_NOEXEC,
                    None,
                )
                .await
                .unwrap();
            write_vfs_file(
                &actor.vfs,
                "/run/credentials/demo.service/api_key",
                b"secret-value",
                0o400,
            )
            .await;
            actor
                .vfs
                .mount(
                    1,
                    "tmpfs:creds",
                    "/run/credentials/demo.service",
                    Some("tmpfs"),
                    mount_flags::MS_REMOUNT
                        | mount_flags::MS_RDONLY
                        | mount_flags::MS_NOSUID
                        | mount_flags::MS_NODEV
                        | mount_flags::MS_NOEXEC,
                    None,
                )
                .await
                .expect("MS_REMOUNT | MS_RDONLY on tmpfs credentials mount must succeed");
            assert_eq!(
                read_vfs_file_as_root(&actor.vfs, "/run/credentials/demo.service/api_key")
                    .await
                    .unwrap(),
                b"secret-value"
            );
            assert_eq!(
                actor
                    .vfs
                    .openat(
                        1,
                        StartAnchor::Root,
                        "/run/credentials/demo.service/tamper",
                        abi::O_CREAT | abi::O_RDWR,
                        0o400,
                    )
                    .await
                    .unwrap_err(),
                Errno::EROFS,
                "writes to RO-remounted /run/credentials/<unit>/ must fail EROFS"
            );

            // 2. Test `COWFS_IOC_REPART_LIST` + `COWFS_IOC_REPART_GROW` on `/dev/mapper/repartvar`:
            //    Format at 2 MiB (`data_size = 2 MiB`), close mapper, expand backing + reopen at
            //    4 MiB (`data_size = 0` dynamic), then invoke `COWFS_IOC_REPART_GROW` -> `BlockStore::grow_to`!
            let mut raw_luks = vec![0u8; 3 * 1024 * 1024]; // 1 MiB header + 2 MiB payload
            let luks_opts = os_luks2::FormatOptions {
                label: "repart-var".into(),
                uuid: Some("12345678-1234-4123-8123-123456789abc".into()),
                sector_size: 512,
                kdf: os_luks2::kdf::KdfParams::Pbkdf2 {
                    hash: "sha512".into(),
                    iterations: 1_000,
                },
                digest_iterations: 1_000,
                hdr_size: Some(16_384),
                keyslots_size: Some(524_288),
                data_offset: Some(1024 * 1024),
                ..os_luks2::FormatOptions::default()
            };
            os_luks2::format_to_writer(
                &mut std::io::Cursor::new(raw_luks.as_mut_slice()),
                b"repart-pass",
                &luks_opts,
            )
            .unwrap();
            write_vfs_file(&actor.vfs, "/run/repart-var.img", &raw_luks, 0o600).await;

            let dm_reg = Arc::clone(actor.dev_fs.backend().dm_reg());
            let open_repart_dm = |vfs: &Vfs, dm_reg: &Arc<vfs::dmcrypt::DmCryptRegistry>| {
                let vfs = vfs.clone();
                let dm_reg = Arc::clone(dm_reg);
                async move {
                    let img = read_vfs_file_as_root(&vfs, "/run/repart-var.img")
                        .await
                        .unwrap();
                    let bfd = vfs
                        .openat(1, StartAnchor::Root, "/run/repart-var.img", abi::O_RDWR, 0)
                        .await
                        .unwrap();
                    let bfile = vfs.get_file(1, bfd).unwrap();
                    vfs.close(1, bfd).await.unwrap();
                    let unlocked = os_luks2::open_from_reader(
                        &mut std::io::Cursor::new(img.as_slice()),
                        b"repart-pass",
                        &os_luks2::kdf::KdfLimits::default(),
                    )
                    .unwrap();
                    dm_reg
                        .create_mapping_from_unlocked(
                            &Cred::root(),
                            bfile,
                            "repartvar".into(),
                            "/run/repart-var.img".into(),
                            unlocked,
                            false,
                        )
                        .await
                        .unwrap();
                }
            };
            open_repart_dm(&actor.vfs, &dm_reg).await;

            let guest_fds = BTreeMap::new();
            let opened_kfds = HashMap::new();
            let dm_kfd = actor
                .vfs
                .openat(
                    1,
                    StartAnchor::Root,
                    "/dev/mapper/repartvar",
                    abi::O_RDONLY,
                    0,
                )
                .await
                .unwrap();
            actor
                .eval_ioctl(
                    1,
                    FdRef::Fd(dm_kfd + SYS_KFD_OFFSET),
                    cowfs_ioctl::COWFS_IOC_MKFS,
                    json!({"role": "var", "label": "repart-var", "repart_factory_reset": true}),
                    &guest_fds,
                    &opened_kfds,
                )
                .await
                .into_result()
                .unwrap();
            actor.vfs.close(1, dm_kfd).await.unwrap();

            // Tear down mapper, extend `/run/repart-var.img` from 3 MiB -> 5 MiB (4 MiB payload),
            // reopen mapper dynamically, and grow `BlockStore` via `COWFS_IOC_REPART_GROW`!
            dm_reg.remove_mapping(&rcred, "repartvar").await.unwrap();
            let bfd = actor
                .vfs
                .openat(1, StartAnchor::Root, "/run/repart-var.img", abi::O_RDWR, 0)
                .await
                .unwrap();
            actor.vfs.ftruncate(1, bfd, 5 * 1024 * 1024).await.unwrap();
            actor.vfs.fsync(1, bfd).await.unwrap();
            actor.vfs.close(1, bfd).await.unwrap();
            open_repart_dm(&actor.vfs, &dm_reg).await;

            // RO fd is rejected with EBADF on mutating COWFS_IOC_REPART_GROW.
            let dm_ro_kfd = actor
                .vfs
                .openat(
                    1,
                    StartAnchor::Root,
                    "/dev/mapper/repartvar",
                    abi::O_RDONLY,
                    0,
                )
                .await
                .unwrap();
            assert_eq!(
                actor
                    .eval_ioctl(
                        1,
                        FdRef::Fd(dm_ro_kfd + SYS_KFD_OFFSET),
                        cowfs_ioctl::COWFS_IOC_REPART_GROW,
                        json!({"new_size_bytes": 4 * 1024 * 1024}),
                        &guest_fds,
                        &opened_kfds,
                    )
                    .await
                    .into_result()
                    .unwrap_err()
                    .errno,
                Errno::EBADF
            );
            actor.vfs.close(1, dm_ro_kfd).await.unwrap();

            let dm_kfd2 = actor
                .vfs
                .openat(
                    1,
                    StartAnchor::Root,
                    "/dev/mapper/repartvar",
                    abi::O_RDWR,
                    0,
                )
                .await
                .unwrap();
            // Shrinking below current 2 MiB fails EINVAL.
            assert_eq!(
                actor
                    .eval_ioctl(
                        1,
                        FdRef::Fd(dm_kfd2 + SYS_KFD_OFFSET),
                        cowfs_ioctl::COWFS_IOC_REPART_GROW,
                        json!({"new_size_bytes": 1024 * 1024}),
                        &guest_fds,
                        &opened_kfds,
                    )
                    .await
                    .into_result()
                    .unwrap_err()
                    .errno,
                Errno::EINVAL
            );

            // Growing 2 MiB -> 4 MiB succeeds and stamps `trusted.repart.*` xattrs!
            let grow_val = actor
                .eval_ioctl(
                    1,
                    FdRef::Fd(dm_kfd2 + SYS_KFD_OFFSET),
                    cowfs_ioctl::COWFS_IOC_REPART_GROW,
                    json!({
                        "new_size_bytes": 4 * 1024 * 1024,
                        "repart_type": "var",
                        "repart_uuid": "12345678-1234-4123-8123-123456789abc",
                        "factory_reset": true,
                    }),
                    &guest_fds,
                    &opened_kfds,
                )
                .await
                .into_result()
                .expect("COWFS_IOC_REPART_GROW on /dev/mapper/repartvar must succeed");
            let grow: RepartGrowResp = serde_json::from_value(grow_val).unwrap();
            assert_eq!(grow.old_size_bytes, 2 * 1024 * 1024);
            assert_eq!(grow.new_size_bytes, 4 * 1024 * 1024);
            assert!(grow.grew);
            assert!(grow.factory_reset);

            // Also add a logical `os-cowfs` volume on `/dev/vd0`, grow its logical repart quota,
            // and verify `COWFS_IOC_REPART_LIST` reports BOTH volumes accurately!
            let log_vid = VolumeId("repart-logical-home".into());
            CowFs::format_volume_with_role(
                &*hs,
                &*ps,
                log_vid.clone(),
                0,
                0,
                0o755,
                (actor.clock)(),
                Some("home"),
                Some("home"),
            )
            .await
            .unwrap();
            let log_dev = Rc::new(CowFsVolumeDevice::unmounted(
                log_vid.clone(),
                Rc::clone(&hs),
                Rc::clone(&ps),
                abi::contract::WriterModel::Local,
                abi::contract::Durability::TreeCommit,
                Rc::clone(&actor.clock),
            ));
            actor.vblk.attach_named("vd0", log_dev).unwrap();
            let rdev = actor.vblk.registered_rdev("vd0").unwrap();
            actor
                .dev_fs
                .mknod(&rcred, &actor.dev_fs.root(), "vd0", 0o660, &rdev)
                .await
                .unwrap();
            let vd0_kfd = actor
                .vfs
                .openat(1, StartAnchor::Root, "/dev/vd0", abi::O_RDWR, 0)
                .await
                .unwrap();
            let log_grow: RepartGrowResp = serde_json::from_value(
                actor
                    .eval_ioctl(
                        1,
                        FdRef::Fd(vd0_kfd + SYS_KFD_OFFSET),
                        cowfs_ioctl::COWFS_IOC_REPART_GROW,
                        json!({
                            "new_size_bytes": 16 * 1024 * 1024,
                            "repart_type": "home",
                            "factory_reset": false,
                        }),
                        &guest_fds,
                        &opened_kfds,
                    )
                    .await
                    .into_result()
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(log_grow.volume, "repart-logical-home");
            assert_eq!(log_grow.new_size_bytes, 16 * 1024 * 1024);
            assert!(log_grow.grew);

            let list: RepartListResp = serde_json::from_value(
                actor
                    .eval_ioctl(
                        1,
                        FdRef::Fd(dm_kfd2 + SYS_KFD_OFFSET),
                        cowfs_ioctl::COWFS_IOC_REPART_LIST,
                        json!(null),
                        &guest_fds,
                        &opened_kfds,
                    )
                    .await
                    .into_result()
                    .unwrap(),
            )
            .unwrap();
            let dm_entry = list
                .volumes
                .iter()
                .find(|v| v.volume == "dm:repartvar")
                .expect("dm:repartvar must appear in COWFS_IOC_REPART_LIST");
            assert_eq!(dm_entry.repart_type, Some(RepartPartitionType::Var));
            assert_eq!(dm_entry.size_bytes, 4 * 1024 * 1024);
            assert!(dm_entry.factory_reset);

            let home_entry = list
                .volumes
                .iter()
                .find(|v| v.volume == "repart-logical-home")
                .expect("repart-logical-home must appear in COWFS_IOC_REPART_LIST");
            assert_eq!(home_entry.repart_type, Some(RepartPartitionType::Home));
            assert_eq!(home_entry.size_bytes, 16 * 1024 * 1024);
            assert!(!home_entry.factory_reset);

            actor.vfs.close(1, vd0_kfd).await.unwrap();
            actor.vfs.close(1, dm_kfd2).await.unwrap();
            dm_reg.remove_mapping(&rcred, "repartvar").await.unwrap();
        }));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn phase6_kernel_actor_tpm_ctl_stage2_sysext_pcr14_and_guest_varlink_tls_e2e() {
        use crate::kernel_rpc::KernelClient;
        use abi::tpm_ctl::{
            PCR_EXTRA_SIDECARS, PCR_UKI, PRE_UNLOCK_PCRS, PcrBank, STAGE2_EXT_PCR, TPM_CTL_DEVICE,
            TPM_IOC_EVENT_LOG, TPM_IOC_MEASURE, TPM_IOC_READ_PCRS, TPM_IOC_SEAL, TPM_IOC_STATUS,
            TPM_IOC_UNSEAL, TPM_MEASURE_LOG_PATH, TpmEventLogEntry, TpmEventLogResp,
            TpmReadPcrsResp, TpmSealResp, TpmStatusResp, TpmUnsealResp,
        };
        use base64::Engine as _;
        use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD};
        use ml_dsa::Keypair;
        use os_cloud_iam::iam::{IamBindingRecord, ROLE_SYSROOT_READER};
        use os_cloud_iam::identity::{JWT_ALG_ML_DSA_87, ML_DSA_87_PUBLIC_KEY_LEN};
        use os_cowfs::{
            CowPackEntry, CowPackEntryKind, CowPackOptions, pack_entries_to_cowpack_vec,
        };
        use os_image::{CatalogDdiManifestV4, CatalogScope, DdiKind, PublisherPin};
        use os_varlink::authz::SaKeyEntry;
        use os_varlink::dispatch::ServiceMeta;
        use os_varlink::framing::{
            RemoteAuthEnvelope, VarlinkReply, VarlinkResponse, decode_call_frame,
        };
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};

        let dir = unique_p5_dir("p6-kernel-tpm-varlink");
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let (mut actor, _hs, _ps) = build_p5_actor(&dir, "p6-actor").await;
            // Attach real `SimTpm2Transport` via `NativeTpmCtlController::open("sim", ...)`.
            actor.tpm_ctl =
                crate::tpm_ctl::NativeTpmCtlController::open("sim", dir.clone()).unwrap();
            assert!(actor.tpm_ctl.has_tpm2());

            // 1. Measure pre-unlock PCR 11-13 and project `/run/log/systemd/tpm2-measure.log` (0444).
            let pre_input = crate::tpm_ctl::PreUnlockMeasurementInput {
                uki_sha384: "55".repeat(48),
                release_id: "rel-phase6-actor".into(),
                initramfs_sha384: "66".repeat(48),
                effective_cmdline: "root=cowfs:var os.usr=image:base".into(),
                committed_trust_sha384: Some("77".repeat(48)),
                extra_sidecars: Vec::new(),
                stage1_early_confexts: Vec::new(),
            };
            actor.tpm_ctl.measure_pre_unlock(&pre_input).unwrap();
            crate::tpm_ctl::project_tpm2_measure_log(
                &actor.vfs,
                &actor.tpm_ctl.render_event_log_ndjson(),
            )
            .await
            .unwrap();

            let guest_fds = BTreeMap::new();
            let opened_kfds = HashMap::new();

            // 2. Open `/dev/tpm-ctl` via `KernelActor::eval_ioctl` and verify STATUS + SEAL to PCR 11-13.
            let tpm_kfd = actor
                .vfs
                .openat(1, StartAnchor::Root, TPM_CTL_DEVICE, abi::O_RDWR, 0)
                .await
                .unwrap();
            let st: TpmStatusResp = serde_json::from_value(
                actor
                    .eval_ioctl(
                        1,
                        FdRef::Fd(tpm_kfd + SYS_KFD_OFFSET),
                        TPM_IOC_STATUS,
                        Value::Null,
                        &guest_fds,
                        &opened_kfds,
                    )
                    .await
                    .into_result()
                    .unwrap(),
            )
            .unwrap();
            assert!(st.has_tpm2);
            assert_eq!(st.active_bank, Some(PcrBank::Sha384));

            let pcrs_before: TpmReadPcrsResp = serde_json::from_value(
                actor
                    .eval_ioctl(
                        1,
                        FdRef::Fd(tpm_kfd + SYS_KFD_OFFSET),
                        TPM_IOC_READ_PCRS,
                        json!({ "pcrs": [11, 12, 13, 14] }),
                        &guest_fds,
                        &opened_kfds,
                    )
                    .await
                    .into_result()
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(pcrs_before.pcrs[&STAGE2_EXT_PCR], "00".repeat(48));

            let var_key = b"kernel-actor-var-luks2-key-phase6";
            let sealed: TpmSealResp = serde_json::from_value(
                actor
                    .eval_ioctl(
                        1,
                        FdRef::Fd(tpm_kfd + SYS_KFD_OFFSET),
                        TPM_IOC_SEAL,
                        json!({
                            "pcrs": [11, 12, 13],
                            "pre_unlock_only": true,
                            "purpose": "var-luks2",
                            "plaintext_b64": B64.encode(var_key)
                        }),
                        &guest_fds,
                        &opened_kfds,
                    )
                    .await
                    .into_result()
                    .unwrap(),
            )
            .unwrap();

            // 3. Stage a real dual-signed Stage 2 `sysext` under `/var/lib/extensions/` and merge
            //    it via `KernelActor::eval_ioctl` (`EXT_IOC_MERGE`) -> MUST automatically extend
            //    PCR 14 AND refresh `/run/log/systemd/tpm2-measure.log` WITHOUT altering PCR 11-13!
            let mldsa_seed = [0x44u8; os_image::ML_DSA_87_SEED_LEN];
            let slh_sk: [u8; os_image::SLH_DSA_SHA2_256S_SECRET_KEY_LEN] = os_image::unhex::<128>(
                "1635547392b1d0ef0e2d4c6b8aa9c8e70625446382a1c0dffe1d3c5b7a99b8d7f\
                 61534537291b0cfee0d2c4b6a89a8c7e60524436281a0bfdefd1c3b5a7998b7d\
                 6f51433527190afceed0c2b4a6988a7c6e504234261809fbeddfc1b3a5978970b\
                 a60f68a6b44ee491e7dded3de1eda5ac3d5a4851097cbccd8717961edffc8b",
            )
            .unwrap();
            let pin = PublisherPin {
                key_id: "p6-pub-k1".into(),
                mldsa_87_pk_b64: os_image::b64url_encode(&os_image::mldsa87_public_key_from_seed(
                    &mldsa_seed,
                )),
                slh_dsa_sha2_256s_pk_b64: os_image::b64url_encode(
                    &os_image::slh_dsa_public_key_from_secret(&slh_sk).unwrap(),
                ),
                scope: CatalogScope::Private,
                publisher: "p6-pub".into(),
                revoked: false,
            };
            for d in [
                "/etc/os-trust",
                "/usr/lib",
                "/opt",
                "/var/lib",
                "/var/lib/extensions",
            ] {
                let _ = actor.vfs.mkdirat(1, StartAnchor::Root, d, 0o755).await;
            }
            write_file_on_vfs(
                &actor.vfs,
                "/etc/os-release",
                crate::ext_ctl::UNIFIED_HOST_OS_RELEASE.as_bytes(),
                0o444,
            )
            .await
            .unwrap();
            write_file_on_vfs(
                &actor.vfs,
                "/etc/os-trust/publisher-pins.json",
                &serde_json::to_vec(&vec![pin]).unwrap(),
                0o644,
            )
            .await
            .unwrap();
            // Capture unlayered `/usr` and `/opt` bases on `actor.ext` for Stage 2 overlay merge.
            for (slot, path) in [("usr", "/usr"), ("opt", "/opt")] {
                let fd = actor
                    .vfs
                    .openat(
                        1,
                        StartAnchor::Root,
                        path,
                        abi::O_PATH | abi::O_DIRECTORY,
                        0,
                    )
                    .await
                    .unwrap();
                let file = actor.vfs.get_file(1, fd).unwrap();
                let layer = vfs::OverlayLayer {
                    fs: Rc::clone(file.fs()),
                    root: file.handle().clone(),
                    label: format!("base:{path}"),
                };
                if slot == "usr" {
                    actor.ext.base_usr = Some(layer);
                } else {
                    actor.ext.base_opt = Some(layer);
                }
                actor.vfs.close(1, fd).await.unwrap();
            }
            let etc_fd = actor
                .vfs
                .openat(
                    1,
                    StartAnchor::Root,
                    "/etc",
                    abi::O_PATH | abi::O_DIRECTORY,
                    0,
                )
                .await
                .unwrap();
            let etc_file = actor.vfs.get_file(1, etc_fd).unwrap();
            actor.ext.base_etc = Some(vfs::OverlayLayer {
                fs: Rc::clone(etc_file.fs()),
                root: etc_file.handle().clone(),
                label: "base:/etc".into(),
            });
            actor.vfs.close(1, etc_fd).await.unwrap();
            actor.ext.boot_esp_publisher_pins =
                Some(crate::ext_ctl::BootEspPublisherPinsState::Absent);

            let mk_file = |path: &str, mode: u16, data: &[u8]| CowPackEntry {
                path: path.into(),
                kind: CowPackEntryKind::File(data.to_vec()),
                mode,
                uid: 0,
                gid: 0,
                mtime: Timespec { sec: 0, nsec: 0 },
                xattrs: BTreeMap::new(),
            };
            let (sys_raw, res) = pack_entries_to_cowpack_vec(
                &[
                    mk_file(
                        "/usr/lib/extension-release.d/extension-release.p6ext",
                        0o644,
                        b"ID=os\nVERSION_ID=3\nSYSEXT_SCOPE=system\nARCHITECTURE=wasm32\n",
                    ),
                    mk_file("/usr/bin/p6-tool", 0o755, b"#!/bin/sh\necho p6\n"),
                ],
                &CowPackOptions::default(),
            )
            .unwrap();
            let man = CatalogDdiManifestV4 {
                schema_version: os_image::CATALOG_DDI_VERSION,
                publisher: "p6-pub".into(),
                scope: CatalogScope::Private,
                kind: DdiKind::Sysext,
                slug: "p6ext".into(),
                version: "1.0.0".into(),
                publisher_key_id: "p6-pub-k1".into(),
                key_epoch: 1,
                root_digest_sha384: res.root_digest.to_hex(),
                encryption_mode: None,
                oci_ref: None,
                volume_id: None,
                tenant: None,
                description: None,
                architecture: Some("wasm32".into()),
                size_bytes: Some(sys_raw.len() as u64),
                created_at: Some(now_secs()),
                release_seq: None,
            };
            let man_json = serde_json::to_vec(&man).unwrap();
            let sig_json = serde_json::to_vec(
                &os_image::sign_catalog_ddi_v4(&man_json, &mldsa_seed, &slh_sk).unwrap(),
            )
            .unwrap();
            for (p, data) in [
                ("/var/lib/extensions/p6ext_1.0.0.raw", &sys_raw),
                ("/var/lib/extensions/p6ext_1.0.0.manifest.json", &man_json),
                ("/var/lib/extensions/p6ext_1.0.0.sig.json", &sig_json),
            ] {
                write_file_on_vfs(&actor.vfs, p, data, 0o644).await.unwrap();
            }

            let ext_kfd = actor
                .vfs
                .openat(1, StartAnchor::Root, "/dev/ext-ctl", abi::O_RDWR, 0)
                .await
                .unwrap();
            actor
                .eval_ioctl(
                    1,
                    FdRef::Fd(ext_kfd + SYS_KFD_OFFSET),
                    abi::ext_ctl::EXT_IOC_MERGE,
                    json!({ "class": "sysext" }),
                    &guest_fds,
                    &opened_kfds,
                )
                .await
                .into_result()
                .expect("Stage 2 EXT_IOC_MERGE must succeed and extend PCR 14");

            // Assert PCR 14 changed, PCR 11-13 stayed identical, and `/var` secret STILL unseals!
            let pcrs_after_merge: TpmReadPcrsResp = serde_json::from_value(
                actor
                    .eval_ioctl(
                        1,
                        FdRef::Fd(tpm_kfd + SYS_KFD_OFFSET),
                        TPM_IOC_READ_PCRS,
                        json!({ "pcrs": [11, 12, 13, 14] }),
                        &guest_fds,
                        &opened_kfds,
                    )
                    .await
                    .into_result()
                    .unwrap(),
            )
            .unwrap();
            for pcr in PRE_UNLOCK_PCRS {
                assert_eq!(pcrs_after_merge.pcrs[&pcr], pcrs_before.pcrs[&pcr]);
            }
            assert_ne!(
                pcrs_after_merge.pcrs[&STAGE2_EXT_PCR], pcrs_before.pcrs[&STAGE2_EXT_PCR],
                "EXT_IOC_MERGE MUST extend PCR 14"
            );

            let log_bytes = read_vfs_file_as_root(&actor.vfs, TPM_MEASURE_LOG_PATH)
                .await
                .unwrap();
            let log_text = String::from_utf8(log_bytes).unwrap();
            let log_entries: Vec<TpmEventLogEntry> = log_text
                .lines()
                .map(|l| serde_json::from_str(l).unwrap())
                .collect();
            assert!(log_entries.iter().any(|e| {
                e.pcr == STAGE2_EXT_PCR
                    && e.event_type == "stage2-ext-merge"
                    && e.description.contains("p6ext@1.0.0")
            }));

            let unsealed: TpmUnsealResp = serde_json::from_value(
                actor
                    .eval_ioctl(
                        1,
                        FdRef::Fd(tpm_kfd + SYS_KFD_OFFSET),
                        TPM_IOC_UNSEAL,
                        json!({
                            "blob_b64": sealed.blob_b64,
                            "pcrs": [11, 12, 13],
                            "purpose": "var-luks2"
                        }),
                        &guest_fds,
                        &opened_kfds,
                    )
                    .await
                    .into_result()
                    .expect(
                        "/var secret sealed to PCR 11-13 must still unseal after EXT_IOC_MERGE",
                    ),
            )
            .unwrap();
            assert_eq!(B64.decode(&unsealed.plaintext_b64).unwrap(), var_key);

            // EXT_IOC_UNMERGE MUST ALSO extend PCR 14 and refresh `/run/log/systemd/tpm2-measure.log`!
            actor
                .eval_ioctl(
                    1,
                    FdRef::Fd(ext_kfd + SYS_KFD_OFFSET),
                    abi::ext_ctl::EXT_IOC_UNMERGE,
                    json!({ "class": "sysext" }),
                    &guest_fds,
                    &opened_kfds,
                )
                .await
                .into_result()
                .expect("EXT_IOC_UNMERGE must succeed and extend PCR 14");
            let pcrs_after_unmerge: TpmReadPcrsResp = serde_json::from_value(
                actor
                    .eval_ioctl(
                        1,
                        FdRef::Fd(tpm_kfd + SYS_KFD_OFFSET),
                        TPM_IOC_READ_PCRS,
                        json!({ "pcrs": [14] }),
                        &guest_fds,
                        &opened_kfds,
                    )
                    .await
                    .into_result()
                    .unwrap(),
            )
            .unwrap();
            assert_ne!(
                pcrs_after_unmerge.pcrs[&STAGE2_EXT_PCR],
                pcrs_after_merge.pcrs[&STAGE2_EXT_PCR]
            );

            // TPM_IOC_MEASURE MUST refresh `/run/log/systemd/tpm2-measure.log`!
            actor
                .eval_ioctl(
                    1,
                    FdRef::Fd(tpm_kfd + SYS_KFD_OFFSET),
                    TPM_IOC_MEASURE,
                    json!({
                        "pcr": 15,
                        "event_type": "kernel-test",
                        "description": "refreshed-by-ioctl",
                        "data_b64": B64.encode(b"ok")
                    }),
                    &guest_fds,
                    &opened_kfds,
                )
                .await
                .into_result()
                .unwrap();
            let ev_resp: TpmEventLogResp = serde_json::from_value(
                actor
                    .eval_ioctl(
                        1,
                        FdRef::Fd(tpm_kfd + SYS_KFD_OFFSET),
                        TPM_IOC_EVENT_LOG,
                        json!({}),
                        &guest_fds,
                        &opened_kfds,
                    )
                    .await
                    .into_result()
                    .unwrap(),
            )
            .unwrap();
            let refreshed = String::from_utf8(
                read_vfs_file_as_root(&actor.vfs, TPM_MEASURE_LOG_PATH)
                    .await
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(refreshed, ev_resp.to_ndjson().unwrap());
            assert!(refreshed.contains("refreshed-by-ioctl"));
            assert!(refreshed.contains("stage2-ext-unmerge"));
            assert!(ev_resp.events.iter().any(|e| e.pcr == PCR_UKI));
            assert!(ev_resp.events.iter().any(|e| e.pcr == PCR_EXTRA_SIDECARS));

            actor.vfs.close(1, ext_kfd).await.unwrap();
            actor.vfs.close(1, tpm_kfd).await.unwrap();

            // 4. Live `VarlinkBridgeTarget::GuestKernel` forwarding over Wave F `os_strict` TLS 1.3
            //    into a guest `/run/systemd/io.systemd.Boot` AF_UNIX socket inside `KernelActor`!
            actor
                .vfs
                .mkdirat(1, StartAnchor::Root, "/run/systemd", 0o755)
                .await
                .unwrap();
            let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
            let kernel_client = KernelClient {
                tx,
                wake: Arc::clone(&actor.wake),
                ptys: Arc::clone(&actor.ptys),
                futexes: Arc::clone(&actor.concurrency.futexes),
            };
            let actor_task = tokio::task::spawn_local(async move {
                actor.run_loop(rx).await;
            });

            // Bind and listen on guest `/run/systemd/io.systemd.Boot` inside `KernelActor`.
            let srv_sock = kernel_client
                .call_async(|reply| KernelCmd::SockCreate {
                    pid: 1,
                    sock_type: abi::socket::SOCK_STREAM,
                    nonblock: true,
                    reply,
                })
                .await
                .unwrap();
            kernel_client
                .call_async(|reply| KernelCmd::SockBind {
                    pid: 1,
                    sock_id: srv_sock,
                    path: "/run/systemd/io.systemd.Boot".into(),
                    reply,
                })
                .await
                .unwrap();
            kernel_client
                .call_async(|reply| KernelCmd::SockListen {
                    pid: 1,
                    sock_id: srv_sock,
                    backlog: 8,
                    reply,
                })
                .await
                .unwrap();

            let guest_daemon_kc = kernel_client.clone();
            let guest_daemon = tokio::task::spawn_local(async move {
                let mut boot_svc = os_varlink::VarlinkService::new(ServiceMeta::default());
                boot_svc
                    .register_builtin_interface("io.systemd.Boot")
                    .unwrap();
                let root = abi::socket::PeerCred {
                    pid: 1,
                    uid: 0,
                    gid: 0,
                };
                // Handle 2 calls on `/run/systemd/io.systemd.Boot`:
                // 1) `io.systemd.Boot.GetStatus`
                // 2) `org.varlink.service.GetInterfaceDescription({ "interface": "io.systemd.Boot" })`
                for expected_method in [
                    "io.systemd.Boot.GetStatus",
                    "org.varlink.service.GetInterfaceDescription",
                ] {
                    let conn_sock = loop {
                        if let Some((sid, _cred)) = guest_daemon_kc
                            .call_async(|reply| KernelCmd::SockAccept {
                                pid: 1,
                                sock_id: srv_sock,
                                nonblock_new: true,
                                reply,
                            })
                            .await
                            .unwrap()
                        {
                            break sid;
                        }
                        tokio::time::sleep(Duration::from_millis(2)).await;
                    };
                    let mut buf = Vec::new();
                    loop {
                        match guest_daemon_kc
                            .call_async(|reply| KernelCmd::SockRecvMsg {
                                pid: 1,
                                sock_id: conn_sock,
                                max_bytes: 4096,
                                max_fds: 0,
                                flags: 0,
                                reply,
                            })
                            .await
                        {
                            Ok(r) if !r.data.is_empty() => {
                                buf.extend_from_slice(&r.data);
                                if buf.contains(&0) {
                                    break;
                                }
                            }
                            Err(Errno::EAGAIN) => {
                                tokio::time::sleep(Duration::from_millis(2)).await
                            }
                            Ok(_) => panic!("unexpected EOF on guest sock recv"),
                            Err(e) => panic!("unexpected guest sock recv err: {e:?}"),
                        }
                    }
                    let call = decode_call_frame(&buf).unwrap();
                    assert_eq!(call.method, expected_method);
                    assert!(call.parameters.get("_auth").is_none());
                    let resp: VarlinkResponse = if expected_method == "io.systemd.Boot.GetStatus" {
                        VarlinkResponse::Reply(VarlinkReply::ok(json!({
                            "active_entry": "guest-kernel-varlinkd",
                            "soft_reboot_count": 0
                        })))
                    } else {
                        boot_svc.dispatch_local(root, &call, |_| None).into()
                    };
                    let reply_wire = resp.encode_frame().unwrap();
                    guest_daemon_kc
                        .call_async(|reply| KernelCmd::SockSendMsg {
                            pid: 1,
                            sock_id: conn_sock,
                            data: reply_wire,
                            fds: Vec::new(),
                            addr: None,
                            flags: 0,
                            reply,
                        })
                        .await
                        .unwrap();
                    let _ = guest_daemon_kc
                        .call_async(|reply| KernelCmd::SockClose {
                            pid: 1,
                            sock_id: conn_sock,
                            reply,
                        })
                        .await;
                }
                let _ = guest_daemon_kc
                    .call_async(|reply| KernelCmd::SockClose {
                        pid: 1,
                        sock_id: srv_sock,
                        reply,
                    })
                    .await;
            });

            // Spin up real `NativeVarlinkTlsServer` forwarding into `VarlinkBridgeTarget::GuestKernel`.
            let now = 1_760_000_000u64;
            let aud = "varlink.guest-kernel.test";
            let seed = [0x61u8; 32];
            let sk = ml_dsa::SigningKey::<ml_dsa::MlDsa87>::from_seed(&ml_dsa::Seed::from(seed));
            let pk = sk.verifying_key().encode();
            assert_eq!(pk.len(), ML_DSA_87_PUBLIC_KEY_LEN);
            let sa_entry = SaKeyEntry {
                kid: "kid-guest-ro".into(),
                sa_id: "sa:acme:ro".into(),
                sa_email: "ro@acme.sa.os".into(),
                principal: "serviceAccount:acme:ro".into(),
                org_id: "org:acme".into(),
                ml_dsa_87_pub_b64: URL_SAFE_NO_PAD.encode(pk.as_slice()),
                extra_principals: Vec::new(),
                revoked: false,
                expires_at: None,
                sa_disabled: false,
            };
            let hdr_b64 = URL_SAFE_NO_PAD.encode(
                serde_json::to_vec(&json!({
                    "alg": JWT_ALG_ML_DSA_87,
                    "typ": "JWT",
                    "kid": "kid-guest-ro"
                }))
                .unwrap(),
            );
            let pay_b64 = URL_SAFE_NO_PAD.encode(
                serde_json::to_vec(&json!({
                    "iss": "ro@acme.sa.os",
                    "sub": "ro@acme.sa.os",
                    "aud": aud,
                    "org_id": "org:acme",
                    "iat": now - 5,
                    "nbf": now - 5,
                    "exp": now + 300
                }))
                .unwrap(),
            );
            let signing_input = format!("{hdr_b64}.{pay_b64}");
            let sig = sk
                .expanded_key()
                .sign_deterministic(signing_input.as_bytes(), b"")
                .unwrap()
                .encode();
            let jwt = format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig.as_slice()));

            let mut sa_keys = BTreeMap::new();
            sa_keys.insert(sa_entry.kid.clone(), sa_entry.clone());
            let iam = crate::varlink_bridge::VarlinkIamConfig {
                expected_audience: aud.into(),
                expected_issuer: None,
                resource_id: "org:acme".into(),
                host_org_id: "org:acme".into(),
                host_id: Some("guest-node".into()),
                resource_kind: None,
                policy_epoch: 1,
                sa_keys,
                bindings: vec![IamBindingRecord {
                    id: "b-ro".into(),
                    org_id: "org:acme".into(),
                    resource_id: "org:acme".into(),
                    role: ROLE_SYSROOT_READER.into(),
                    principal: sa_entry.principal.clone(),
                    condition: None,
                    synthetic: false,
                    created_by: 1,
                    created_at: 1_700_000_000,
                }],
                deny_policies: Vec::new(),
                custom_roles: Vec::new(),
                tag_bindings: Vec::new(),
            };
            let bundle = crate::tls::test_certs::loopback_ml_dsa_87_bundle();
            let mut srv_cfg = crate::varlink_bridge::NativeVarlinkTlsServerConfig::os_strict(
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                bundle.leaf_chain.clone(),
                bundle.clone_key(),
                iam,
                crate::varlink_bridge::VarlinkBridgeTarget::GuestKernel {
                    kernel: kernel_client.clone(),
                    service_meta: ServiceMeta::default(),
                },
            )
            .unwrap();
            srv_cfg.now_sec_override = Some(Arc::new(move || now));
            let v_srv = crate::varlink_bridge::NativeVarlinkTlsServer::start(srv_cfg)
                .await
                .unwrap();

            let v_client = crate::varlink_bridge::NativeVarlinkTlsClient::from_ca_pem(
                v_srv.local_addr(),
                "localhost",
                &bundle.ca_cert_pem,
            )
            .unwrap();
            let guest_auth = RemoteAuthEnvelope {
                bearer_jwt: jwt,
                org_id: Some("org:acme".into()),
                target_host: Some("guest-node".into()),
            };
            let reply = v_client
                .call("io.systemd.Boot.GetStatus", json!({}), guest_auth.clone())
                .await
                .unwrap()
                .into_result()
                .unwrap();
            assert_eq!(reply.parameters["active_entry"], "guest-kernel-varlinkd");

            // H3: GuestKernel `org.varlink.service.GetInfo` lists all 8 `io.systemd.*` interfaces,
            // `GetInterfaceDescription({ "interface": "io.systemd.Boot" })` routes directly to
            // guest `/run/systemd/io.systemd.Boot`, and unknown interfaces return InterfaceNotFound!
            let info_reply = v_client
                .call("org.varlink.service.GetInfo", json!({}), guest_auth.clone())
                .await
                .unwrap()
                .into_result()
                .unwrap();
            let guest_ifaces: Vec<&str> = info_reply.parameters["interfaces"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap())
                .collect();
            for &expected in os_varlink::ALL_SYSTEMD_INTERFACES {
                assert!(guest_ifaces.contains(&expected));
            }

            let boot_idl = v_client
                .call(
                    "org.varlink.service.GetInterfaceDescription",
                    json!({ "interface": "io.systemd.Boot" }),
                    guest_auth.clone(),
                )
                .await
                .unwrap()
                .into_result()
                .unwrap();
            assert!(
                boot_idl.parameters["description"]
                    .as_str()
                    .unwrap()
                    .contains("interface io.systemd.Boot")
            );

            let unknown_iface = v_client
                .call(
                    "org.varlink.service.GetInterfaceDescription",
                    json!({ "interface": "com.evil.Unknown" }),
                    guest_auth,
                )
                .await
                .unwrap()
                .into_result()
                .unwrap_err();
            assert_eq!(unknown_iface.error, os_varlink::ERR_INTERFACE_NOT_FOUND);

            guest_daemon.await.unwrap();
            v_srv.shutdown().await;
            let _ = kernel_client
                .call_async(|reply| KernelCmd::Shutdown { reply })
                .await;
            actor_task.await.unwrap();
        }));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn native_gui_phase1_all_14_ioctls_and_host_bridge() {
        let dir = unique_p5_dir("gui-phase1-14-ioctls");
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        local.block_on(&rt, async {
            let (gui_tx, mut gui_rx) = mpsc::unbounded_channel();
            let (mut actor, _hs, _ps) =
                build_p5_actor_with_gui(&dir, "gui-p1-14", Some(gui_tx)).await;

            // Register PID 2 (pre-existing shell nominee), PID 3 (compositor exec'd after shell),
            // and PID 4 (client spawned after compositor) so `alive_at_exec` security invariant holds!
            let spawn_root = |actor: &KernelActor, name: &str| {
                let mut spec = SpawnSpec::new(
                    name,
                    LocalCred::local_only(Identity::root(), 0o022),
                    HOST_LABEL,
                );
                spec.ppid = Some(1);
                actor
                    .proc_table
                    .borrow_mut()
                    .spawn(spec, now_secs())
                    .unwrap()
                    .pid
            };
            let shell_pid = spawn_root(&actor, "desktop-shell");
            let comp_pid = spawn_root(&actor, "compositor");
            let client_pid = spawn_root(&actor, "terminal");
            assert_eq!((shell_pid, comp_pid, client_pid), (2, 3, 4));
            actor.vfs.fork_process(1, shell_pid, 0).unwrap();
            actor.vfs.fork_process(1, comp_pid, 0).unwrap();
            actor.vfs.fork_process(1, client_pid, 0).unwrap();
            actor.verified_gui_images.insert(client_pid, "terminal");

            // Seed `/dev/display` and `/dev/input` character nodes (matching `boot_stage1`).
            {
                let mut root_cred = Cred::root();
                root_cred.umask = 0;
                let dev_root = actor.dev_fs.root();
                actor
                    .dev_fs
                    .mknod(&root_cred, &dev_root, "display", 0o600, "gui:display")
                    .await
                    .unwrap();
                actor
                    .dev_fs
                    .mknod(&root_cred, &dev_root, "input", 0o600, "gui:input")
                    .await
                    .unwrap();
            }

            // Opening `/dev/display` without an explicit ServiceGrant device grant MUST fail EPERM.
            actor.gui_caller.set(Some(comp_pid));
            assert_eq!(
                actor
                    .vfs
                    .openat(
                        comp_pid,
                        StartAnchor::Root,
                        "/dev/display",
                        abi::O_WRONLY,
                        0
                    )
                    .await
                    .unwrap_err(),
                Errno::EPERM
            );
            actor
                .gui_reg
                .grant(comp_pid, &["display".into(), "input".into()]);

            // Claim `/dev/display` (O_WRONLY) and `/dev/input` (O_RDONLY) as `comp_pid`.
            let disp_kfd = actor
                .vfs
                .openat(
                    comp_pid,
                    StartAnchor::Root,
                    "/dev/display",
                    abi::O_WRONLY,
                    0,
                )
                .await
                .unwrap();
            let input_kfd = actor
                .vfs
                .openat(comp_pid, StartAnchor::Root, "/dev/input", abi::O_RDONLY, 0)
                .await
                .unwrap();
            actor.gui_caller.set(None);

            // 1. INFO
            let empty_fds = BTreeMap::new();
            let info = actor
                .eval_gui_ioctl(
                    comp_pid,
                    disp_kfd,
                    gui_ioctl::INFO,
                    json!({ "versions": [1], "required": [] }),
                    &empty_fds,
                )
                .await
                .into_result()
                .unwrap();
            assert_eq!(info["version"], 1);

            // 2. WATCH_SHELL & 3. TAKE_SHELL (pre-existing shell_pid=2 succeeds; post-exec client_pid=4 fails)
            let watched_late = actor
                .eval_gui_ioctl(
                    comp_pid,
                    disp_kfd,
                    gui_ioctl::WATCH_SHELL,
                    json!(client_pid),
                    &empty_fds,
                )
                .await
                .into_result()
                .unwrap();
            assert_eq!(watched_late, json!(false));
            let watched = actor
                .eval_gui_ioctl(
                    comp_pid,
                    disp_kfd,
                    gui_ioctl::WATCH_SHELL,
                    json!(shell_pid),
                    &empty_fds,
                )
                .await
                .into_result()
                .unwrap();
            assert_eq!(watched, json!(true));
            let taken = actor
                .eval_gui_ioctl(
                    comp_pid,
                    disp_kfd,
                    gui_ioctl::TAKE_SHELL,
                    json!(shell_pid),
                    &empty_fds,
                )
                .await
                .into_result()
                .unwrap();
            assert_eq!(taken, json!(true));
            let taken_again = actor
                .eval_gui_ioctl(
                    comp_pid,
                    disp_kfd,
                    gui_ioctl::TAKE_SHELL,
                    json!(shell_pid),
                    &empty_fds,
                )
                .await
                .into_result()
                .unwrap();
            assert_eq!(taken_again, json!(false));

            // Create `/run/gui/seat0.sock` listener (`comp_pid`) and connect `client_pid` + an unrelated socket.
            actor
                .vfs
                .mkdirat(comp_pid, StartAnchor::Root, "/run/gui", 0o755)
                .await
                .unwrap();
            let cred_comp = actor.peer_cred_for(comp_pid).unwrap();
            let cred_client = actor.peer_cred_for(client_pid).unwrap();
            let listener = actor
                .socks
                .create(comp_pid, SockType::Stream, cred_comp)
                .unwrap();
            let sock_node = actor
                .vfs
                .mksockat(comp_pid, StartAnchor::Root, os_gui_proto::SOCKET, 0o666)
                .await
                .unwrap();
            let key = SocketInodeKey {
                fs_id: sock_node.handle.fs.clone(),
                node: sock_node.handle.node,
            };
            actor
                .socks
                .bind(
                    comp_pid,
                    listener,
                    key.clone(),
                    os_gui_proto::SOCKET.to_string(),
                )
                .unwrap();
            actor
                .socks
                .listen(comp_pid, listener, 8, cred_comp)
                .unwrap();

            let client_sock = actor
                .socks
                .create(client_pid, SockType::Stream, cred_client)
                .unwrap();
            actor
                .socks
                .connect(
                    client_pid,
                    client_sock,
                    &key,
                    os_gui_proto::SOCKET.to_string(),
                    cred_client,
                )
                .unwrap();
            let accepted = actor.socks.accept(comp_pid, listener, cred_comp).unwrap();
            let accepted_sock = accepted.sock_id;

            let rogue_pair = actor
                .socks
                .socketpair(comp_pid, SockType::Stream, cred_comp)
                .unwrap();
            let rogue_a = rogue_pair.sock_a;

            let mut comp_fds = BTreeMap::new();
            comp_fds.insert(
                10,
                GuestFdKind::UnixSock {
                    sock_id: u64::from(accepted_sock),
                    sock_type: abi::socket::SOCK_STREAM,
                    nonblock: false,
                },
            );
            comp_fds.insert(
                11,
                GuestFdKind::UnixSock {
                    sock_id: u64::from(rogue_a),
                    sock_type: abi::socket::SOCK_STREAM,
                    nonblock: false,
                },
            );

            // 4. PEER_ROLES — seat socket grants builtin_app="terminal"; non-seat socket rejected EACCES.
            let roles: os_gui_proto::PeerGrants = serde_json::from_value(
                actor
                    .eval_gui_ioctl(
                        comp_pid,
                        disp_kfd,
                        gui_ioctl::PEER_ROLES,
                        json!(10u32),
                        &comp_fds,
                    )
                    .await
                    .into_result()
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(roles.builtin_app.as_deref(), Some("terminal"));
            assert_eq!(
                actor
                    .eval_gui_ioctl(
                        comp_pid,
                        disp_kfd,
                        gui_ioctl::PEER_ROLES,
                        json!(11u32),
                        &comp_fds,
                    )
                    .await
                    .into_result()
                    .unwrap_err()
                    .errno,
                Errno::EACCES
            );

            // 5. BIND_SURFACE — bind surface 100 (Document) and surface 200 (Pixel) to `client_pid`.
            actor
                .eval_gui_ioctl(
                    comp_pid,
                    disp_kfd,
                    gui_ioctl::BIND_SURFACE,
                    json!(os_gui_proto::BindSurface {
                        surface_id: 100,
                        socket_fd: 10,
                    }),
                    &comp_fds,
                )
                .await
                .into_result()
                .unwrap();
            actor
                .eval_gui_ioctl(
                    comp_pid,
                    disp_kfd,
                    gui_ioctl::BIND_SURFACE,
                    json!(os_gui_proto::BindSurface {
                        surface_id: 200,
                        socket_fd: 10,
                    }),
                    &comp_fds,
                )
                .await
                .into_result()
                .unwrap();
            assert_eq!(
                actor
                    .eval_gui_ioctl(
                        comp_pid,
                        disp_kfd,
                        gui_ioctl::BIND_SURFACE,
                        json!(os_gui_proto::BindSurface {
                            surface_id: 201,
                            socket_fd: 11,
                        }),
                        &comp_fds,
                    )
                    .await
                    .into_result()
                    .unwrap_err()
                    .errno,
                Errno::EACCES
            );

            // 6. CHECK_BUNDLE & 7. READ_BUNDLE — accept local TmpFs O_RDONLY, reject O_RDWR and ShareFs.
            let raw_bundle = serde_json::to_vec(&os_gui_proto::DocumentBundle {
                html: "<p>ok</p>".into(),
                css: "p{}".into(),
                js: "console.log(1)".into(),
            })
            .unwrap();
            write_vfs_file(&actor.vfs, "/bundle.json", &raw_bundle, 0o644).await;
            let bundle_ro = actor
                .vfs
                .openat(
                    comp_pid,
                    StartAnchor::Root,
                    "/bundle.json",
                    abi::O_RDONLY,
                    0,
                )
                .await
                .unwrap();
            let bundle_rw = actor
                .vfs
                .openat(comp_pid, StartAnchor::Root, "/bundle.json", abi::O_RDWR, 0)
                .await
                .unwrap();

            // Mount a non-local ShareFs directory and open a bundle there.
            actor
                .vfs
                .mkdirat(comp_pid, StartAnchor::Root, "/remote", 0o755)
                .await
                .unwrap();
            let remote_mem = Rc::new(MemFs::new(
                FsId("sharefs:gui-p1".into()),
                99,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            actor
                .vfs
                .mount_on_namespace(
                    &actor.vfs.system_namespace(),
                    &Cred::root(),
                    Rc::new(MountBacking::new(remote_mem, FsType::ShareFs)),
                    None,
                    "sharefs",
                    "/remote",
                    MountFlags::default(),
                    0,
                    None,
                )
                .await
                .unwrap();
            write_vfs_file(&actor.vfs, "/remote/evil.json", &raw_bundle, 0o644).await;
            let remote_ro = actor
                .vfs
                .openat(
                    comp_pid,
                    StartAnchor::Root,
                    "/remote/evil.json",
                    abi::O_RDONLY,
                    0,
                )
                .await
                .unwrap();

            let insert_kfd = |map: &mut BTreeMap<u32, GuestFdKind>, gfd: u32, kfd: u32| {
                map.insert(
                    gfd,
                    GuestFdKind::Kfd {
                        kfd,
                        is_dir: false,
                        path_only: false,
                        readable: true,
                        writable: false,
                        append: false,
                        nonblock: false,
                        device: None,
                    },
                );
            };
            insert_kfd(&mut comp_fds, 20, bundle_ro);
            insert_kfd(&mut comp_fds, 21, bundle_rw);
            insert_kfd(&mut comp_fds, 22, remote_ro);

            let bundle_len = actor
                .eval_gui_ioctl(
                    comp_pid,
                    disp_kfd,
                    gui_ioctl::CHECK_BUNDLE,
                    json!(20u32),
                    &comp_fds,
                )
                .await
                .into_result()
                .unwrap();
            assert_eq!(bundle_len, json!(raw_bundle.len() as u64));
            let chunk: abi::Bytes = serde_json::from_value(
                actor
                    .eval_gui_ioctl(
                        comp_pid,
                        disp_kfd,
                        gui_ioctl::READ_BUNDLE,
                        json!([20u32, 0u64]),
                        &comp_fds,
                    )
                    .await
                    .into_result()
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(chunk.0, raw_bundle);
            assert_eq!(
                actor
                    .eval_gui_ioctl(
                        comp_pid,
                        disp_kfd,
                        gui_ioctl::CHECK_BUNDLE,
                        json!(21u32),
                        &comp_fds,
                    )
                    .await
                    .into_result()
                    .unwrap_err()
                    .errno,
                Errno::EACCES
            );
            assert_eq!(
                actor
                    .eval_gui_ioctl(
                        comp_pid,
                        disp_kfd,
                        gui_ioctl::CHECK_BUNDLE,
                        json!(22u32),
                        &comp_fds,
                    )
                    .await
                    .into_result()
                    .unwrap_err()
                    .errno,
                Errno::EACCES
            );

            // 8. DISPLAY_CMD — map Document surface 100 and Pixel surface 200; verify NativeGuiEvent forwarding.
            let verified_doc = os_gui_proto::verify_document(
                &os_gui_proto::DocumentSource {
                    bundle_path: "/bundle.json".into(),
                    expected_sha384: os_gui_proto::sha384_hex(&raw_bundle),
                },
                &raw_bundle,
            )
            .unwrap();
            let rect = os_gui_proto::Rect {
                x: 10,
                y: 20,
                width: 400,
                height: 300,
            };
            actor
                .eval_gui_ioctl(
                    comp_pid,
                    disp_kfd,
                    gui_ioctl::DISPLAY_CMD,
                    json!(os_gui_proto::DisplayCmd::Map {
                        surface_id: 100,
                        owner_pid: client_pid,
                        role: os_gui_proto::SurfaceRole::Window,
                        rect,
                        document: Some(verified_doc),
                        app_id: Some("terminal".into()),
                        generation: 1,
                    }),
                    &comp_fds,
                )
                .await
                .into_result()
                .unwrap();
            actor
                .eval_gui_ioctl(
                    comp_pid,
                    disp_kfd,
                    gui_ioctl::DISPLAY_CMD,
                    json!(os_gui_proto::DisplayCmd::Map {
                        surface_id: 200,
                        owner_pid: client_pid,
                        role: os_gui_proto::SurfaceRole::Window,
                        rect,
                        document: None,
                        app_id: None,
                        generation: 1,
                    }),
                    &comp_fds,
                )
                .await
                .into_result()
                .unwrap();
            assert!(matches!(
                gui_rx.try_recv().unwrap(),
                crate::gui_host::NativeGuiEvent::Display(os_gui_proto::DisplayCmd::Map {
                    surface_id: 100,
                    ..
                })
            ));
            assert!(matches!(
                gui_rx.try_recv().unwrap(),
                crate::gui_host::NativeGuiEvent::Display(os_gui_proto::DisplayCmd::Map {
                    surface_id: 200,
                    ..
                })
            ));

            // 9. SIMULATE_LOSS — reject Document surface 100 (EINVAL), accept Pixel surface 200.
            assert_eq!(
                actor
                    .eval_gui_ioctl(
                        comp_pid,
                        disp_kfd,
                        gui_ioctl::SIMULATE_LOSS,
                        json!(100u64),
                        &comp_fds,
                    )
                    .await
                    .into_result()
                    .unwrap_err()
                    .errno,
                Errno::EINVAL
            );
            actor
                .eval_gui_ioctl(
                    comp_pid,
                    disp_kfd,
                    gui_ioctl::SIMULATE_LOSS,
                    json!(200u64),
                    &comp_fds,
                )
                .await
                .into_result()
                .unwrap();

            // 10. POLL & 11. NEXT_EVENT — read simulated loss from `/dev/input`.
            assert_eq!(
                actor
                    .eval_gui_ioctl(comp_pid, input_kfd, gui_ioctl::POLL, Value::Null, &comp_fds)
                    .await
                    .into_result()
                    .unwrap(),
                json!(1)
            );
            let ev: os_gui_proto::SeatEvent = serde_json::from_value(
                actor
                    .eval_gui_ioctl(
                        comp_pid,
                        input_kfd,
                        gui_ioctl::NEXT_EVENT,
                        Value::Null,
                        &comp_fds,
                    )
                    .await
                    .into_result()
                    .unwrap(),
            )
            .unwrap();
            assert!(matches!(
                ev,
                os_gui_proto::SeatEvent::Display(os_gui_proto::DisplayEvent::SurfaceDeviceLost {
                    surface_id: 200,
                    generation: 1,
                    ..
                })
            ));

            // 12. PIN_FD & 13. UNPIN_SURFACE + KernelCmd::GuiReadPinnedAsset + auto-unpin on Unmap.
            write_vfs_file(&actor.vfs, "/asset.txt", b"0123456789abcdef", 0o644).await;
            let asset_kfd = actor
                .vfs
                .openat(comp_pid, StartAnchor::Root, "/asset.txt", abi::O_RDONLY, 0)
                .await
                .unwrap();
            insert_kfd(&mut comp_fds, 23, asset_kfd);
            let pin_resp = actor
                .eval_gui_ioctl(
                    comp_pid,
                    disp_kfd,
                    gui_ioctl::PIN_FD,
                    json!([100u64, 23u32, 1024u64]),
                    &comp_fds,
                )
                .await
                .into_result()
                .unwrap();
            let pin_id = pin_resp["pin_id"].as_u64().unwrap();
            assert_eq!(pin_resp["size"].as_u64().unwrap(), 16);

            let (tx_r, rx_r) = tokio::sync::oneshot::channel();
            actor
                .handle_cmd(KernelCmd::GuiReadPinnedAsset {
                    pin_id,
                    surface_id: 100,
                    offset: 4,
                    length: 6,
                    reply: tx_r,
                })
                .await;
            assert_eq!(rx_r.await.unwrap().unwrap(), b"456789");

            let (tx_bad, rx_bad) = tokio::sync::oneshot::channel();
            actor
                .handle_cmd(KernelCmd::GuiReadPinnedAsset {
                    pin_id,
                    surface_id: 200,
                    offset: 0,
                    length: 4,
                    reply: tx_bad,
                })
                .await;
            assert_eq!(rx_bad.await.unwrap().unwrap_err(), Errno::EACCES);

            actor
                .eval_gui_ioctl(
                    comp_pid,
                    disp_kfd,
                    gui_ioctl::UNPIN_SURFACE,
                    json!({ "pin_id": pin_id }),
                    &comp_fds,
                )
                .await
                .into_result()
                .unwrap();
            let (tx_gone, rx_gone) = tokio::sync::oneshot::channel();
            actor
                .handle_cmd(KernelCmd::GuiReadPinnedAsset {
                    pin_id,
                    surface_id: 100,
                    offset: 0,
                    length: 4,
                    reply: tx_gone,
                })
                .await;
            assert_eq!(rx_gone.await.unwrap().unwrap_err(), Errno::ENOENT);

            // Re-pin on surface 100 and verify DisplayCmd::Unmap automatically clears it.
            let pin2 = actor
                .eval_gui_ioctl(
                    comp_pid,
                    disp_kfd,
                    gui_ioctl::PIN_FD,
                    json!([100u64, 23u32, 1024u64]),
                    &comp_fds,
                )
                .await
                .into_result()
                .unwrap()["pin_id"]
                .as_u64()
                .unwrap();

            // 14. ARM_PICK — arm asset_kfd for surface 100, reject rogue socket with ECANCELED, deliver to bound peer!
            actor
                .eval_gui_ioctl(
                    comp_pid,
                    disp_kfd,
                    gui_ioctl::ARM_PICK,
                    json!([100u64, 77u64, 23u32]),
                    &comp_fds,
                )
                .await
                .into_result()
                .unwrap();
            let pick_rfd = RightsFd::Kfd {
                kfd: asset_kfd,
                is_dir: false,
                path_only: false,
                readable: true,
                writable: false,
                append: false,
                nonblock: false,
                device: None,
            };
            let (tx_rogue, rx_rogue) = tokio::sync::oneshot::channel();
            actor
                .handle_cmd(KernelCmd::SockSendMsg {
                    pid: comp_pid,
                    sock_id: u64::from(rogue_a),
                    data: b"x".to_vec(),
                    fds: vec![pick_rfd.clone()],
                    addr: None,
                    flags: 0,
                    reply: tx_rogue,
                })
                .await;
            assert_eq!(rx_rogue.await.unwrap().unwrap_err(), Errno::ECANCELED);

            let (tx_ok_pick, rx_ok_pick) = tokio::sync::oneshot::channel();
            actor
                .handle_cmd(KernelCmd::SockSendMsg {
                    pid: comp_pid,
                    sock_id: u64::from(accepted_sock),
                    data: b"picked".to_vec(),
                    fds: vec![pick_rfd],
                    addr: None,
                    flags: 0,
                    reply: tx_ok_pick,
                })
                .await;
            assert_eq!(rx_ok_pick.await.unwrap().unwrap(), 6);
            let (tx_recv, rx_recv) = tokio::sync::oneshot::channel();
            actor
                .handle_cmd(KernelCmd::SockRecvMsg {
                    pid: client_pid,
                    sock_id: u64::from(client_sock),
                    max_bytes: 32,
                    max_fds: 4,
                    flags: 0,
                    reply: tx_recv,
                })
                .await;
            let recvd = rx_recv.await.unwrap().unwrap();
            assert_eq!(recvd.data, b"picked");
            assert_eq!(recvd.fds.len(), 1);

            // KernelCmd::GuiSurfaceBinding, GuiInjectDisplay, GuiInjectInput, GuiPixelOp
            let (tx_b, rx_b) = tokio::sync::oneshot::channel();
            actor
                .handle_cmd(KernelCmd::GuiSurfaceBinding {
                    surface_id: 200,
                    reply: tx_b,
                })
                .await;
            let info200 = rx_b.await.unwrap().unwrap();
            assert_eq!(info200.pid, client_pid);
            assert!(info200.pixel);
            assert_eq!(info200.generation, 1);
            assert_eq!(info200.verified_service.as_deref(), Some("terminal"));

            let (tx_bad_d, rx_bad_d) = tokio::sync::oneshot::channel();
            actor
                .handle_cmd(KernelCmd::GuiInjectDisplay {
                    pid: 99,
                    event: os_gui_proto::DisplayEvent::SurfaceReady {
                        surface_id: 200,
                        generation: 1,
                        backend: os_gui_proto::PixelBackend::WebGpu,
                        width: 320,
                        height: 200,
                    },
                    reply: tx_bad_d,
                })
                .await;
            assert_eq!(rx_bad_d.await.unwrap().unwrap_err(), Errno::EACCES);

            let (tx_good_d, rx_good_d) = tokio::sync::oneshot::channel();
            actor
                .handle_cmd(KernelCmd::GuiInjectDisplay {
                    pid: client_pid,
                    event: os_gui_proto::DisplayEvent::SurfaceReady {
                        surface_id: 200,
                        generation: 1,
                        backend: os_gui_proto::PixelBackend::WebGpu,
                        width: 320,
                        height: 200,
                    },
                    reply: tx_good_d,
                })
                .await;
            rx_good_d.await.unwrap().unwrap();

            // Pixel ops: valid owner+gen emits NativePixelCmd; wrong PID or stale gen is dropped!
            actor
                .handle_cmd(KernelCmd::GuiPixelOp {
                    pid: 99,
                    op: crate::gui_host::NativePixelOp::Paint {
                        surface_id: 200,
                        generation: 1,
                        color: 0xff0000,
                    },
                })
                .await;
            actor
                .handle_cmd(KernelCmd::GuiPixelOp {
                    pid: client_pid,
                    op: crate::gui_host::NativePixelOp::Paint {
                        surface_id: 200,
                        generation: 999,
                        color: 0xff0000,
                    },
                })
                .await;
            // Stale-generation resize MUST also be dropped!
            actor
                .handle_cmd(KernelCmd::GuiPixelOp {
                    pid: client_pid,
                    op: crate::gui_host::NativePixelOp::Resize {
                        surface_id: 200,
                        generation: Some(999),
                        width: 100,
                        height: 100,
                    },
                })
                .await;
            assert!(gui_rx.try_recv().is_err());
            actor
                .handle_cmd(KernelCmd::GuiPixelOp {
                    pid: client_pid,
                    op: crate::gui_host::NativePixelOp::Paint {
                        surface_id: 200,
                        generation: 1,
                        color: 0x297268,
                    },
                })
                .await;
            actor
                .handle_cmd(KernelCmd::GuiPixelOp {
                    pid: client_pid,
                    op: crate::gui_host::NativePixelOp::Resize {
                        surface_id: 200,
                        generation: Some(1),
                        width: 640,
                        height: 480,
                    },
                })
                .await;
            assert_eq!(
                gui_rx.try_recv().unwrap(),
                crate::gui_host::NativeGuiEvent::Pixel(crate::gui_host::NativePixelCmd::Paint {
                    surface_id: 200,
                    owner_pid: client_pid,
                    generation: 1,
                    color: 0x297268,
                })
            );
            assert_eq!(
                gui_rx.try_recv().unwrap(),
                crate::gui_host::NativeGuiEvent::Pixel(crate::gui_host::NativePixelCmd::Resize {
                    surface_id: 200,
                    owner_pid: client_pid,
                    generation: 1,
                    width: 640,
                    height: 480,
                })
            );

            // pixel-scene-v1: valid owner+gen admitted up to MAX_PIXEL_SCENE_IN_FLIGHT (2);
            // 3rd unacknowledged frame returns EAGAIN until FramePresented frees a slot!
            let make_scene = |fid: u32| {
                os_gui_proto::PixelSceneBuilder::new(fid, 320, 240, [0.1, 0.2, 0.3, 1.0]).finish()
            };
            // Wrong PID -> EACCES; stale generation -> ESTALE
            let (tx_bad_pid, rx_bad_pid) = tokio::sync::oneshot::channel();
            actor
                .handle_cmd(KernelCmd::GuiPixelSubmit {
                    pid: 99,
                    surface_id: 200,
                    generation: 1,
                    frame_id: 1,
                    frame: make_scene(1),
                    reply: tx_bad_pid,
                })
                .await;
            assert_eq!(rx_bad_pid.await.unwrap().unwrap_err(), Errno::EACCES);

            let (tx_stale, rx_stale) = tokio::sync::oneshot::channel();
            actor
                .handle_cmd(KernelCmd::GuiPixelSubmit {
                    pid: client_pid,
                    surface_id: 200,
                    generation: 2,
                    frame_id: 1,
                    frame: make_scene(1),
                    reply: tx_stale,
                })
                .await;
            assert_eq!(rx_stale.await.unwrap().unwrap_err(), Errno::ESTALE);

            for fid in 1..=2 {
                let (tx_s, rx_s) = tokio::sync::oneshot::channel();
                actor
                    .handle_cmd(KernelCmd::GuiPixelSubmit {
                        pid: client_pid,
                        surface_id: 200,
                        generation: 1,
                        frame_id: fid,
                        frame: make_scene(fid),
                        reply: tx_s,
                    })
                    .await;
                rx_s.await.unwrap().unwrap();
                assert!(matches!(
                    gui_rx.try_recv().unwrap(),
                    crate::gui_host::NativeGuiEvent::Pixel(
                        crate::gui_host::NativePixelCmd::SubmitScene { frame_id, .. }
                    ) if frame_id == fid
                ));
            }
            let (tx_full, rx_full) = tokio::sync::oneshot::channel();
            actor
                .handle_cmd(KernelCmd::GuiPixelSubmit {
                    pid: client_pid,
                    surface_id: 200,
                    generation: 1,
                    frame_id: 3,
                    frame: make_scene(3),
                    reply: tx_full,
                })
                .await;
            assert_eq!(rx_full.await.unwrap().unwrap_err(), Errno::EAGAIN);

            // Inject FramePresented for frame 1 -> frees a slot so frame 3 succeeds!
            let (tx_pres, rx_pres) = tokio::sync::oneshot::channel();
            actor
                .handle_cmd(KernelCmd::GuiInjectDisplay {
                    pid: client_pid,
                    event: os_gui_proto::DisplayEvent::FramePresented {
                        surface_id: 200,
                        generation: 1,
                        frame_id: 1,
                    },
                    reply: tx_pres,
                })
                .await;
            rx_pres.await.unwrap().unwrap();
            let (tx_ok3, rx_ok3) = tokio::sync::oneshot::channel();
            actor
                .handle_cmd(KernelCmd::GuiPixelSubmit {
                    pid: client_pid,
                    surface_id: 200,
                    generation: 1,
                    frame_id: 3,
                    frame: make_scene(3),
                    reply: tx_ok3,
                })
                .await;
            rx_ok3.await.unwrap().unwrap();
            let _ = gui_rx.try_recv().unwrap();

            // Unmap surface 100 -> automatically releases pin2!
            actor
                .eval_gui_ioctl(
                    comp_pid,
                    disp_kfd,
                    gui_ioctl::DISPLAY_CMD,
                    json!(os_gui_proto::DisplayCmd::Unmap { surface_id: 100 }),
                    &comp_fds,
                )
                .await
                .into_result()
                .unwrap();
            assert_eq!(
                actor.gui_state.lookup_pinned(pin2, 100).err(),
                Some(Errno::ENOENT)
            );
        });
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn native_cgroup_create_oom_and_spawn_attach_rollback_regressions() {
        let dir = std::env::temp_dir().join(format!("os-native-cg-reg-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        local.block_on(&rt, async {
            let (mut actor, _hs, _ps) = build_p5_actor(&dir, "cg-reg").await;

            // 1. P0 #1 regression: `Call::CgroupCreate` via `SysBatch` MUST NOT panic on RefCell borrow!
            let (tx, rx) = tokio::sync::oneshot::channel();
            actor
                .handle_cmd(KernelCmd::SysBatch {
                    pid: 1,
                    umask: 0o022,
                    calls: vec![
                        abi::Call::CgroupCreate {
                            path: "/user/reg".into(),
                            controllers: None,
                            lifetime: None,
                        },
                        abi::Call::CgroupSet {
                            path: "/user/reg".into(),
                            key: "memory.max".into(),
                            value: "131072".into(),
                        },
                        abi::Call::CgroupSet {
                            path: "/user/reg".into(),
                            key: "pids.max".into(),
                            value: "1".into(),
                        },
                    ],
                    guest_fds: BTreeMap::new(),
                    reply: tx,
                })
                .await;
            let (results, deferred_ms) = rx.await.unwrap();
            assert_eq!(deferred_ms, 0);
            for (i, r) in results.iter().enumerate() {
                assert!(r.clone().into_result().is_ok(), "call {i} failed: {r:?}");
            }

            // 2. Spawn one child into `/user/reg` and bind its SignalControl.
            let mut spec = SpawnSpec::new(
                "/usr/bin/app",
                LocalCred::local_only(Identity::root(), 0o022),
                HOST_LABEL,
            );
            spec.cgroup = Some("/user/reg".into());
            spec.runtime = Some("resources-v1:wasmtime".into());
            let c1 = actor
                .proc_table
                .borrow_mut()
                .spawn(spec, now_secs())
                .unwrap()
                .pid;
            let ctrl1 = SignalControl::new();
            actor.bind_child_cgroup_ctrl(c1, &ctrl1);
            actor.sig_ctrls.borrow_mut().insert(c1, Arc::clone(&ctrl1));

            // 3. P1 #8 regression: `prepare_spawn` with target `/user/reg` (`pids.max=1` already full)
            //    MUST return `Err(EAGAIN)` AND cleanly reap/unwind the forked child without leaking PIDs!
            let pids_before = actor.proc_table.borrow().all_pids().len();
            let spawn_err = actor
                .prepare_spawn(crate::kernel_rpc::SpawnProcessReq {
                    parent_pid: 1,
                    argv: vec!["/usr/bin/true".into()],
                    env: vec![],
                    cwd: "/".into(),
                    pgroup: None,
                    cgroup: Some("/user/reg".into()),
                    service_grant: None,
                    umask: 0o022,
                    fds: BTreeMap::new(),
                    dup_kfds: vec![],
                    close_kfds: vec![],
                    clear_cloexec_kfds: vec![],
                    signals: None,
                    ctty: None,
                    setsid: false,
                    host_owned: false,
                    host_uid: None,
                })
                .await
                .err();
            assert_eq!(spawn_err, Some(Errno::EAGAIN));
            assert_eq!(
                actor.proc_table.borrow().all_pids().len(),
                pids_before,
                "failed cgroup attach in prepare_spawn must unwind forked child"
            );

            // 4. P1 #9 regression: `KernelCmd::ReserveMemory` breaching `memory.max` returns `Err(EAGAIN)`
            //    AND delivers OOM SIGKILL onto `ctrl1` without dropping the effect batch!
            let (tx_mem, rx_mem) = tokio::sync::oneshot::channel();
            actor
                .handle_cmd(KernelCmd::ReserveMemory {
                    pid: c1,
                    bytes: 262_144,
                    reply: tx_mem,
                })
                .await;
            assert_eq!(rx_mem.await.unwrap(), Err(Errno::EAGAIN));
            assert_eq!(ctrl1.killed_signal(), Some(abi::SIGKILL));
        });
        let _ = fs::remove_dir_all(&dir);
    }

    pub(crate) async fn build_p2_actor(
        dir: &std::path::Path,
        instance_id: &str,
    ) -> (KernelActor, Rc<NativeSqliteHeadStore>, Rc<NativePackStore>) {
        build_p5_actor(dir, instance_id).await
    }
}

#[cfg(test)]
pub(crate) async fn build_test_actor_for_p2(
    dir: &std::path::Path,
    instance_id: &str,
) -> (
    KernelActor,
    Rc<os_cowfs::native_sqlite::NativeSqliteHeadStore>,
    Rc<os_cowfs::native_sqlite::NativePackStore>,
) {
    phase5_native_tests::build_p2_actor(dir, instance_id).await
}

async fn write_file_on_any_fs(
    fs: &dyn Filesystem,
    parent_parts: &[&str],
    name: &str,
    bytes: &[u8],
) -> vfs::Result<()> {
    let mut cred = Cred::root();
    cred.umask = 0;
    let mut dir = fs.root();
    for part in parent_parts {
        dir = match fs.lookup(&cred, &dir, part).await {
            Ok(ent) => ent.handle,
            Err(Errno::ENOENT) => fs.mkdir(&cred, &dir, part, 0o755).await?.handle,
            Err(e) => return Err(e),
        };
    }
    let _ = fs.unlink(&cred, &dir, name).await;
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    let (_, open) = fs.create(&cred, &dir, name, 0o644, &opts).await?;
    let mut off = 0usize;
    while off < bytes.len() {
        let w = fs
            .write_at(&open, &bytes[off..], WriteAt::Offset(off as u64))
            .await?;
        if w.len == 0 {
            let _ = fs.release(&open).await;
            return Err(Errno::EIO);
        }
        off += w.len;
    }
    fs.release(&open).await
}

/// Build a real executable WebAssembly v1 native-ABI kernel binary exporting:
/// `memory`, `os_kernel_abi_version() -> i32`, `os_kernel_init() -> i32`, `os_kernel_tag() -> i32`.
fn build_native_abi_kernel_wasm(abi_ver: i32, init_rc: i32, tag: i32) -> Vec<u8> {
    fn enc_u32(mut v: u32, out: &mut Vec<u8>) {
        loop {
            let mut b = (v & 0x7f) as u8;
            v >>= 7;
            if v != 0 {
                b |= 0x80;
            }
            out.push(b);
            if v == 0 {
                break;
            }
        }
    }
    fn enc_i32(mut v: i32, out: &mut Vec<u8>) {
        loop {
            let mut b = (v & 0x7f) as u8;
            v >>= 7;
            let sign = (b & 0x40) != 0;
            let done = (v == 0 && !sign) || (v == -1 && sign);
            if !done {
                b |= 0x80;
            }
            out.push(b);
            if done {
                break;
            }
        }
    }
    fn enc_sec(id: u8, payload: &[u8], out: &mut Vec<u8>) {
        out.push(id);
        enc_u32(payload.len() as u32, out);
        out.extend_from_slice(payload);
    }
    fn enc_str(s: &str, out: &mut Vec<u8>) {
        enc_u32(s.len() as u32, out);
        out.extend_from_slice(s.as_bytes());
    }
    let mut wasm = b"\0asm\x01\x00\x00\x00".to_vec();
    // Type section: 1 type `() -> i32`
    enc_sec(1, &[1, 0x60, 0, 1, 0x7f], &mut wasm);
    // Function section: 3 functions of type 0
    enc_sec(3, &[3, 0, 0, 0], &mut wasm);
    // Memory section: 1 memory min=1 page
    enc_sec(5, &[1, 0x00, 1], &mut wasm);
    // Export section: memory + 3 functions
    let mut exp = vec![4];
    enc_str("memory", &mut exp);
    exp.extend_from_slice(&[0x02, 0]);
    for (idx, name) in ["os_kernel_abi_version", "os_kernel_init", "os_kernel_tag"]
        .iter()
        .enumerate()
    {
        enc_str(name, &mut exp);
        exp.extend_from_slice(&[0x00, idx as u8]);
    }
    enc_sec(7, &exp, &mut wasm);
    // Code section: 3 bodies returning i32 constants
    let mut code = vec![3];
    for val in [abi_ver, init_rc, tag] {
        let mut body = vec![0, 0x41];
        enc_i32(val, &mut body);
        body.push(0x0b);
        enc_u32(body.len() as u32, &mut code);
        code.extend_from_slice(&body);
    }
    enc_sec(10, &code, &mut wasm);
    wasm
}

#[tokio::test]
async fn native_multikernel_cowfs_esp_selection_tamper_symlink_and_tries_fallback() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let dir = std::env::temp_dir().join(crate::dev_backend::new_uuid_v4());
            fs::create_dir_all(&dir).unwrap();
            let hs = Rc::new(NativeSqliteHeadStore::open(&dir).unwrap());
            let ps = Rc::new(NativePackStore::open(&dir).unwrap());
            let clk: Rc<dyn Fn() -> Timespec> = Rc::new(|| Timespec {
                sec: 1_735_200_000,
                nsec: 0,
            });
            let profile = NativeBootProfile::default();

            let seed = [0x73u8; 32];
            let slh_sk = crate::release::test_slh_secret_key(0x73);
            let pk = os_image::mldsa87_public_key_from_seed(&seed);
            let slh_pk = os_image::slh_dsa_public_key_from_secret(&slh_sk).unwrap();
            let mut trust = os_image::Trust::default();
            trust.add_release_key(&pk).unwrap();
            trust.add_release_slh_key(&slh_pk).unwrap();
            trust.min_release_seq = 10;

            let init_sha = os_image::digest(b"native-mk-initramfs");
            let i_raw = serde_json::to_vec(
                &abi::boot::default_initramfs_descriptor_with_digest("6.0.0", &init_sha),
            )
            .unwrap();
            let i_sig = serde_json::to_vec(
                &os_image::sign_dual_v4(
                    os_image::SIGNING_DOMAIN_KERNEL_V4,
                    &i_raw,
                    &seed,
                    &slh_sk,
                )
                .unwrap(),
            )
            .unwrap();

            // Two distinct executable native-ABI WebAssembly v1 binaries (actually instantiated in Wasmtime).
            let wasm_a_vec = build_native_abi_kernel_wasm(1, 0, 101);
            let wasm_b_vec = build_native_abi_kernel_wasm(1, 0, 202);
            let wasm_a = wasm_a_vec.as_slice();
            let wasm_b = wasm_b_vec.as_slice();
            let sha_a = os_image::digest(wasm_a);
            let sha_b = os_image::digest(wasm_b);

            let mut desc_a =
                abi::boot::default_kernel_descriptor_with_digests("6.0.0", &sha_a, &init_sha);
            desc_a.wasm_path = "/boot/kernels/slot-a.wasm".into();
            desc_a.release_seq = Some(10);
            desc_a.default_cmdline =
                Some("root=cowfs:UUID=auto ro os.release_seq=10 init=/usr/bin/init".into());
            let raw_a = serde_json::to_vec(&desc_a).unwrap();
            let sig_a = serde_json::to_vec(
                &os_image::sign_dual_v4(
                    os_image::SIGNING_DOMAIN_KERNEL_V4,
                    &raw_a,
                    &seed,
                    &slh_sk,
                )
                .unwrap(),
            )
            .unwrap();

            let mut desc_b = abi::boot::default_uki_descriptor(
                "6.1.0",
                &sha_b,
                &init_sha,
                Some("root=cowfs:UUID=auto ro os.release_seq=11 init=/usr/bin/init"),
                None,
            );
            desc_b.wasm_path = "/boot/kernels/slot-b.wasm".into();
            desc_b.release_seq = Some(11);
            let raw_b = serde_json::to_vec(&desc_b).unwrap();
            let sig_b = serde_json::to_vec(
                &os_image::sign_dual_v4(
                    os_image::SIGNING_DOMAIN_KERNEL_V4,
                    &raw_b,
                    &seed,
                    &slh_sk,
                )
                .unwrap(),
            )
            .unwrap();

            // Format and populate CowFS ESP with Slot A (blessed) + Slot B (default, 2 tries).
            let esp_vid = VolumeId(abi::boot::ESP_VOLUME_ID.to_string());
            CowFs::format_volume_with_role(
                hs.as_ref(),
                ps.as_ref(),
                esp_vid.clone(),
                0,
                0,
                0o755,
                (clk)(),
                Some("esp"),
                Some("esp"),
            )
            .await
            .unwrap();
            let esp = Rc::new(
                CowFs::open(
                    Rc::clone(&hs),
                    Rc::clone(&ps),
                    esp_vid,
                    CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                    CowFsConfig::local_native(Rc::clone(&clk)),
                )
                .await
                .unwrap(),
            );
            native_cowfs_write_file(&esp, &[], "initramfs-os.img", &i_raw, 0o644)
                .await
                .unwrap();
            native_cowfs_write_file(&esp, &[], "initramfs-os.img.sig", &i_sig, 0o644)
                .await
                .unwrap();
            native_cowfs_write_file(&esp, &["kernels"], "slot-a.wasm", wasm_a, 0o644)
                .await
                .unwrap();
            native_cowfs_write_file(&esp, &["kernels"], "slot-b.wasm", wasm_b, 0o644)
                .await
                .unwrap();
            native_cowfs_write_file(&esp, &[], "vmlinuz-slot-a", &raw_a, 0o644)
                .await
                .unwrap();
            native_cowfs_write_file(&esp, &[], "vmlinuz-slot-a.sig", &sig_a, 0o644)
                .await
                .unwrap();
            native_cowfs_write_file(&esp, &[], "vmlinuz-slot-b", &raw_b, 0o644)
                .await
                .unwrap();
            native_cowfs_write_file(&esp, &[], "vmlinuz-slot-b.sig", &sig_b, 0o644)
                .await
                .unwrap();
            native_cowfs_write_file(&esp, &[], "vmlinuz-raw", wasm_b, 0o644)
                .await
                .unwrap();

            let bls_a = "title OS Slot A\nversion 6.0.0\nsort-key os\nlinux /vmlinuz-slot-a\ninitrd /initramfs-os.img\noptions root=cowfs:UUID=auto ro os.release_seq=10 init=/usr/bin/init\n";
            let bls_b = "title OS Slot B\nversion 6.1.0\nsort-key os\nlinux /vmlinuz-slot-b\ninitrd /initramfs-os.img\noptions root=cowfs:UUID=auto ro os.release_seq=11 init=/usr/bin/init\n";
            let bls_raw = "title Raw Unsigned WASM\nlinux /vmlinuz-raw\ninitrd /initramfs-os.img\noptions root=cowfs:UUID=auto ro os.release_seq=12 init=/usr/bin/init\n";
            native_cowfs_write_file(
                &esp,
                &["loader", "entries"],
                "os-slot-a.conf",
                bls_a.as_bytes(),
                0o644,
            )
            .await
            .unwrap();
            native_cowfs_write_file(
                &esp,
                &["loader", "entries"],
                "os-slot-b.conf",
                bls_b.as_bytes(),
                0o644,
            )
            .await
            .unwrap();
            native_cowfs_write_file(
                &esp,
                &["loader", "entries"],
                "os-raw.conf",
                bls_raw.as_bytes(),
                0o644,
            )
            .await
            .unwrap();
            native_cowfs_write_file(
                &esp,
                &["loader"],
                "loader.conf",
                b"default os-slot-b.conf\ntimeout 3\n",
                0o644,
            )
            .await
            .unwrap();

            // Seed host boot-state: Slot A blessed Good (seq 10), Slot B unblessed (2 tries, seq 11).
            let mut bstate = abi::boot_ctl::BootStateStore::new();
            let mut sec = abi::boot_ctl::SecurityStateRecord::new();
            sec.min_release_seq = 10;
            let cand_a = abi::boot_ctl::BootCandidate {
                qualified_id: "local:os-slot-a.conf".into(),
                source: abi::boot::BlsEntrySource::Local,
                release_seq: Some(10),
                uki_sha384: sha_a.clone(),
                initrd_sha384: Some(init_sha.clone()),
                signature_valid: true,
            };
            let a_sel = bstate
                .begin_attempt_or_fallback(
                    "local:os-slot-a.conf",
                    &[cand_a.clone()],
                    sec.min_release_seq,
                    1_735_200_000,
                )
                .unwrap();
            bstate
                .bless_attempt(
                    abi::boot_ctl::BootBlessAction::Good,
                    a_sel.attempt.attempt_id,
                    1_735_200_001,
                )
                .unwrap();
            bstate
                .register_tries("local:os-slot-b.conf", 2, Some(11), 1_735_200_002)
                .unwrap();
            crate::boot_ctl::save_host_boot_state(&dir, &bstate).unwrap();
            crate::boot_ctl::merge_and_save_host_security_state(&dir, &sec).unwrap();
            esp.close_clean().await.unwrap();
            drop(esp);

            // 1. Default boot dispatches & ACTUALLY executes Slot B (`tag=202`) in Wasmtime.
            let res_b = resolve_native_stage1_esp_with_boot_state_entry(
                Rc::clone(&hs),
                Rc::clone(&ps),
                &profile,
                Rc::clone(&clk),
                Some(&trust),
                None,
                None,
                None,
                None,
                Some(&dir),
                None,
                None,
            )
            .await
            .expect("default Slot B must verify and boot");
            assert_eq!(res_b.active.entry_id, "os-slot-b.conf");
            assert_eq!(res_b.active.release_seq, Some(11));
            assert!(!res_b.active.fallback_used);
            assert_eq!(
                res_b.dispatched_kernel,
                NativeKernelExecution::WasmtimeNativeAbi {
                    abi_version: 1,
                    kernel_tag: Some(202),
                }
            );
            let kb = res_b.active.kernel.as_ref().expect("Slot B descriptor");
            assert_eq!(kb.wasm_path, "/boot/kernels/slot-b.wasm");
            assert_eq!(kb.sha384, sha_b);
            res_b.esp.close_clean().await.unwrap();

            // 2. Explicit `--boot-entry os-slot-a.conf` dispatches & executes Slot A (`tag=101`).
            let res_a = resolve_native_stage1_esp_with_boot_state_entry(
                Rc::clone(&hs),
                Rc::clone(&ps),
                &profile,
                Rc::clone(&clk),
                Some(&trust),
                None,
                None,
                None,
                None,
                Some(&dir),
                Some("os-slot-a.conf"),
                None,
            )
            .await
            .expect("explicit Slot A must verify and boot");
            assert_eq!(res_a.active.entry_id, "os-slot-a.conf");
            assert_eq!(res_a.active.release_seq, Some(10));
            assert_eq!(
                res_a.dispatched_kernel,
                NativeKernelExecution::WasmtimeNativeAbi {
                    abi_version: 1,
                    kernel_tag: Some(101),
                }
            );
            let ka = res_a.active.kernel.as_ref().expect("Slot A descriptor");
            assert_eq!(ka.wasm_path, "/boot/kernels/slot-a.wasm");
            assert_eq!(ka.sha384, sha_a);
            res_a.esp.close_clean().await.unwrap();

            // 3. Explicit raw unsigned `\0asm` entry MUST fail closed.
            let raw_err = resolve_native_stage1_esp_with_boot_state_entry(
                Rc::clone(&hs),
                Rc::clone(&ps),
                &profile,
                Rc::clone(&clk),
                Some(&trust),
                None,
                None,
                None,
                None,
                Some(&dir),
                Some("os-raw.conf"),
                None,
            )
            .await
            .err()
            .expect("raw unsigned wasm entry must fail closed");
            assert!(
                raw_err.contains("verify") || raw_err.contains("signature") || raw_err.contains("raw WebAssembly"),
                "unexpected raw wasm error: {raw_err}"
            );

            // 3b. Empty WASM stub without ABI exports AND unsequenced alternative ESP kernel under
            //     nonzero min_release_seq MUST both fail closed (Codex P1 #1 & P1 #7).
            let esp_neg = Rc::new(
                CowFs::open(
                    Rc::clone(&hs),
                    Rc::clone(&ps),
                    VolumeId(abi::boot::ESP_VOLUME_ID.to_string()),
                    CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                    CowFsConfig::local_native(Rc::clone(&clk)),
                )
                .await
                .unwrap(),
            );
            let stub_wasm = b"\0asm\x01\x00\x00\x00";
            let stub_sha = os_image::digest(stub_wasm);
            let mut desc_stub =
                abi::boot::default_kernel_descriptor_with_digests("6.2.0", &stub_sha, &init_sha);
            desc_stub.wasm_path = "/boot/kernels/stub.wasm".into();
            desc_stub.release_seq = Some(12);
            let raw_stub = serde_json::to_vec(&desc_stub).unwrap();
            let sig_stub = serde_json::to_vec(
                &os_image::sign_dual_v4(
                    os_image::SIGNING_DOMAIN_KERNEL_V4,
                    &raw_stub,
                    &seed,
                    &slh_sk,
                )
                .unwrap(),
            )
            .unwrap();
            native_cowfs_write_file(&esp_neg, &["kernels"], "stub.wasm", stub_wasm, 0o644)
                .await
                .unwrap();
            native_cowfs_write_file(&esp_neg, &[], "vmlinuz-stub", &raw_stub, 0o644)
                .await
                .unwrap();
            native_cowfs_write_file(&esp_neg, &[], "vmlinuz-stub.sig", &sig_stub, 0o644)
                .await
                .unwrap();
            native_cowfs_write_file(
                &esp_neg,
                &["loader", "entries"],
                "os-stub.conf",
                b"title Stub Empty WASM\nlinux /vmlinuz-stub\ninitrd /initramfs-os.img\noptions root=cowfs:UUID=auto ro os.release_seq=12 init=/usr/bin/init\n",
                0o644,
            )
            .await
            .unwrap();
            let mut desc_unseq =
                abi::boot::default_kernel_descriptor_with_digests("6.3.0", &sha_b, &init_sha);
            desc_unseq.wasm_path = "/boot/kernels/slot-b.wasm".into();
            desc_unseq.release_seq = None;
            let raw_unseq = serde_json::to_vec(&desc_unseq).unwrap();
            let sig_unseq = serde_json::to_vec(
                &os_image::sign_dual_v4(
                    os_image::SIGNING_DOMAIN_KERNEL_V4,
                    &raw_unseq,
                    &seed,
                    &slh_sk,
                )
                .unwrap(),
            )
            .unwrap();
            native_cowfs_write_file(&esp_neg, &[], "vmlinuz-unseq", &raw_unseq, 0o644)
                .await
                .unwrap();
            native_cowfs_write_file(&esp_neg, &[], "vmlinuz-unseq.sig", &sig_unseq, 0o644)
                .await
                .unwrap();
            native_cowfs_write_file(
                &esp_neg,
                &["loader", "entries"],
                "os-unseq.conf",
                b"title Unsequenced Slot\nlinux /vmlinuz-unseq\ninitrd /initramfs-os.img\noptions root=cowfs:UUID=auto ro os.release_seq=99 init=/usr/bin/init\n",
                0o644,
            )
            .await
            .unwrap();
            esp_neg.close_clean().await.unwrap();
            drop(esp_neg);

            let stub_err = resolve_native_stage1_esp_with_boot_state_entry(
                Rc::clone(&hs),
                Rc::clone(&ps),
                &profile,
                Rc::clone(&clk),
                Some(&trust),
                None,
                None,
                None,
                None,
                Some(&dir),
                Some("os-stub.conf"),
                None,
            )
            .await
            .err()
            .expect("empty stub WASM without kernel exports must fail closed (ENOEXEC)");
            assert!(stub_err.contains("ENOEXEC"), "unexpected stub error: {stub_err}");

            let unseq_err = resolve_native_stage1_esp_with_boot_state_entry(
                Rc::clone(&hs),
                Rc::clone(&ps),
                &profile,
                Rc::clone(&clk),
                Some(&trust),
                None,
                None,
                None,
                None,
                Some(&dir),
                Some("os-unseq.conf"),
                None,
            )
            .await
            .err()
            .expect("unsequenced alternative ESP kernel must not inherit BLS options os.release_seq=99");
            assert!(
                unseq_err.contains("min_release_seq"),
                "unexpected unsequenced rollback error: {unseq_err}"
            );

            // 4. Tamper Slot B's `wasm_path` binary on ESP -> default boot fails Slot B verification,
            //    decrements remaining tries (1 -> 0, Bad), and automatically falls back to blessed Slot A!
            let esp_tamper = Rc::new(
                CowFs::open(
                    Rc::clone(&hs),
                    Rc::clone(&ps),
                    VolumeId(abi::boot::ESP_VOLUME_ID.to_string()),
                    CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                    CowFsConfig::local_native(Rc::clone(&clk)),
                )
                .await
                .unwrap(),
            );
            native_cowfs_write_file(
                &esp_tamper,
                &["kernels"],
                "slot-b.wasm",
                &build_native_abi_kernel_wasm(1, 0, 999),
                0o644,
            )
            .await
            .unwrap();
            esp_tamper.close_clean().await.unwrap();
            drop(esp_tamper);

            let res_fb = resolve_native_stage1_esp_with_boot_state_entry(
                Rc::clone(&hs),
                Rc::clone(&ps),
                &profile,
                Rc::clone(&clk),
                Some(&trust),
                None,
                None,
                None,
                None,
                Some(&dir),
                None,
                None,
            )
            .await
            .expect("tampered unblessed Slot B must automatically fall back to blessed Slot A");
            assert_eq!(res_fb.active.entry_id, "os-slot-a.conf");
            assert!(res_fb.active.fallback_used);
            assert_eq!(res_fb.active.kernel.as_ref().unwrap().sha384, sha_a);
            assert_eq!(
                res_fb.dispatched_kernel,
                NativeKernelExecution::WasmtimeNativeAbi {
                    abi_version: 1,
                    kernel_tag: Some(101),
                }
            );
            res_fb.esp.close_clean().await.unwrap();

            let post_state = crate::boot_ctl::load_host_boot_state(&dir).unwrap();
            assert_eq!(post_state.entries["local:os-slot-b.conf"].tries_left, 0);
            assert_eq!(
                post_state.entries["local:os-slot-b.conf"].status,
                abi::boot_ctl::BootAttemptStatus::Bad
            );

            // 5. Symlink at `kernels/slot-b.wasm` fails closed when Slot B is re-registered and selected.
            let esp_sym = Rc::new(
                CowFs::open(
                    Rc::clone(&hs),
                    Rc::clone(&ps),
                    VolumeId(abi::boot::ESP_VOLUME_ID.to_string()),
                    CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                    CowFsConfig::local_native(Rc::clone(&clk)),
                )
                .await
                .unwrap(),
            );
            let root_cred = Cred::root();
            let kdir = esp_sym.lookup(&root_cred, &esp_sym.root(), "kernels").await.unwrap();
            esp_sym.unlink(&root_cred, &kdir.handle, "slot-b.wasm").await.unwrap();
            esp_sym
                .symlink(&root_cred, &kdir.handle, "slot-b.wasm", "/kernels/slot-a.wasm")
                .await
                .unwrap();
            esp_sym.close_clean().await.unwrap();
            drop(esp_sym);

            let mut fresh_state = abi::boot_ctl::BootStateStore::new();
            fresh_state
                .register_tries("local:os-slot-b.conf", 2, Some(11), 1_735_200_100)
                .unwrap();
            crate::boot_ctl::save_host_boot_state(&dir, &fresh_state).unwrap();

            let sym_err = resolve_native_stage1_esp_with_boot_state_entry(
                Rc::clone(&hs),
                Rc::clone(&ps),
                &profile,
                Rc::clone(&clk),
                Some(&trust),
                None,
                None,
                None,
                None,
                Some(&dir),
                Some("os-slot-b.conf"),
                None,
            )
            .await
            .err()
            .expect("symlink wasm_path with no blessed fallback must fail closed");
            assert!(
                sym_err.contains("ELOOP") || sym_err.contains("symlink"),
                "expected symlink rejection, got: {sym_err}"
            );

            // 6. Stage 1 failure detection + live BLS retry preserves `fallback_used == true` (P2 #10-12).
            let mut s1_state = abi::boot_ctl::BootStateStore::new();
            let s1_a = s1_state
                .begin_attempt_or_fallback(
                    "local:os-slot-a.conf",
                    &[cand_a.clone()],
                    sec.min_release_seq,
                    1_735_200_200,
                )
                .unwrap();
            s1_state
                .bless_attempt(
                    abi::boot_ctl::BootBlessAction::Good,
                    s1_a.attempt.attempt_id,
                    1_735_200_201,
                )
                .unwrap();
            s1_state
                .register_tries("local:os-slot-b.conf", 1, Some(11), 1_735_200_202)
                .unwrap();
            let pre_b_attempt_id = s1_state.next_attempt_id;
            let cand_b = abi::boot_ctl::BootCandidate {
                qualified_id: "local:os-slot-b.conf".into(),
                source: abi::boot::BlsEntrySource::Local,
                release_seq: Some(11),
                uki_sha384: sha_b.clone(),
                initrd_sha384: Some(init_sha.clone()),
                signature_valid: true,
            };
            s1_state
                .begin_attempt_or_fallback(
                    "local:os-slot-b.conf",
                    &[cand_b, cand_a],
                    sec.min_release_seq,
                    1_735_200_203,
                )
                .unwrap();
            crate::boot_ctl::save_host_boot_state(&dir, &s1_state).unwrap();
            // Stale min_attempt_id newer than active attempt MUST NOT trigger fallback.
            assert_eq!(
                crate::boot_ctl::detect_stage1_failure_for_attempt(&dir, pre_b_attempt_id + 10)
                    .unwrap(),
                None
            );
            let failed_qid =
                crate::boot_ctl::detect_stage1_failure_for_attempt(&dir, pre_b_attempt_id)
                    .unwrap();
            assert_eq!(failed_qid.as_deref(), Some("local:os-slot-b.conf"));
            let after_s1 = crate::boot_ctl::load_host_boot_state(&dir).unwrap();
            assert_eq!(
                after_s1.entries["local:os-slot-b.conf"].status,
                abi::boot_ctl::BootAttemptStatus::Bad
            );
            let fb_ctx = crate::boot_ctl::NativeStage1FallbackCtx {
                failed_qualified_id: failed_qid.unwrap(),
                reason: "Stage 1 init failed".into(),
            };
            let res_s1_fb = resolve_native_stage1_esp_with_boot_state_entry(
                Rc::clone(&hs),
                Rc::clone(&ps),
                &profile,
                Rc::clone(&clk),
                Some(&trust),
                None,
                None,
                None,
                None,
                Some(&dir),
                None,
                Some(&fb_ctx),
            )
            .await
            .expect("Stage 1 retry via live BLS fallback must select blessed Slot A");
            assert_eq!(res_s1_fb.active.entry_id, "os-slot-a.conf");
            assert!(
                res_s1_fb.active.fallback_used,
                "Stage 1 fallback retry MUST preserve fallback_used = true"
            );
            assert_eq!(
                res_s1_fb.dispatched_kernel,
                NativeKernelExecution::WasmtimeNativeAbi {
                    abi_version: 1,
                    kernel_tag: Some(101),
                }
            );
            res_s1_fb.esp.close_clean().await.unwrap();

            let _ = fs::remove_dir_all(&dir);
        })
        .await;
}

#[tokio::test]
async fn native_multikernel_vfat_fat32_esp_ab_switching_and_fallback_parity() {
    use os_utilities::mkfs_fat::{self, FAT32_MIN_BYTES, FatTarget};
    use std::io::{Read, Seek, SeekFrom, Write};

    struct LocalFileFatTarget(std::fs::File, u64);
    impl FatTarget for LocalFileFatTarget {
        fn size_bytes(&self) -> std::io::Result<u64> {
            Ok(self.1)
        }
        fn read_exact_at(&mut self, offset: u64, dst: &mut [u8]) -> std::io::Result<()> {
            self.0.seek(SeekFrom::Start(offset))?;
            self.0.read_exact(dst)
        }
        fn write_all_at(&mut self, offset: u64, src: &[u8]) -> std::io::Result<()> {
            self.0.seek(SeekFrom::Start(offset))?;
            self.0.write_all(src)
        }
        fn flush_all(&mut self) -> std::io::Result<()> {
            self.0.flush()
        }
    }

    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let dir = std::env::temp_dir().join(crate::dev_backend::new_uuid_v4());
            fs::create_dir_all(&dir).unwrap();
            let fat_path = dir.join("esp-fat32.img");
            let img_bytes = FAT32_MIN_BYTES + 1024 * 1024;
            {
                let f = std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .open(&fat_path)
                    .unwrap();
                f.set_len(img_bytes).unwrap();
                let mut target = LocalFileFatTarget(f, img_bytes);
                mkfs_fat::format_fat32(&mut target, Some("OS-ESP"), Some(0x1234_5678), None)
                    .expect("format FAT32 ESP image");
            }

            let clk: Rc<dyn Fn() -> Timespec> = Rc::new(|| Timespec {
                sec: 1_735_300_000,
                nsec: 0,
            });
            let profile = NativeBootProfile::default();

            let seed = [0x84u8; 32];
            let slh_sk = crate::release::test_slh_secret_key(0x84);
            let pk = os_image::mldsa87_public_key_from_seed(&seed);
            let slh_pk = os_image::slh_dsa_public_key_from_secret(&slh_sk).unwrap();
            let mut trust = os_image::Trust::default();
            trust.add_release_key(&pk).unwrap();
            trust.add_release_slh_key(&slh_pk).unwrap();
            trust.min_release_seq = 20;

            let init_sha = os_image::digest(b"vfat-mk-initramfs");
            let i_raw = serde_json::to_vec(
                &abi::boot::default_initramfs_descriptor_with_digest("7.0.0", &init_sha),
            )
            .unwrap();
            let i_sig = serde_json::to_vec(
                &os_image::sign_dual_v4(
                    os_image::SIGNING_DOMAIN_KERNEL_V4,
                    &i_raw,
                    &seed,
                    &slh_sk,
                )
                .unwrap(),
            )
            .unwrap();

            let wasm_a_vec = build_native_abi_kernel_wasm(1, 0, 301);
            let wasm_b_vec = build_native_abi_kernel_wasm(1, 0, 302);
            let wasm_a = wasm_a_vec.as_slice();
            let wasm_b = wasm_b_vec.as_slice();
            let sha_a = os_image::digest(wasm_a);
            let sha_b = os_image::digest(wasm_b);

            let mut desc_a =
                abi::boot::default_kernel_descriptor_with_digests("7.0.0", &sha_a, &init_sha);
            desc_a.wasm_path = "/boot/kernels/slot-a.wasm".into();
            desc_a.release_seq = Some(20);
            desc_a.default_cmdline =
                Some("root=cowfs:UUID=auto ro os.release_seq=20 init=/usr/bin/init".into());
            let raw_a = serde_json::to_vec(&desc_a).unwrap();
            let sig_a = serde_json::to_vec(
                &os_image::sign_dual_v4(
                    os_image::SIGNING_DOMAIN_KERNEL_V4,
                    &raw_a,
                    &seed,
                    &slh_sk,
                )
                .unwrap(),
            )
            .unwrap();

            let mut desc_b = abi::boot::default_uki_descriptor(
                "7.1.0",
                &sha_b,
                &init_sha,
                Some("root=cowfs:UUID=auto ro os.release_seq=21 init=/usr/bin/init"),
                None,
            );
            desc_b.wasm_path = "/boot/kernels/slot-b.wasm".into();
            desc_b.release_seq = Some(21);
            let raw_b = serde_json::to_vec(&desc_b).unwrap();
            let sig_b = serde_json::to_vec(
                &os_image::sign_dual_v4(
                    os_image::SIGNING_DOMAIN_KERNEL_V4,
                    &raw_b,
                    &seed,
                    &slh_sk,
                )
                .unwrap(),
            )
            .unwrap();

            let open_vfat = || async {
                let raw_dev = Rc::new(crate::gpt_disk::FileRawBlockDevice::open(&fat_path, false).unwrap());
                let backing = Rc::new(
                    os_cowfs::VolumeDeviceBlockBacking::new(raw_dev as Rc<dyn vfs::vblk::VolumeDevice>)
                        .unwrap(),
                );
                Rc::new(
                    os_cowfs::VfatFs::open(backing, false, Rc::clone(&clk))
                        .await
                        .unwrap(),
                )
            };

            // Populate FAT32 ESP with Slot A (blessed) + Slot B (default, 2 tries).
            let vfat = open_vfat().await;
            write_file_on_any_fs(vfat.as_ref(), &[], "initramfs-os.img", &i_raw)
                .await
                .unwrap();
            write_file_on_any_fs(vfat.as_ref(), &[], "initramfs-os.img.sig", &i_sig)
                .await
                .unwrap();
            write_file_on_any_fs(vfat.as_ref(), &["kernels"], "slot-a.wasm", wasm_a)
                .await
                .unwrap();
            write_file_on_any_fs(vfat.as_ref(), &["kernels"], "slot-b.wasm", wasm_b)
                .await
                .unwrap();
            write_file_on_any_fs(vfat.as_ref(), &[], "vmlinuz-slot-a", &raw_a)
                .await
                .unwrap();
            write_file_on_any_fs(vfat.as_ref(), &[], "vmlinuz-slot-a.sig", &sig_a)
                .await
                .unwrap();
            write_file_on_any_fs(vfat.as_ref(), &[], "vmlinuz-slot-b", &raw_b)
                .await
                .unwrap();
            write_file_on_any_fs(vfat.as_ref(), &[], "vmlinuz-slot-b.sig", &sig_b)
                .await
                .unwrap();
            write_file_on_any_fs(
                vfat.as_ref(),
                &["loader", "entries"],
                "os-slot-a.conf",
                b"title VFAT Slot A\nversion 7.0.0\nsort-key os\nlinux /vmlinuz-slot-a\ninitrd /initramfs-os.img\noptions root=cowfs:UUID=auto ro os.release_seq=20 init=/usr/bin/init\n",
            )
            .await
            .unwrap();
            write_file_on_any_fs(
                vfat.as_ref(),
                &["loader", "entries"],
                "os-slot-b.conf",
                b"title VFAT Slot B\nversion 7.1.0\nsort-key os\nlinux /vmlinuz-slot-b\ninitrd /initramfs-os.img\noptions root=cowfs:UUID=auto ro os.release_seq=21 init=/usr/bin/init\n",
            )
            .await
            .unwrap();
            write_file_on_any_fs(
                vfat.as_ref(),
                &["loader"],
                "loader.conf",
                b"default os-slot-b.conf\ntimeout 3\n",
            )
            .await
            .unwrap();
            vfat.flush_all().await.unwrap();
            drop(vfat);

            let mut sec = abi::boot_ctl::SecurityStateRecord::new();
            sec.min_release_seq = 20;
            let mut bstate = abi::boot_ctl::BootStateStore::new();
            let cand_vfat_a = abi::boot_ctl::BootCandidate {
                qualified_id: "local:os-slot-a.conf".into(),
                source: abi::boot::BlsEntrySource::Local,
                release_seq: Some(20),
                uki_sha384: sha_a.clone(),
                initrd_sha384: Some(init_sha.clone()),
                signature_valid: true,
            };
            let a_sel = bstate
                .begin_attempt_or_fallback(
                    "local:os-slot-a.conf",
                    &[cand_vfat_a],
                    sec.min_release_seq,
                    1_735_300_000,
                )
                .unwrap();
            bstate
                .bless_attempt(
                    abi::boot_ctl::BootBlessAction::Good,
                    a_sel.attempt.attempt_id,
                    1_735_300_001,
                )
                .unwrap();
            bstate
                .register_tries("local:os-slot-b.conf", 2, Some(21), 1_735_300_002)
                .unwrap();
            crate::boot_ctl::save_host_boot_state(&dir, &bstate).unwrap();
            crate::boot_ctl::merge_and_save_host_security_state(&dir, &sec).unwrap();

            // 1. Default FAT32 ESP boot dispatches & executes Slot B (`tag=302`).
            let res_b = resolve_native_stage1_esp_on_volume_with_entry(
                NativeEspVolume::Vfat(open_vfat().await),
                false,
                "vfat:/dev/vd0p1".into(),
                "7.1.0",
                &profile,
                Rc::clone(&clk),
                Some(&trust),
                sec.clone(),
                None,
                Some(&dir),
                None,
                None,
            )
            .await
            .expect("FAT32 ESP Slot B must verify and boot");
            assert_eq!(res_b.active.entry_id, "os-slot-b.conf");
            assert_eq!(res_b.active.release_seq, Some(21));
            assert!(!res_b.active.fallback_used);
            assert_eq!(
                res_b.dispatched_kernel,
                NativeKernelExecution::WasmtimeNativeAbi {
                    abi_version: 1,
                    kernel_tag: Some(302),
                }
            );
            assert_eq!(
                res_b.active.kernel.as_ref().unwrap().wasm_path,
                "/boot/kernels/slot-b.wasm"
            );
            assert_eq!(res_b.active.kernel.as_ref().unwrap().sha384, sha_b);
            res_b.esp.close_clean().await.unwrap();

            // 2. Explicit `--boot-entry os-slot-a.conf` dispatches & executes Slot A (`tag=301`) on FAT32 ESP.
            let res_a = resolve_native_stage1_esp_on_volume_with_entry(
                NativeEspVolume::Vfat(open_vfat().await),
                false,
                "vfat:/dev/vd0p1".into(),
                "7.0.0",
                &profile,
                Rc::clone(&clk),
                Some(&trust),
                sec.clone(),
                None,
                Some(&dir),
                Some("os-slot-a.conf"),
                None,
            )
            .await
            .expect("FAT32 ESP Slot A must verify and boot");
            assert_eq!(res_a.active.entry_id, "os-slot-a.conf");
            assert_eq!(res_a.active.release_seq, Some(20));
            assert_eq!(res_a.active.kernel.as_ref().unwrap().sha384, sha_a);
            assert_eq!(
                res_a.dispatched_kernel,
                NativeKernelExecution::WasmtimeNativeAbi {
                    abi_version: 1,
                    kernel_tag: Some(301),
                }
            );
            res_a.esp.close_clean().await.unwrap();

            // 3. Tamper `/kernels/slot-b.wasm` on FAT32 ESP -> automatic tries-based fallback to blessed Slot A!
            let vfat_tamper = open_vfat().await;
            write_file_on_any_fs(
                vfat_tamper.as_ref(),
                &["kernels"],
                "slot-b.wasm",
                &build_native_abi_kernel_wasm(1, 0, 999),
            )
            .await
            .unwrap();
            vfat_tamper.flush_all().await.unwrap();
            drop(vfat_tamper);

            let res_fb = resolve_native_stage1_esp_on_volume_with_entry(
                NativeEspVolume::Vfat(open_vfat().await),
                false,
                "vfat:/dev/vd0p1".into(),
                "7.1.0",
                &profile,
                Rc::clone(&clk),
                Some(&trust),
                sec.clone(),
                None,
                Some(&dir),
                None,
                None,
            )
            .await
            .expect("tampered unblessed Slot B on FAT32 ESP must fall back to blessed Slot A");
            assert_eq!(res_fb.active.entry_id, "os-slot-a.conf");
            assert!(res_fb.active.fallback_used);
            assert_eq!(res_fb.active.kernel.as_ref().unwrap().sha384, sha_a);
            assert_eq!(
                res_fb.dispatched_kernel,
                NativeKernelExecution::WasmtimeNativeAbi {
                    abi_version: 1,
                    kernel_tag: Some(301),
                }
            );
            res_fb.esp.close_clean().await.unwrap();

            let _ = fs::remove_dir_all(&dir);
        })
        .await;
}

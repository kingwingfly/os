//! RV-03/04/07/09. These mount the production CowFs and HTTP-backed stores with a
//! deterministic transport clock and a peer that can lose the acknowledgement after publication.
#[path = "support/remote_transport.rs"]
mod remote_transport;
use abi::{
    Errno,
    contract::cowfs_ioctl as ioctl,
    volume::{CowfsFsckResp, CowfsInfoResp},
};
use cowtree::{PackBuilder, WriterMode};
use os_cowfs::{CowFsOpenMode, PackStore, cowfs_ioctl_mounted};
use remote_transport::{Mount, Peer};
use std::rc::Rc;
use vfs::{Cred, Filesystem, OpenOptions, WriteAt, now_or_never};

async fn contents(fs: &Mount, name: &str, len: usize) -> Vec<u8> {
    let cred = Cred::root();
    let h = fs.lookup(&cred, &fs.root(), name).await.unwrap().handle;
    let fd = fs
        .open(&cred, &h, OpenOptions::new().read(true))
        .await
        .unwrap();
    let mut out = vec![0; len];
    let mut offset = 0;
    while offset < len {
        let n = fs
            .read_at(&fd, &mut out[offset..], offset as u64)
            .await
            .unwrap();
        assert!(n > 0);
        offset += n;
    }
    fs.release(&fd).await.unwrap();
    out
}
#[test]
fn epoch_conflict_preserves_dirty_data_and_allows_retry() {
    now_or_never(async {
        let peer = Rc::new(Peer::default());
        let fs = peer
            .mount(
                "retry",
                CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                true,
            )
            .await;
        let cred = Cred::root();
        fs.mkdir(&cred, &fs.root(), "retained", 0o755)
            .await
            .unwrap();
        peer.retry_epoch.set(true);
        assert_eq!(fs.sync_fs(&cred).await, Err(Errno::EAGAIN));
        fs.sync_fs(&cred).await.unwrap();
        let reader = peer.mount("retry", CowFsOpenMode::ReadOnly, false).await;
        reader
            .lookup(&cred, &reader.root(), "retained")
            .await
            .unwrap();
        reader.close_clean().await.unwrap();
        fs.close_clean().await.unwrap();
    })
    .unwrap();
}

#[test]
fn delta_commit_lost_reply_pinned_reader_and_snapshot_fork() {
    now_or_never(async {
        let p = Rc::new(Peer::default());
        let root = Cred::root();
        let fs = p
            .mount(
                "work",
                CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                true,
            )
            .await;
        let mut bytes = (0..2 * 1024 * 1024usize)
            .map(|i| ((i / 65536) ^ (i % 251)) as u8)
            .collect::<Vec<_>>();
        let opts = *OpenOptions::new().read(true).write(true).create_new(true);
        let (_, fd) = fs
            .create(&root, &fs.root(), "big", 0o644, &opts)
            .await
            .unwrap();
        fs.write_at(&fd, &bytes, WriteAt::Offset(0)).await.unwrap();
        fs.sync_all(&fd).await.unwrap();
        assert_eq!(fs.current_head().epoch, 1);
        let ro = p.mount("work", CowFsOpenMode::ReadOnly, false).await;
        ro.renew_ro_pin().await.unwrap();
        cowfs_ioctl_mounted(
            &fs,
            &root,
            ioctl::COWFS_IOC_SNAPSHOT,
            br#"{"name":"first"}"#,
        )
        .await
        .unwrap();
        let root_before = fs.current_head().root;
        p.packs.reset_counters();
        p.lost.set(true);
        fs.write_at(&fd, &[77; 128], WriteAt::Offset(66666))
            .await
            .unwrap();
        fs.sync_data(&fd).await.unwrap();
        assert_eq!(p.queries.get(), 1);
        assert_eq!(fs.current_head().epoch, 2);
        assert_eq!(p.packs.pack_writes(), 1);
        assert!(p.packs.bytes_written() < 128 * 1024);
        assert_eq!(contents(&ro, "big", bytes.len()).await, bytes);
        bytes[66666..66794].fill(77);
        ro.refresh_ro().await.unwrap();
        assert_eq!(contents(&ro, "big", bytes.len()).await, bytes);
        let cold = p.mount("work", CowFsOpenMode::ReadOnly, false).await;
        assert_eq!(contents(&cold, "big", bytes.len()).await, bytes);
        let (_, cloned) = fs
            .create(&root, &fs.root(), "clone", 0o644, &opts)
            .await
            .unwrap();
        fs.reflink(&root, &fd, &cloned).await.unwrap();
        fs.sync_all(&cloned).await.unwrap();
        assert_eq!(p.packs.pack_writes(), 1);
        let source = fs.clone_source(&fd).await.unwrap();
        fs.reflink_range(
            &source,
            &cloned,
            abi::volume::FileCloneRangeReq {
                src_fd: 0,
                src_offset: 65002,
                src_length: 131072,
                dest_offset: 17,
            },
        )
        .await
        .unwrap();
        let cloned_bytes = contents(&fs, "clone", bytes.len()).await;
        assert_eq!(&cloned_bytes[17..131089], &bytes[65002..196074]);
        drop(source);
        let writes_before_fork = p.packs.pack_writes();
        cowfs_ioctl_mounted(
            &fs,
            &root,
            ioctl::COWFS_IOC_FORK,
            br#"{"snapshot":"first","new_volume":"fork"}"#,
        )
        .await
        .unwrap();
        let fork = p.mount("fork", CowFsOpenMode::ReadOnly, false).await;
        assert_eq!(fork.current_head().root, root_before);
        assert_eq!(p.packs.pack_writes(), writes_before_fork);
        let report: CowfsFsckResp = serde_json::from_slice(
            &cowfs_ioctl_mounted(&fs, &root, ioctl::COWFS_IOC_FSCK, b"{}")
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(report.ok, "{report:?}");
        let info: CowfsInfoResp = serde_json::from_slice(
            &cowfs_ioctl_mounted(&fs, &root, ioctl::COWFS_IOC_INFO, b"")
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(info.writer_model, abi::contract::WriterModel::Fenced);
        fs.release(&fd).await.unwrap();
        fs.release(&cloned).await.unwrap();
        for view in [fork, cold, ro, fs] {
            view.close_clean().await.unwrap();
        }
    })
    .unwrap();
}
#[test]
fn self_fence_is_relative_to_renewal_send_and_prevents_every_put() {
    now_or_never(async {
        let p = Rc::new(Peer::default());
        let fs = p
            .mount(
                "clock",
                CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                true,
            )
            .await;
        p.time.set(20);
        fs.renew_lease().await.unwrap();
        let mut builder = PackBuilder::new();
        let bytes = vec![42u8; 65536];
        builder.push(cowtree::sha384(&bytes), &bytes).unwrap();
        let pack = builder.finish().unwrap().pop().unwrap();
        p.time.set(69);
        fs.pack_store_rc()
            .write_pack(&pack.pack_id, &pack.bytes)
            .await
            .unwrap();
        p.time.set(70);
        assert_eq!(
            fs.pack_store_rc()
                .write_pack(&pack.pack_id, &pack.bytes)
                .await,
            Err(Errno::ESTALE)
        );
        assert_eq!(fs.sync_fs(&Cred::root()).await, Err(Errno::ESTALE));
        assert_eq!(
            fs.mkdir(&Cred::root(), &fs.root(), "stale", 0o700)
                .await
                .err(),
            Some(Errno::ESTALE)
        );
        assert_eq!(p.puts.get(), 1);
    })
    .unwrap();
}

async fn writer(p: &Rc<Peer>, volume: &str) -> Rc<Mount> {
    p.mount(
        volume,
        CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
        true,
    )
    .await
}

#[test]
fn a_slow_pack_upload_allows_multiple_renewals() {
    now_or_never(async {
        let p = Rc::new(Peer::default());
        let fs = writer(&p, "slow").await;
        let cred = Cred::root();
        let opts = *OpenOptions::new().read(true).write(true).create_new(true);
        let (_, fd) = fs
            .create(&cred, &fs.root(), "file", 0o644, &opts)
            .await
            .unwrap();
        fs.write_at(&fd, &[42; 65536], WriteAt::Offset(0))
            .await
            .unwrap();
        p.hold_upload.set(true);
        let mut sync = fs.sync_all(&fd);
        assert!(now_or_never(&mut sync).is_none());
        for t in [20, 40, 60, 80] {
            p.time.set(t);
            fs.renew_lease().await.unwrap();
        }
        p.hold_upload.set(false);
        sync.await.unwrap();
        assert_eq!(fs.current_head().epoch, 1);
        fs.release(&fd).await.unwrap();
        fs.close_clean().await.unwrap();
    })
    .unwrap();
}

#[test]
fn uncertain_receipt_reconciles_after_takeover_and_aborted_eio_restages() {
    now_or_never(async {
        let p = Rc::new(Peer::default());
        let fs = writer(&p, "receipts").await;
        let cred = Cred::root();
        fs.mkdir(&cred, &fs.root(), "dirty", 0o755).await.unwrap();
        p.abort_io.set(true);
        assert_eq!(fs.sync_fs(&cred).await, Err(Errno::EIO));
        fs.sync_fs(&cred).await.unwrap();
        fs.mkdir(&cred, &fs.root(), "also-dirty", 0o755)
            .await
            .unwrap();
        p.lost.set(true);
        p.status_offline.set(true);
        assert_eq!(fs.sync_fs(&cred).await, Err(Errno::EIO));
        assert_eq!(fs.current_head().epoch, 1);
        let successor = p
            .mount(
                "receipts",
                CowFsOpenMode::ReadWrite(WriterMode::ForceTakeover),
                false,
            )
            .await;
        assert_eq!(fs.renew_lease().await, Err(Errno::ESTALE));
        assert!(!fs.lease_status().held);
        p.status_offline.set(false);
        fs.sync_fs(&cred).await.unwrap();
        assert_eq!(fs.current_head().root, successor.current_head().root);
        assert_eq!(fs.current_head().epoch, 2);
        fs.close_clean().await.unwrap();
        successor.close_clean().await.unwrap();
    })
    .unwrap();
}

#[test]
fn pending_commit_stays_uncertain_until_authority_confirms_expiry() {
    now_or_never(async {
        let p = Rc::new(Peer::default());
        let fs = writer(&p, "pending").await;
        let cred = Cred::root();
        fs.mkdir(&cred, &fs.root(), "retained", 0o755)
            .await
            .unwrap();
        p.drop_before_publish.set(true);
        assert_eq!(fs.sync_fs(&cred).await, Err(Errno::EIO));
        p.time.set(51);
        assert_eq!(fs.sync_fs(&cred).await, Err(Errno::EIO));
        p.time.set(61);
        assert_eq!(fs.sync_fs(&cred).await, Err(Errno::ESTALE));
        fs.fork_volume(None, cowtree::VolumeId("rescued".into()), false)
            .await
            .unwrap();
        let ro = p.mount("rescued", CowFsOpenMode::ReadOnly, false).await;
        ro.lookup(&cred, &ro.root(), "retained").await.unwrap();
        ro.close_clean().await.unwrap();
        fs.close_clean().await.unwrap();
    })
    .unwrap();
}

#[test]
fn metadata_larger_than_control_body_stages_in_bounded_requests() {
    now_or_never(async {
        let p = Rc::new(Peer::default());
        let fs = writer(&p, "metadata").await;
        let cred = Cred::root();
        let root = fs.root();
        let data = vec![211; 2048];
        for i in 0..1500 {
            let dir = fs
                .mkdir(&cred, &root, &format!("dir{i:04}"), 0o755)
                .await
                .unwrap();
            fs.setxattr(
                &cred,
                &dir.handle,
                "user.data",
                &data,
                abi::fs::XattrFlags::CREATE,
            )
            .await
            .unwrap();
        }
        fs.sync_fs(&cred).await.unwrap();
        assert!(p.staged_bytes.get() > abi::remote_volume::CONTROL_BODY_MAX);
        assert!(p.stage_batches.get() > 4);
        let ro = p.mount("metadata", CowFsOpenMode::ReadOnly, false).await;
        let dir = ro.lookup(&cred, &ro.root(), "dir1499").await.unwrap();
        assert_eq!(
            ro.getxattr(&cred, &dir.handle, "user.data").await.unwrap(),
            data
        );
        ro.close_clean().await.unwrap();
        fs.close_clean().await.unwrap();
    })
    .unwrap();
}

#[test]
fn fenced_dirty_overlay_can_be_rescued_on_a_fork() {
    now_or_never(async {
        let p = Rc::new(Peer::default());
        let fs = writer(&p, "source").await;
        let cred = Cred::root();
        let opts = *OpenOptions::new().read(true).write(true).create_new(true);
        let (_, fd) = fs
            .create(&cred, &fs.root(), "rescue", 0o644, &opts)
            .await
            .unwrap();
        let bytes = vec![198; 65536];
        fs.write_at(&fd, &bytes, WriteAt::Offset(0)).await.unwrap();
        p.hold_upload.set(true);
        let mut upload = fs.sync_all(&fd);
        assert!(now_or_never(&mut upload).is_none());
        let successor = p
            .mount(
                "source",
                CowFsOpenMode::ReadWrite(WriterMode::ForceTakeover),
                false,
            )
            .await;
        assert_eq!(fs.renew_lease().await, Err(Errno::ESTALE));
        let mut fork = Box::pin(fs.fork_volume(None, cowtree::VolumeId("recovered".into()), false));
        assert!(now_or_never(&mut fork).is_none());
        p.hold_upload.set(false);
        assert_eq!(upload.await, Err(Errno::ESTALE));
        fork.await.unwrap();
        let view = p.mount("recovered", CowFsOpenMode::ReadOnly, false).await;
        assert_eq!(contents(&view, "rescue", bytes.len()).await, bytes);
        assert!(
            successor
                .lookup(&cred, &successor.root(), "rescue")
                .await
                .is_err()
        );
        view.close_clean().await.unwrap();
        fs.close_clean().await.unwrap();
        successor.close_clean().await.unwrap();
    })
    .unwrap();
}

#[test]
fn receive_uses_isolated_writer_for_new_and_existing_destinations() {
    use os_cowfs::{CowFsVolumeDevice, SliceSource, VecSink};
    use vfs::vblk::VolumeDevice;
    now_or_never(async {
        let p = Rc::new(Peer::default());
        let fs = writer(&p, "source").await;
        let existing = writer(&p, "existing").await;
        existing.close_clean().await.unwrap();
        let cred = Cred::root();
        fs.mkdir(&cred, &fs.root(), "export", 0o755).await.unwrap();
        fs.sync_fs(&cred).await.unwrap();
        let source = fs.current_head();
        let dev = CowFsVolumeDevice::from_mounted(fs.clone());
        let mut stream = VecSink::default();
        os_cowfs::send_snapshot(
            &*fs.head_store_rc(),
            &*fs.pack_store_rc(),
            &source.volume,
            None,
            "@",
            None,
            false,
            &mut stream,
        )
        .await
        .unwrap();
        for volume in ["new", "existing"] {
            let request = abi::volume::CowfsReceiveReq {
                target_volume: Some(volume.into()),
                snapshot_name: Some("imported".into()),
                stream_fd: 0,
            };
            let mut input = SliceSource::new(&stream.0);
            let mut importing = dev.cowfs_receive(&request, &mut input);
            p.hold_nodes.set(true);
            assert!(now_or_never(&mut importing).is_none());
            for _ in 0..4 {
                p.tick(20).await;
                fs.renew_lease().await.unwrap();
            }
            p.hold_nodes.set(false);
            importing.await.unwrap();
            let view = p
                .mount(volume, CowFsOpenMode::Snapshot("imported".into()), false)
                .await;
            view.lookup(&cred, &view.root(), "export").await.unwrap();
            view.close_clean().await.unwrap();
            fs.renew_lease().await.unwrap();
            assert_eq!(fs.current_head().fence, source.fence);
            fs.mkdir(&cred, &fs.root(), volume, 0o755).await.unwrap();
            fs.sync_fs(&cred).await.unwrap();
        }
        fs.close_clean().await.unwrap();
    })
    .unwrap();
}

#[test]
fn durable_close_preserves_dirty_mount_for_retry() {
    now_or_never(async {
        let p = Rc::new(Peer::default());
        let fs = writer(&p, "shutdown").await;
        let cred = Cred::root();
        fs.mkdir(&cred, &fs.root(), "persist", 0o755).await.unwrap();
        p.abort_io.set(true);
        assert_eq!(fs.close_clean().await, Err(Errno::EIO));
        assert!(!fs.is_closed());
        fs.renew_lease().await.unwrap();
        fs.close_clean().await.unwrap();
        assert!(fs.is_closed());
        let next = p
            .mount(
                "shutdown",
                CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                false,
            )
            .await;
        next.lookup(&cred, &next.root(), "persist").await.unwrap();
        next.close_clean().await.unwrap();
    })
    .unwrap();
}

#[test]
fn incremental_send_and_fsck_keep_deleted_snapshots_alive_through_gc() {
    now_or_never(async {
        let p = Rc::new(Peer::default());
        let fs = writer(&p, "pinning").await;
        let cred = Cred::root();
        let root = fs.root();
        let opts = *OpenOptions::new().read(true).write(true).create_new(true);
        let (_, fd) = fs.create(&cred, &root, "file", 0o644, &opts).await.unwrap();
        fs.write_at(&fd, &[1; 65536], WriteAt::Offset(0))
            .await
            .unwrap();
        let parent = fs.create_snapshot("parent").await.unwrap();
        fs.write_at(&fd, &[2; 65536], WriteAt::Offset(0))
            .await
            .unwrap();
        let target = fs.create_snapshot("target").await.unwrap();
        fs.write_at(&fd, &[3; 65536], WriteAt::Offset(0))
            .await
            .unwrap();
        fs.sync_all(&fd).await.unwrap();
        fs.release(&fd).await.unwrap();

        let heads = fs.head_store_rc();
        let packs = fs.pack_store_rc();
        let volume = fs.volume_id();
        let mut stream = os_cowfs::VecSink::default();
        let mut send = Box::pin(os_cowfs::send_snapshot(
            &*heads,
            &*packs,
            volume,
            None,
            "target",
            Some("parent"),
            false,
            &mut stream,
        ));
        let mut check = Box::pin(cowfs_ioctl_mounted(
            &fs,
            &cred,
            ioctl::COWFS_IOC_FSCK,
            br#"{"snapshot":"target"}"#,
        ));
        p.hold_nodes.set(true);
        assert!(now_or_never(&mut send).is_none());
        assert!(now_or_never(&mut check).is_none());
        assert_eq!(p.pin_count(), 3);
        fs.delete_snapshot("parent").await.unwrap();
        fs.delete_snapshot("target").await.unwrap();
        for _ in 0..8 {
            p.tick(20).await;
            fs.renew_lease().await.unwrap();
        }
        assert_eq!(p.pin_count(), 3);
        os_cowfs::collect_garbage(
            &p.heads,
            &p.packs,
            vfs::Timespec {
                sec: 10000,
                nsec: 0,
            },
        )
        .await
        .unwrap();
        p.hold_nodes.set(false);
        let sent = send.await.unwrap();
        assert_eq!(sent.parent_root, Some(cowtree::digest_to_hex(&parent.root)));
        assert_eq!(sent.root, cowtree::digest_to_hex(&target.root));
        assert!(sent.blocks_sent > 0);
        let checked: CowfsFsckResp = serde_json::from_slice(&check.await.unwrap()).unwrap();
        assert!(checked.ok && checked.packs_verified > 0);
        assert_eq!(checked.root, sent.root);
        assert_eq!(p.pin_count(), 0);
        fs.close_clean().await.unwrap();
    })
    .unwrap();
}

#[test]
fn expired_reader_repins_only_its_original_root() {
    now_or_never(async {
        let p = Rc::new(Peer::default());
        let fs = writer(&p, "reader").await;
        let ro = p.mount("reader", CowFsOpenMode::ReadOnly, false).await;
        let cred = Cred::root();
        use vfs::vblk::VolumeDevice;
        let device = os_cowfs::CowFsVolumeDevice::from_mounted(ro.clone());
        assert!(device.blk_lease().await.unwrap().held);
        p.tick(121).await;
        let expired = device.blk_lease().await.unwrap();
        assert!(!expired.held && expired.expired);
        assert_eq!(expired.lease_expires_at, Some(120));
        ro.renew_ro_pin().await.unwrap();
        assert!(device.blk_lease().await.unwrap().held);
        assert_eq!(p.pin_count(), 1);
        let next = p
            .mount(
                "reader",
                CowFsOpenMode::ReadWrite(WriterMode::ForceTakeover),
                false,
            )
            .await;
        next.mkdir(&cred, &next.root(), "new", 0o755).await.unwrap();
        next.sync_fs(&cred).await.unwrap();
        next.close_clean().await.unwrap();
        p.tick(121).await;
        assert_eq!(ro.renew_ro_pin().await, Err(Errno::ESTALE));
        let lost = device.blk_lease().await.unwrap();
        assert!(!lost.held && lost.fenced && lost.expired);
        assert_eq!(
            ro.lookup(&cred, &ro.root(), "new").await.err(),
            Some(Errno::ESTALE)
        );
        ro.close_clean().await.unwrap();
        fs.close_clean().await.unwrap();
    })
    .unwrap();
}

#[test]
fn recovery_pin_keeps_superseded_base_past_grace() {
    now_or_never(async {
        let p = Rc::new(Peer::default());
        let fs = writer(&p, "recovery-pin").await;
        let cred = Cred::root();
        fs.mkdir(&cred, &fs.root(), "base", 0o755).await.unwrap();
        fs.sync_fs(&cred).await.unwrap();
        fs.mkdir(&cred, &fs.root(), "dirty", 0o755).await.unwrap();
        let next = p
            .mount(
                "recovery-pin",
                CowFsOpenMode::ReadWrite(WriterMode::ForceTakeover),
                false,
            )
            .await;
        assert_eq!(fs.renew_lease().await, Err(Errno::ESTALE));
        next.mkdir(&cred, &next.root(), "successor", 0o755)
            .await
            .unwrap();
        next.sync_fs(&cred).await.unwrap();
        for _ in 0..32 {
            p.tick(20).await;
            next.renew_lease().await.unwrap();
            assert_eq!(fs.renew_lease().await, Err(Errno::ESTALE));
        }
        use cowtree::HeadStore;
        next.head_store_rc().run_server_gc().await.unwrap();
        fs.fork_volume(None, cowtree::VolumeId("rescue".into()), false)
            .await
            .unwrap();
        let ro = p.mount("rescue", CowFsOpenMode::ReadOnly, false).await;
        for name in ["base", "dirty"] {
            ro.lookup(&cred, &ro.root(), name).await.unwrap();
        }
        assert_eq!(
            ro.lookup(&cred, &ro.root(), "successor").await.err(),
            Some(Errno::ENOENT)
        );
        for mount in [ro, fs, next] {
            mount.close_clean().await.unwrap();
        }
    })
    .unwrap();
}

#[test]
fn rejected_upload_and_staging_immediately_clear_writer_lease() {
    use cowtree::HeadStore;
    now_or_never(async {
        let p = Rc::new(Peer::default());
        for volume in ["put", "stage"] {
            let fs = writer(&p, volume).await;
            let next = p
                .mount(
                    volume,
                    CowFsOpenMode::ReadWrite(WriterMode::ForceTakeover),
                    false,
                )
                .await;
            let result = if volume == "put" {
                let mut builder = PackBuilder::new();
                builder.push(cowtree::sha384(b"bytes"), b"bytes").unwrap();
                let pack = builder.finish().unwrap().pop().unwrap();
                fs.pack_store_rc()
                    .write_pack(&pack.pack_id, &pack.bytes)
                    .await
                    .map(|_| ())
            } else {
                fs.head_store_rc()
                    .stage_objects(&[], &[], &[], vfs::Timespec { sec: 0, nsec: 0 })
                    .await
            };
            assert_eq!(result, Err(Errno::ESTALE));
            assert!(!fs.lease_status().held && fs.lease_status().fenced);
            assert_eq!(
                fs.mkdir(&Cred::root(), &fs.root(), "rejected", 0o700)
                    .await
                    .err(),
                Some(Errno::ESTALE)
            );
            fs.close_clean().await.unwrap();
            next.close_clean().await.unwrap();
        }
    })
    .unwrap();
}

#[test]
fn open_renews_writer_while_waiting_for_metadata() {
    now_or_never(async {
        let p = Rc::new(Peer::default());
        p.hold_nodes.set(true);
        let mut opening = Box::pin(writer(&p, "slow-open"));
        assert!(now_or_never(&mut opening).is_none());
        for _ in 0..5 {
            p.tick(20).await;
        }
        p.hold_nodes.set(false);
        let fs = opening.await;
        fs.mkdir(&Cred::root(), &fs.root(), "ready", 0o700)
            .await
            .unwrap();
        fs.close_clean().await.unwrap();
    })
    .unwrap();
}

#[test]
fn uncertain_subvolume_and_receive_replay_exact_publications() {
    use os_cowfs::{SliceSource, VecSink};
    now_or_never(async {
        let p = Rc::new(Peer::default());
        let fs = writer(&p, "changing").await;
        let cred = Cred::root();
        for create in [true, false] {
            p.lost.set(true);
            p.status_offline.set(true);
            let change = || async {
                if create {
                    fs.create_subvol("extra", 0o755).await
                } else {
                    fs.delete_subvol("extra").await
                }
            };
            assert_eq!(change().await, Err(Errno::EIO));
            p.time.set(p.time.get() + 1);
            p.status_offline.set(false);
            change().await.unwrap();
            assert_eq!(fs.has_subvol("extra"), create);
        }
        assert_eq!(fs.current_head().epoch, 2);
        let mut stream = VecSink::default();
        fs.mkdir(&cred, &fs.root(), "incoming", 0o755)
            .await
            .unwrap();
        fs.sync_fs(&cred).await.unwrap();
        os_cowfs::send_snapshot(
            &*fs.head_store_rc(),
            &*fs.pack_store_rc(),
            fs.volume_id(),
            None,
            "@",
            None,
            false,
            &mut stream,
        )
        .await
        .unwrap();
        for name in [None, Some("imported")] {
            let dest = writer(&p, name.unwrap_or("unnamed")).await;
            p.lost.set(true);
            p.status_offline.set(true);
            assert_eq!(
                dest.receive_into_mounted(name, &mut SliceSource::new(&stream.0))
                    .await,
                Err(Errno::EIO)
            );
            p.time.set(p.time.get() + 1);
            p.status_offline.set(false);
            let result = dest
                .receive_into_mounted(name, &mut SliceSource::new(&stream.0))
                .await
                .unwrap();
            assert_eq!(result.epoch, 1);
            assert_eq!(dest.current_head().root, fs.current_head().root);
            dest.lookup(&cred, &dest.root(), "incoming").await.unwrap();
            dest.close_clean().await.unwrap();
        }
        let dest = writer(&p, "aborted-receive").await;
        p.abort_io.set(true);
        assert_eq!(
            dest.receive_into_mounted(None, &mut SliceSource::new(&stream.0))
                .await,
            Err(Errno::EIO)
        );
        p.time.set(p.time.get() + 1);
        let retry = dest
            .receive_into_mounted(None, &mut SliceSource::new(&stream.0))
            .await
            .unwrap();
        assert_eq!(retry.epoch, 1);
        dest.close_clean().await.unwrap();
        fs.close_clean().await.unwrap();
    })
    .unwrap();
}

#[test]
fn signed_out_clean_mounts_close_and_dirty_writes_remain_retryable() {
    now_or_never(async {
        let p = Rc::new(Peer::default());
        let rw = writer(&p, "clean").await;
        let ro = p.mount("clean", CowFsOpenMode::ReadOnly, false).await;
        let dirty = writer(&p, "dirty").await;
        dirty
            .mkdir(&Cred::root(), &dirty.root(), "keep", 0o700)
            .await
            .unwrap();
        p.signed_out.set(true);
        assert_eq!(dirty.close_clean().await, Err(Errno::EACCES));
        for fs in [rw, ro] {
            fs.close_clean().await.unwrap();
            assert!(fs.is_closed());
        }
        assert!(!dirty.is_closed());
        p.signed_out.set(false);
        dirty.close_clean().await.unwrap();
    })
    .unwrap();
}

#[test]
fn mounting_snapshot_device_repins_exact_root_after_name_reuse() {
    use vfs::vblk::VolumeDevice;
    now_or_never(async {
        let p = Rc::new(Peer::default());
        let fs = writer(&p, "snapdev").await;
        fs.create_snapshot("daily").await.unwrap();
        let ro = p
            .mount("snapdev", CowFsOpenMode::Snapshot("daily".into()), false)
            .await;
        let dev = os_cowfs::CowFsVolumeDevice::from_mounted(ro.clone());
        fs.delete_snapshot("daily").await.unwrap();
        fs.mkdir(&Cred::root(), &fs.root(), "new", 0o755)
            .await
            .unwrap();
        fs.create_snapshot("daily").await.unwrap();
        let alias = p
            .mount(
                "snapdev",
                CowFsOpenMode::Pinned {
                    head: dev.pinned_remote_head().unwrap(),
                    snapshot: Some("daily".into()),
                },
                false,
            )
            .await;
        assert_eq!(alias.current_head().root, ro.current_head().root);
        assert_ne!(alias.current_head().root, fs.current_head().root);
        let fork = alias
            .fork_volume(None, cowtree::VolumeId("alias-fork".into()), false)
            .await
            .unwrap();
        assert_eq!(fork.root, ro.current_head().root);
        for mount in [ro, alias, fs] {
            mount.close_clean().await.unwrap();
        }
    })
    .unwrap();
}

#[test]
fn r7_h23_mounted_remote_tar_dry_run_and_staging_preserve_live_writer_fence() {
    use cowtree::HeadStore;
    use os_cowfs::CowFsConfig;
    use os_cowfs::oci_tar::{
        OciTarImportOptions, OciTarLayerInput, import_oci_tar_layers_into_mounted,
    };

    now_or_never(async {
        let p = Rc::new(Peer::default());
        let fs = writer(&p, "live-remote").await;
        let cred = Cred::root();
        let clock: Rc<dyn Fn() -> vfs::Timespec> = {
            let p = Rc::clone(&p);
            Rc::new(move || vfs::Timespec {
                sec: p.time.get(),
                nsec: 0,
            })
        };

        // Build a tar archive with an out-of-line payload (> 2 KiB) so staging performs a real
        // remote `PUT /api/volumes/packs/<id>` under its own scoped writer fence.
        let payload = vec![0x5a_u8; 4096];
        let mut tb = tar::Builder::new(Vec::new());
        let mut hdr = tar::Header::new_gnu();
        hdr.set_entry_type(tar::EntryType::Regular);
        hdr.set_mode(0o644);
        hdr.set_size(payload.len() as u64);
        hdr.set_mtime(1_700_000_000);
        hdr.set_cksum();
        tb.append_data(&mut hdr, "etc/remote-payload.bin", payload.as_slice())
            .unwrap();
        let archive = tb.into_inner().unwrap();

        let live_store = fs.head_store_rc();
        let head_before = fs.current_head();
        let fixed_ts = 1_700_000_555u64;

        // 1. Remote dry-run stages into an isolated scoped volume without mutating live mount
        //    volume ID, head, epoch, or writer fence.
        let dry = import_oci_tar_layers_into_mounted(
            &fs,
            &[OciTarLayerInput {
                bytes: &archive,
                expected_diff_id: None,
            }],
            &OciTarImportOptions {
                stage_timestamp_secs: Some(fixed_ts),
                dry_run: true,
                ..Default::default()
            },
            Some("ignored-snap"),
            CowFsConfig::remote(Rc::clone(&clock)),
        )
        .await
        .unwrap();
        assert_eq!(dry.volume, "live-remote");
        assert_eq!(fs.volume_id().0, "live-remote");
        assert_eq!(fs.current_head(), head_before);
        assert!(live_store.check_writer_deadline().is_ok());
        assert_eq!(p.heads.list_volumes().await.unwrap().len(), 1);

        // 2. Rejected guarded staging (`ESTALE`) also leaves live volume ID, head, and writer
        //    fence untouched and cleans up its temporary staging volume.
        let wrong_root = cowtree::Digest::from_hex(&"cc".repeat(48)).unwrap();
        let err = import_oci_tar_layers_into_mounted(
            &fs,
            &[OciTarLayerInput {
                bytes: &archive,
                expected_diff_id: None,
            }],
            &OciTarImportOptions {
                expected_root_digest: Some(wrong_root),
                stage_timestamp_secs: Some(fixed_ts),
                ..Default::default()
            },
            Some("bad-snap"),
            CowFsConfig::remote(Rc::clone(&clock)),
        )
        .await
        .unwrap_err();
        assert_eq!(err, Errno::ESTALE);
        assert_eq!(fs.volume_id().0, "live-remote");
        assert_eq!(fs.current_head(), head_before);
        assert!(live_store.check_writer_deadline().is_ok());
        assert_eq!(p.heads.list_volumes().await.unwrap().len(), 1);

        // 3. Live lease renewal (`Op::Renew`) and subsequent out-of-line pack write (`PUT` with
        //    `X-OS-Volume`, `X-OS-Incarnation`, `X-OS-Fence`) + commit on the live mount succeed!
        p.tick(20).await;
        assert!(live_store.check_writer_deadline().is_ok());
        let puts_before = p.puts.get();
        let live_data = vec![0x33_u8; 4096];
        let mut opts = OpenOptions::new();
        opts.write(true).create(true);
        let (_, fd) = fs
            .create(&cred, &fs.root(), "after-dry-run.bin", 0o644, &opts)
            .await
            .unwrap();
        fs.write_at(&fd, &live_data, WriteAt::Offset(0))
            .await
            .unwrap();
        fs.release(&fd).await.unwrap();
        let post_write_head = fs.commit_tx_group().await.unwrap();
        assert_eq!(post_write_head.volume.0, "live-remote");
        assert_eq!(post_write_head.epoch, head_before.epoch + 1);
        assert_eq!(post_write_head.incarnation, head_before.incarnation);
        assert_eq!(post_write_head.fence, head_before.fence);
        assert!(p.puts.get() > puts_before);

        // 4. Re-preview against the updated head and adopt with matching `expected_root_digest`.
        let dry2 = import_oci_tar_layers_into_mounted(
            &fs,
            &[OciTarLayerInput {
                bytes: &archive,
                expected_diff_id: None,
            }],
            &OciTarImportOptions {
                stage_timestamp_secs: Some(fixed_ts),
                dry_run: true,
                ..Default::default()
            },
            None,
            CowFsConfig::remote(Rc::clone(&clock)),
        )
        .await
        .unwrap();
        let expected = cowtree::Digest::from_hex(&dry2.root).unwrap();
        let adopted = import_oci_tar_layers_into_mounted(
            &fs,
            &[OciTarLayerInput {
                bytes: &archive,
                expected_diff_id: None,
            }],
            &OciTarImportOptions {
                expected_root_digest: Some(expected),
                stage_timestamp_secs: Some(fixed_ts),
                ..Default::default()
            },
            Some("ok-snap"),
            CowFsConfig::remote(Rc::clone(&clock)),
        )
        .await
        .unwrap();
        assert_eq!(adopted.root, dry2.root);
        assert_eq!(fs.current_head().root, expected);
        assert_eq!(fs.volume_id().0, "live-remote");
        assert!(live_store.check_writer_deadline().is_ok());
        assert_eq!(p.heads.list_volumes().await.unwrap().len(), 1);
        assert_eq!(contents(&fs, "after-dry-run.bin", live_data.len()).await, live_data);
        fs.close_clean().await.unwrap();
    })
    .unwrap();
}

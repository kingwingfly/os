//! Adversarial & property test suites for `os-cowfs` storage engines:
//! 1. `gpt_corrupt_truncated_and_valid_crc_semantic_attacks`
//! 2. `gpt_plan_and_apply_partitions_prng_property_and_backup_relocation`
//! 3. `block_store_grow_to_boundaries_512_4096_and_fault_injection`
//! 4. `oci_snapshot_nodepack_and_blockdir_adversarial_fuzz`
//! 5. `archive_pack_malicious_oscowa2_and_cowpack_limits`
//! 6. `send_recv_malicious_oscows2_ledger_and_stream_attacks`

use abi::Errno;
use abi::fs::{OpenOptions, Timespec, WriteAt};
use cowtree::archive::ArchiveWriter;
use cowtree::memory::{MemoryHeadStore, MemoryPackStore};
use cowtree::stream::{
    FRAME_BLOCK, FRAME_END, FRAME_NODE, STREAM_FLAG_INCREMENTAL, STREAM_MAGIC, STREAM_VERSION,
    StreamDecoder, StreamEncoder, StreamEvent, StreamHeader,
};
use cowtree::{
    COWFS_FORMAT_VERSION, CasDigest, CommitRequest, Digest, EXTENT_MAX_BYTES, ForkRequest,
    HeadStore, NODE_MAX_BYTES, Node, PACK_ENC_FRAMING_BYTES, PACK_FLAG_ENC_AES256GCM, PackId,
    PackStore, ReceiveCommitRequest, RootObject, VolumeId, WriterLease, WriterLockGuard,
    WriterMode, sha384,
};
use os_cowfs::oci_snapshot::decode_blockdir_with_mode;
use os_cowfs::{
    ArchiveHeadStore, BLOCK_STORE_MIN_BYTES, BLOCKDIR_MAGIC, BlockBacking, BlockStore,
    CowFs, CowFsConfig, CowFsOpenMode, CowPackEntry, CowPackEntryKind, CowPackLimits,
    CowPackOptions, GPT_ALIGN_LBAS, GPT_ATTR_FACTORY_RESET, GPT_ATTR_READ_ONLY,
    GPT_BLOCK_ALIGN_LBAS, GPT_ENTRY_ARRAY_LBAS, GPT_ENTRY_COUNT, GPT_ENTRY_SIZE,
    GPT_FIRST_USABLE_LBA, GPT_HEADER_SIZE, GPT_MIN_DISK_LBAS, GPT_SECTOR_SIZE, GPT_TYPE_ESP,
    GPT_TYPE_HOME, GPT_TYPE_LINUX_GENERIC, GPT_TYPE_ROOT, GPT_TYPE_SWAP, GPT_TYPE_USR,
    GPT_TYPE_VAR, GptDisk, GptGuid, GptPartitionSpec, GptPlanAction, MemBlockBacking,
    NODEPACK_MAGIC, ReceiveTarget, SliceArchiveReader, SliceBlockBacking, SliceSource,
    StreamSource, VecSink, crc32_ieee, decode_blockdir, decode_nodepack, encode_blockdirs,
    encode_nodepacks, format_block_store, open_archive_cowfs, open_block_store,
    pack_entries_to_cowpack_vec, receive_snapshot, send_snapshot, verify_snapshot, verify_volume,
};
use sha2::{Digest as _, Sha384};
use std::cell::Cell;
use std::collections::{BTreeMap, HashSet};
use std::future::Future;
use std::io::Cursor;
use std::rc::Rc;
use vfs::{BoxFuture, Cred, Filesystem, now_or_never};

const MIB: u64 = 1024 * 1024;

#[derive(Clone, Debug)]
struct SplitMix64(u64);

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, upper: usize) -> usize {
        if upper <= 1 {
            0
        } else {
            (self.next_u64() % upper as u64) as usize
        }
    }

    fn next_u64_range(&mut self, lo: u64, hi_incl: u64) -> u64 {
        if hi_incl <= lo {
            lo
        } else {
            lo + (self.next_u64() % (hi_incl - lo + 1))
        }
    }

    fn next_bool(&mut self) -> bool {
        self.next_u64() & 1 == 1
    }

    fn fill_bytes(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }
}

fn run<F: Future>(fut: F) -> F::Output {
    now_or_never(fut).expect("local cowfs test future must resolve synchronously")
}

fn clock_at(sec: u64) -> os_cowfs::CowFsClock {
    let t = Cell::new(sec);
    Rc::new(move || {
        let next = t.get() + 1;
        t.set(next);
        Timespec { sec: next, nsec: 0 }
    })
}

fn test_guid(seed: u8) -> GptGuid {
    GptGuid::from_bytes([
        seed,
        seed.wrapping_mul(3).wrapping_add(1),
        0x22,
        0x33,
        0x44,
        0x55,
        0x46,
        0x77,
        0x88,
        0x99,
        0xaa,
        0xbb,
        0xcc,
        0xdd,
        0xee,
        seed.wrapping_add(0x11),
    ])
}

/// Recompute the IEEE CRC32 stored at `[16..20]` of the GPT header sector at `hdr_lba`.
fn resign_gpt_header(raw: &mut [u8], hdr_lba: u64) {
    let off = (hdr_lba * GPT_SECTOR_SIZE) as usize;
    let hdr_size = u32::from_le_bytes(raw[off + 12..off + 16].try_into().unwrap()) as usize;
    let crc_len = hdr_size.min(GPT_SECTOR_SIZE as usize);
    raw[off + 16..off + 20].fill(0);
    let crc = crc32_ieee(&raw[off..off + crc_len]);
    raw[off + 16..off + 20].copy_from_slice(&crc.to_le_bytes());
}

/// Recompute partition-array CRC32 in both headers and resign both primary & backup headers.
fn resign_both_gpt_headers_and_arrays(raw: &mut [u8], backup_lba: u64) {
    let array_len = (GPT_ENTRY_COUNT * GPT_ENTRY_SIZE) as usize;
    let p_arr_off = (2 * GPT_SECTOR_SIZE) as usize;
    let b_arr_off = ((backup_lba - GPT_ENTRY_ARRAY_LBAS) * GPT_SECTOR_SIZE) as usize;
    let p_crc = crc32_ieee(&raw[p_arr_off..p_arr_off + array_len]);
    let b_crc = crc32_ieee(&raw[b_arr_off..b_arr_off + array_len]);
    let p_off = GPT_SECTOR_SIZE as usize;
    let b_off = (backup_lba * GPT_SECTOR_SIZE) as usize;
    raw[p_off + 88..p_off + 92].copy_from_slice(&p_crc.to_le_bytes());
    raw[b_off + 88..b_off + 92].copy_from_slice(&b_crc.to_le_bytes());
    resign_gpt_header(raw, 1);
    resign_gpt_header(raw, backup_lba);
}

fn make_base_gpt_image() -> (Vec<u8>, u64) {
    let disk_bytes = 16 * MIB;
    let last_lba = (disk_bytes / GPT_SECTOR_SIZE) - 1;
    let mut disk = GptDisk::create_empty(disk_bytes, test_guid(1)).unwrap();
    disk.add_partition(GPT_TYPE_ESP, test_guid(2), 2048, 6143, 0, "ESP")
        .unwrap();
    disk.add_partition(
        GPT_TYPE_ROOT,
        test_guid(3),
        6144,
        14335,
        GPT_ATTR_READ_ONLY,
        "root-part",
    )
    .unwrap();
    let mut img = vec![0u8; disk_bytes as usize];
    disk.write_to(&mut Cursor::new(&mut img)).unwrap();
    (img, last_lba)
}

// ============================================================================
// Suite 1: GPT corrupt, truncated, and valid-CRC32 semantic attacks
// ============================================================================

#[test]
fn gpt_corrupt_truncated_and_valid_crc_semantic_attacks() {
    // 1. Truncated and unaligned backing images.
    for size in [
        0usize,
        1,
        511,
        512,
        1024,
        ((GPT_MIN_DISK_LBAS - 1) * GPT_SECTOR_SIZE) as usize,
        (GPT_MIN_DISK_LBAS * GPT_SECTOR_SIZE + 1) as usize,
        (GPT_MIN_DISK_LBAS * GPT_SECTOR_SIZE + 255) as usize,
    ] {
        let buf = vec![0u8; size];
        let res = GptDisk::open(&mut Cursor::new(&buf));
        let expected = if !(size as u64).is_multiple_of(GPT_SECTOR_SIZE) {
            Errno::EINVAL
        } else {
            Errno::EIO
        };
        assert_eq!(res, Err(expected), "unexpected result for size={size}");
    }

    let (base_img, last_lba) = make_base_gpt_image();
    let primary_off = GPT_SECTOR_SIZE as usize;
    let backup_off = (last_lba * GPT_SECTOR_SIZE) as usize;
    let p_arr_off = (2 * GPT_SECTOR_SIZE) as usize;
    let b_arr_off = ((last_lba - GPT_ENTRY_ARRAY_LBAS) * GPT_SECTOR_SIZE) as usize;
    assert!(GptDisk::open(&mut Cursor::new(&base_img)).is_ok());

    // 2. Protective MBR edge cases.
    {
        let mut img = base_img.clone();
        img[510] = 0x54;
        assert_eq!(GptDisk::open(&mut Cursor::new(&img)), Err(Errno::EIO));

        let mut img = base_img.clone();
        img[511] = 0xAB;
        assert_eq!(GptDisk::open(&mut Cursor::new(&img)), Err(Errno::EIO));

        // Moving 0xEE protective entry into MBR slot 1, 2, or 3 is accepted by parser spec.
        for slot in 1..4usize {
            let mut img = base_img.clone();
            let entry: [u8; 16] = img[446..462].try_into().unwrap();
            img[446..462].fill(0);
            let dst = 446 + slot * 16;
            img[dst..dst + 16].copy_from_slice(&entry);
            assert!(
                GptDisk::open(&mut Cursor::new(&img)).is_ok(),
                "0xEE protective entry in MBR slot {slot} should be accepted"
            );
        }

        // start_lba != 1 rejected.
        for bad_start in [0u32, 2u32, u32::MAX] {
            let mut img = base_img.clone();
            img[446 + 8..446 + 12].copy_from_slice(&bad_start.to_le_bytes());
            assert_eq!(
                GptDisk::open(&mut Cursor::new(&img)),
                Err(Errno::EIO),
                "bad MBR start_lba={bad_start}"
            );
        }

        // size_lba == 0 rejected.
        let mut img = base_img.clone();
        img[446 + 12..446 + 16].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(GptDisk::open(&mut Cursor::new(&img)), Err(Errno::EIO));

        // Non-0xEE type rejected.
        let mut img = base_img.clone();
        img[446 + 4] = 0x83;
        assert_eq!(GptDisk::open(&mut Cursor::new(&img)), Err(Errno::EIO));
    }

    // 3. Valid-CRC32 semantic primary header attacks.
    // header_size: {0, 91, 513} always rejected; {93, 100} rejected on primary/backup mismatch
    // and accepted when both headers agree with valid CRC over [..header_size].
    for bad_hsz in [0u32, 91, 513] {
        let mut img = base_img.clone();
        img[primary_off + 12..primary_off + 16].copy_from_slice(&bad_hsz.to_le_bytes());
        resign_gpt_header(&mut img, 1);
        assert_eq!(
            GptDisk::open(&mut Cursor::new(&img)),
            Err(Errno::EIO),
            "header_size={bad_hsz} must fail"
        );
    }
    for extended_hsz in [93u32, 100] {
        let mut mismatch = base_img.clone();
        mismatch[primary_off + 12..primary_off + 16].copy_from_slice(&extended_hsz.to_le_bytes());
        resign_gpt_header(&mut mismatch, 1);
        assert_eq!(
            GptDisk::open(&mut Cursor::new(&mismatch)),
            Err(Errno::EIO),
            "mismatched primary header_size={extended_hsz} must fail"
        );

        let mut matched = mismatch;
        matched[backup_off + 12..backup_off + 16].copy_from_slice(&extended_hsz.to_le_bytes());
        resign_gpt_header(&mut matched, last_lba);
        assert!(
            GptDisk::open(&mut Cursor::new(&matched)).is_ok(),
            "matching valid UEFI header_size={extended_hsz} should open cleanly"
        );
    }

    type ImgMutator<'a> = (&'a str, Box<dyn Fn(&mut [u8]) + 'a>);
    let primary_semantic_cases: Vec<ImgMutator<'_>> = vec![
        (
            "bad_revision",
            Box::new(move |img| {
                img[primary_off + 8..primary_off + 12]
                    .copy_from_slice(&0x0002_0000u32.to_le_bytes());
            }),
        ),
        (
            "nonzero_reserved",
            Box::new(move |img| {
                img[primary_off + 20..primary_off + 24].copy_from_slice(&1u32.to_le_bytes());
            }),
        ),
        (
            "my_lba_not_1",
            Box::new(move |img| {
                img[primary_off + 24..primary_off + 32].copy_from_slice(&2u64.to_le_bytes());
            }),
        ),
        (
            "zero_disk_guid",
            Box::new(move |img| {
                img[primary_off + 56..primary_off + 72].fill(0);
                img[backup_off + 56..backup_off + 72].fill(0);
            }),
        ),
        (
            "num_entries_0",
            Box::new(move |img| {
                img[primary_off + 80..primary_off + 84].copy_from_slice(&0u32.to_le_bytes());
                img[backup_off + 80..backup_off + 84].copy_from_slice(&0u32.to_le_bytes());
            }),
        ),
        (
            "num_entries_1025",
            Box::new(move |img| {
                img[primary_off + 80..primary_off + 84].copy_from_slice(&1025u32.to_le_bytes());
                img[backup_off + 80..backup_off + 84].copy_from_slice(&1025u32.to_le_bytes());
            }),
        ),
        (
            "entry_size_120",
            Box::new(move |img| {
                img[primary_off + 84..primary_off + 88].copy_from_slice(&120u32.to_le_bytes());
            }),
        ),
        (
            "entry_size_127",
            Box::new(move |img| {
                img[primary_off + 84..primary_off + 88].copy_from_slice(&127u32.to_le_bytes());
            }),
        ),
        (
            "entry_size_129",
            Box::new(move |img| {
                img[primary_off + 84..primary_off + 88].copy_from_slice(&129u32.to_le_bytes());
            }),
        ),
        (
            "entry_size_130",
            Box::new(move |img| {
                img[primary_off + 84..primary_off + 88].copy_from_slice(&130u32.to_le_bytes());
            }),
        ),
        (
            "partition_entry_lba_1",
            Box::new(move |img| {
                img[primary_off + 72..primary_off + 80].copy_from_slice(&1u64.to_le_bytes());
            }),
        ),
        (
            "primary_array_end_gt_first_usable",
            Box::new(move |img| {
                img[primary_off + 40..primary_off + 48].copy_from_slice(&33u64.to_le_bytes());
                img[backup_off + 40..backup_off + 48].copy_from_slice(&33u64.to_le_bytes());
            }),
        ),
        (
            "first_usable_gt_last_usable",
            Box::new(move |img| {
                img[primary_off + 40..primary_off + 48].copy_from_slice(&5000u64.to_le_bytes());
                img[primary_off + 48..primary_off + 56].copy_from_slice(&4000u64.to_le_bytes());
                img[backup_off + 40..backup_off + 48].copy_from_slice(&5000u64.to_le_bytes());
                img[backup_off + 48..backup_off + 56].copy_from_slice(&4000u64.to_le_bytes());
            }),
        ),
        (
            "alternate_lba_oob",
            Box::new(move |img| {
                img[primary_off + 32..primary_off + 40]
                    .copy_from_slice(&(last_lba + 1).to_le_bytes());
            }),
        ),
        (
            "alternate_lba_inside_usable",
            Box::new(move |img| {
                img[primary_off + 32..primary_off + 40].copy_from_slice(&10_000u64.to_le_bytes());
            }),
        ),
    ];

    for (label, mutate) in primary_semantic_cases {
        let mut img = base_img.clone();
        mutate(&mut img);
        resign_gpt_header(&mut img, 1);
        resign_gpt_header(&mut img, last_lba);
        assert_eq!(
            GptDisk::open(&mut Cursor::new(&img)),
            Err(Errno::EIO),
            "valid-CRC semantic attack `{label}` must be rejected"
        );
    }

    // 4. Backup header 9-field mismatch matrix + backup array divergence.
    let backup_mismatch_cases: Vec<ImgMutator<'_>> = vec![
        (
            "backup_my_lba",
            Box::new(move |img| {
                img[backup_off + 24..backup_off + 32]
                    .copy_from_slice(&(last_lba - 1).to_le_bytes());
            }),
        ),
        (
            "backup_alternate_lba",
            Box::new(move |img| {
                img[backup_off + 32..backup_off + 40].copy_from_slice(&2u64.to_le_bytes());
            }),
        ),
        (
            "backup_disk_guid",
            Box::new(move |img| {
                img[backup_off + 56] ^= 0xFF;
            }),
        ),
        (
            "backup_first_usable",
            Box::new(move |img| {
                img[backup_off + 40..backup_off + 48]
                    .copy_from_slice(&(GPT_FIRST_USABLE_LBA + 1).to_le_bytes());
            }),
        ),
        (
            "backup_last_usable",
            Box::new(move |img| {
                let cur = u64::from_le_bytes(img[backup_off + 48..backup_off + 56].try_into().unwrap());
                img[backup_off + 48..backup_off + 56].copy_from_slice(&(cur - 1).to_le_bytes());
            }),
        ),
        (
            "backup_num_entries",
            Box::new(move |img| {
                img[backup_off + 80..backup_off + 84].copy_from_slice(&64u32.to_le_bytes());
            }),
        ),
        (
            "backup_entry_size",
            Box::new(move |img| {
                img[backup_off + 84..backup_off + 88].copy_from_slice(&136u32.to_le_bytes());
            }),
        ),
        (
            "backup_array_crc32",
            Box::new(move |img| {
                img[backup_off + 88] ^= 0x01;
            }),
        ),
        (
            "backup_header_size",
            Box::new(move |img| {
                img[backup_off + 12..backup_off + 16]
                    .copy_from_slice(&(GPT_HEADER_SIZE + 8).to_le_bytes());
            }),
        ),
        (
            "backup_entry_lba_overlaps_usable",
            Box::new(move |img| {
                let last_usable =
                    u64::from_le_bytes(img[backup_off + 48..backup_off + 56].try_into().unwrap());
                img[backup_off + 72..backup_off + 80].copy_from_slice(&last_usable.to_le_bytes());
            }),
        ),
        (
            "backup_entry_array_overlaps_backup_header",
            Box::new(move |img| {
                img[backup_off + 72..backup_off + 80]
                    .copy_from_slice(&(last_lba - 5).to_le_bytes());
            }),
        ),
        (
            "backup_array_differs_from_primary",
            Box::new(move |img| {
                img[b_arr_off + 56] ^= 0x01;
            }),
        ),
    ];

    for (label, mutate) in backup_mismatch_cases {
        let mut img = base_img.clone();
        mutate(&mut img);
        resign_gpt_header(&mut img, last_lba);
        assert_eq!(
            GptDisk::open(&mut Cursor::new(&img)),
            Err(Errno::EIO),
            "backup mismatch `{label}` must fail"
        );
    }

    // 5. Valid-CRC32 partition entry attacks (applied identically to primary & backup arrays).
    let entry_size = GPT_ENTRY_SIZE as usize;
    let mutate_entry_both = |img: &mut [u8], slot: usize, f: &dyn Fn(&mut [u8])| {
        let p = p_arr_off + slot * entry_size;
        let b = b_arr_off + slot * entry_size;
        f(&mut img[p..p + entry_size]);
        f(&mut img[b..b + entry_size]);
        resign_both_gpt_headers_and_arrays(img, last_lba);
    };

    let last_usable =
        u64::from_le_bytes(base_img[primary_off + 48..primary_off + 56].try_into().unwrap());

    let entry_attacks: Vec<ImgMutator<'_>> = vec![
        (
            "zero_unique_guid",
            Box::new(move |img| {
                mutate_entry_both(img, 0, &|e| e[16..32].fill(0));
            }),
        ),
        (
            "first_gt_last",
            Box::new(move |img| {
                mutate_entry_both(img, 0, &|e| {
                    e[32..40].copy_from_slice(&5000u64.to_le_bytes());
                    e[40..48].copy_from_slice(&4999u64.to_le_bytes());
                });
            }),
        ),
        (
            "first_lt_first_usable",
            Box::new(move |img| {
                mutate_entry_both(img, 0, &|e| {
                    e[32..40].copy_from_slice(&(GPT_FIRST_USABLE_LBA - 1).to_le_bytes());
                });
            }),
        ),
        (
            "last_gt_last_usable",
            Box::new(move |img| {
                mutate_entry_both(img, 1, &|e| {
                    e[40..48].copy_from_slice(&(last_usable + 1).to_le_bytes());
                });
            }),
        ),
        (
            "duplicate_unique_guid",
            Box::new(move |img| {
                let uid0: [u8; 16] = img[p_arr_off + 16..p_arr_off + 32].try_into().unwrap();
                mutate_entry_both(img, 1, &|e| e[16..32].copy_from_slice(&uid0));
            }),
        ),
        (
            "overlapping_lba_range",
            Box::new(move |img| {
                // Slot 0 is 2048..=6143, Slot 1 is 6144..=14335; overlap at LBA 6143.
                mutate_entry_both(img, 1, &|e| {
                    e[32..40].copy_from_slice(&6143u64.to_le_bytes());
                });
            }),
        ),
        (
            "unpaired_high_surrogate_0xD800",
            Box::new(move |img| {
                mutate_entry_both(img, 0, &|e| {
                    e[56..128].fill(0);
                    e[56..58].copy_from_slice(&0xD800u16.to_le_bytes());
                    e[58..60].copy_from_slice(&u16::from(b'A').to_le_bytes());
                });
            }),
        ),
        (
            "unpaired_low_surrogate_0xDC00",
            Box::new(move |img| {
                mutate_entry_both(img, 0, &|e| {
                    e[56..128].fill(0);
                    e[56..58].copy_from_slice(&0xDC00u16.to_le_bytes());
                });
            }),
        ),
    ];

    for (label, attack) in entry_attacks {
        let mut img = base_img.clone();
        attack(&mut img);
        assert_eq!(
            GptDisk::open(&mut Cursor::new(&img)),
            Err(Errno::EIO),
            "valid-CRC partition entry attack `{label}` must fail"
        );
    }

    // Exact UTF-16LE name length boundaries (36 code units ok vs 37/38 rejected).
    {
        let mut d = GptDisk::create_empty(16 * MIB, test_guid(9)).unwrap();
        let name_36_bmp = "a".repeat(36);
        let name_37_bmp = "a".repeat(37);
        let name_18_surrogate_pairs: String = std::iter::repeat_n('\u{1F600}', 18).collect();
        let name_19_surrogate_pairs: String = std::iter::repeat_n('\u{1F600}', 19).collect();
        assert_eq!(name_18_surrogate_pairs.encode_utf16().count(), 36);
        assert_eq!(name_19_surrogate_pairs.encode_utf16().count(), 38);

        d.add_partition(GPT_TYPE_ESP, test_guid(10), 2048, 4095, 0, &name_36_bmp)
            .unwrap();
        d.add_partition(
            GPT_TYPE_VAR,
            test_guid(11),
            4096,
            6143,
            0,
            &name_18_surrogate_pairs,
        )
        .unwrap();
        assert_eq!(
            d.add_partition(GPT_TYPE_HOME, test_guid(12), 6144, 8191, 0, &name_37_bmp),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            d.add_partition(
                GPT_TYPE_HOME,
                test_guid(13),
                6144,
                8191,
                0,
                &name_19_surrogate_pairs,
            ),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            d.add_partition(GPT_TYPE_HOME, test_guid(14), 6144, 8191, 0, "bad\0name"),
            Err(Errno::EINVAL)
        );

        let mut img = vec![0u8; (16 * MIB) as usize];
        d.write_to(&mut Cursor::new(&mut img)).unwrap();
        let opened = GptDisk::open(&mut Cursor::new(&img)).unwrap();
        assert_eq!(opened.find_by_unique_guid(&test_guid(10)).unwrap().name, name_36_bmp);
        assert_eq!(
            opened.find_by_unique_guid(&test_guid(11)).unwrap().name,
            name_18_surrogate_pairs
        );
    }

    // 6. 500-iter deterministic PRNG byte-mutation fuzz loop on `GptDisk::open`.
    // Use a minimal 1 MiB image so 500 iterations execute in a few milliseconds.
    let small_bytes = MIB;
    let small_last_lba = (small_bytes / GPT_SECTOR_SIZE) - 1;
    let mut small_disk = GptDisk::create_empty(small_bytes, test_guid(20)).unwrap();
    small_disk
        .add_partition(GPT_TYPE_LINUX_GENERIC, test_guid(21), 64, 511, 0, "fuzz-p0")
        .unwrap();
    let mut small_img = vec![0u8; small_bytes as usize];
    small_disk.write_to(&mut Cursor::new(&mut small_img)).unwrap();

    let seed = 0x6970_7400_F022u64;
    let mut rng = SplitMix64::new(seed);
    for iter in 0..500usize {
        let mut mutated = small_img.clone();
        let n_edits = rng.next_usize(6) + 1;
        for _ in 0..n_edits {
            // Focus edits on MBR, primary header/array, and backup array/header.
            let region = rng.next_usize(4);
            let pos = match region {
                0 => rng.next_usize(512),
                1 => 512 + rng.next_usize(512),
                2 => 1024 + rng.next_usize(16 * 1024),
                _ => ((small_last_lba - GPT_ENTRY_ARRAY_LBAS) * GPT_SECTOR_SIZE) as usize
                    + rng.next_usize((GPT_ENTRY_ARRAY_LBAS as usize + 1) * 512),
            };
            mutated[pos] ^= (rng.next_u64() as u8) | 1;
        }
        // Sometimes resign headers so fuzzer penetrates CRC checks into semantic validators.
        if rng.next_bool() {
            resign_gpt_header(&mut mutated, 1);
            resign_gpt_header(&mut mutated, small_last_lba);
        }
        if let Ok(parsed) = GptDisk::open(&mut Cursor::new(&mutated)) {
            assert!(
                parsed.validate().is_ok(),
                "seed={seed:#x} iter={iter}: opened GPT failed validate()"
            );
        }
    }
}

// ============================================================================
// Suite 2: GPT plan_and_apply_partitions PRNG property & backup relocation
// ============================================================================

#[test]
fn gpt_plan_and_apply_partitions_prng_property_and_backup_relocation() {
    // Part A: Critical backup-relocation data-preservation test (64 MiB -> 128 MiB).
    // Note: keep in-memory vector fast by writing only the boundary sectors we verify while
    // testing exact 64 MiB -> 128 MiB geometry (`gpt.rs:707-717`).
    {
        let old_size = 64 * MIB;
        let new_size = 128 * MIB;
        let old_last_lba = (old_size / GPT_SECTOR_SIZE) - 1;
        let old_backup_array_start = old_last_lba - GPT_ENTRY_ARRAY_LBAS;

        let mut disk = GptDisk::create_empty(old_size, test_guid(30)).unwrap();
        let esp_uid = test_guid(31);
        let var_uid = test_guid(32);

        let mut esp_spec = GptPartitionSpec::new(GPT_TYPE_ESP, "esp");
        esp_spec.unique_guid = Some(esp_uid);
        esp_spec.size_min_bytes = Some(4 * MIB);
        esp_spec.size_max_bytes = Some(4 * MIB);
        esp_spec.weight = 0;
        esp_spec.grow_filesystem = false;

        let mut var_spec = GptPartitionSpec::new(GPT_TYPE_VAR, "var");
        var_spec.unique_guid = Some(var_uid);
        var_spec.size_min_bytes = Some(8 * MIB);
        var_spec.weight = 1000;
        var_spec.grow_filesystem = true;

        let specs = vec![esp_spec, var_spec];
        let plan1 = disk.plan_and_apply_partitions(&specs).unwrap();
        assert_eq!(plan1[0].action, GptPlanAction::Create);
        assert_eq!(plan1[1].action, GptPlanAction::Create);
        let old_var = plan1[1].partition.clone();
        assert!(
            old_var.last_lba <= disk.last_usable_lba()
                && disk.last_usable_lba() - old_var.last_lba < GPT_BLOCK_ALIGN_LBAS,
            "var partition should reach near old last_usable_lba"
        );

        let mut img = vec![0u8; old_size as usize];
        disk.write_to(&mut Cursor::new(&mut img)).unwrap();

        // Stamp sentinel bytes right up through old_var.last_lba (including final sector).
        let sentinel_len = 64 * 1024usize;
        let sentinel_start = (old_var.end_byte() as usize) - sentinel_len;
        let mut sentinel = vec![0u8; sentinel_len];
        SplitMix64::new(0x5E47_14E1).fill_bytes(&mut sentinel);
        img[sentinel_start..sentinel_start + sentinel_len].copy_from_slice(&sentinel);

        // Remember original old backup header bytes before growing.
        let old_hdr_off = (old_last_lba * GPT_SECTOR_SIZE) as usize;
        assert_eq!(&img[old_hdr_off..old_hdr_off + 8], b"EFI PART");

        // Grow backing image from 64 MiB -> 128 MiB.
        img.resize(new_size as usize, 0);

        let mut grown = GptDisk::open(&mut Cursor::new(&img)).unwrap();
        assert!(grown.needs_backup_relocation());
        assert_eq!(grown.disk_size_bytes(), new_size);

        let plan2 = grown.plan_and_apply_partitions(&specs).unwrap();
        assert_eq!(plan2[0].action, GptPlanAction::Unchanged);
        assert_eq!(plan2[1].action, GptPlanAction::Grow);
        assert_eq!(plan2[1].old_byte_len, Some(old_var.byte_len()));
        let new_var = &plan2[1].partition;
        assert_eq!(new_var.first_lba, old_var.first_lba);
        assert!(
            new_var.first_lba <= old_backup_array_start && new_var.last_lba > old_last_lba,
            "grown partition must cross over old backup array & header LBAs"
        );

        // Relocate backup GPT to end of 128 MiB image.
        grown.write_to(&mut Cursor::new(&mut img)).unwrap();

        // Sentinel bytes up to old_var.last_lba MUST remain byte-for-byte intact!
        assert_eq!(
            &img[sentinel_start..sentinel_start + sentinel_len],
            &sentinel[..],
            "backup relocation corrupted existing partition tail bytes"
        );
        // Because `new_var` now spans `old_last_lba`, `write_to` MUST NOT zero `old_last_lba`!
        assert_eq!(
            &img[old_hdr_off..old_hdr_off + 8],
            b"EFI PART",
            "write_to unexpectedly zeroed old_backup_lba covered by grown partition"
        );

        // New backup header sits at end of 128 MiB image and reopens cleanly.
        let new_last_lba = (new_size / GPT_SECTOR_SIZE) - 1;
        let new_hdr_off = (new_last_lba * GPT_SECTOR_SIZE) as usize;
        assert_eq!(&img[new_hdr_off..new_hdr_off + 8], b"EFI PART");
        let reopened = GptDisk::open(&mut Cursor::new(&img)).unwrap();
        assert!(!reopened.needs_backup_relocation());
        assert_eq!(
            reopened.find_by_unique_guid(&var_uid).unwrap().byte_len(),
            new_var.byte_len()
        );
    }

    // Part A2: When NO partition spans old_backup_lba after growth, `write_to` clears stale header.
    {
        let mut disk = GptDisk::create_empty(16 * MIB, test_guid(35)).unwrap();
        let old_last_lba = (16 * MIB / GPT_SECTOR_SIZE) - 1;
        disk.add_partition(GPT_TYPE_ESP, test_guid(36), 2048, 6143, 0, "esp")
            .unwrap();
        let mut img = vec![0u8; (16 * MIB) as usize];
        disk.write_to(&mut Cursor::new(&mut img)).unwrap();
        img.resize((32 * MIB) as usize, 0);

        let grown = GptDisk::open(&mut Cursor::new(&img)).unwrap();
        assert!(grown.needs_backup_relocation());
        grown.write_to(&mut Cursor::new(&mut img)).unwrap();
        let stale_off = (old_last_lba * GPT_SECTOR_SIZE) as usize;
        assert!(
            img[stale_off..stale_off + 512].iter().all(|&b| b == 0),
            "uncovered stale backup header LBA should be zeroed on relocation"
        );
        assert!(!GptDisk::open(&mut Cursor::new(&img)).unwrap().needs_backup_relocation());
    }

    // Part B: 100-trial PRNG property loop on `plan_and_apply_partitions`.
    let dps_types = [
        GPT_TYPE_ESP,
        GPT_TYPE_ROOT,
        GPT_TYPE_USR,
        GPT_TYPE_VAR,
        GPT_TYPE_HOME,
        GPT_TYPE_SWAP,
        GPT_TYPE_LINUX_GENERIC,
    ];
    let seed = 0x6970_7450_1A4Bu64;
    let mut rng = SplitMix64::new(seed);

    for trial in 0..100usize {
        let disk_mib = rng.next_u64_range(16, 256);
        let disk_bytes = disk_mib * MIB;
        let disk_guid = GptGuid::derive_deterministic(&test_guid(40), &trial.to_le_bytes());
        let mut disk = GptDisk::create_empty(disk_bytes, disk_guid).unwrap();

        // Pre-seed 0..=3 existing partitions with random aligned gaps.
        let n_existing = rng.next_usize(4);
        let mut cursor_lba = GPT_ALIGN_LBAS;
        let mut existing_meta = Vec::new();
        for ei in 0..n_existing {
            let gap_mib = rng.next_u64_range(0, 3);
            cursor_lba += gap_mib * GPT_ALIGN_LBAS;
            let len_mib = rng.next_u64_range(1, 6);
            let len_lbas = len_mib * GPT_ALIGN_LBAS;
            let last_lba = cursor_lba + len_lbas - 1;
            if last_lba + 4 * GPT_ALIGN_LBAS > disk.last_usable_lba() {
                break;
            }
            let ty = dps_types[rng.next_usize(dps_types.len())];
            let uid = GptGuid::derive_deterministic(
                &disk_guid,
                format!("existing-{trial}-{ei}").as_bytes(),
            );
            let name = format!("ex-{ei}");
            disk.add_partition(ty, uid, cursor_lba, last_lba, 0, &name)
                .unwrap();
            existing_meta.push((uid, cursor_lba, last_lba, ty, name));
            cursor_lba = last_lba + 1;
        }

        // Build 1..=8 specs mixing existing matches and brand-new partitions.
        let n_specs = rng.next_usize(8) + 1;
        let mut specs = Vec::with_capacity(n_specs);
        for (i, &(uid, _, _, ty, ref name)) in existing_meta.iter().enumerate() {
            if i >= n_specs {
                break;
            }
            let mut s = GptPartitionSpec::new(ty, name.clone());
            if rng.next_bool() {
                s.unique_guid = Some(uid);
            }
            s.grow_filesystem = rng.next_bool();
            s.weight = [0, 100, 500, 1000][rng.next_usize(4)];
            if rng.next_bool() {
                s.size_max_bytes = Some(rng.next_u64_range(4, 64) * MIB);
            }
            if rng.next_bool() {
                s.padding_min_bytes = Some(rng.next_u64_range(0, 2) * MIB);
            }
            specs.push(s);
        }
        while specs.len() < n_specs {
            let si = specs.len();
            let ty = dps_types[rng.next_usize(dps_types.len())];
            let mut s = GptPartitionSpec::new(ty, format!("new-{trial}-{si}"));
            s.weight = [0, 100, 250, 500, 1000][rng.next_usize(5)];
            s.grow_filesystem = rng.next_bool();
            let min_mib = rng.next_u64_range(1, 8);
            s.size_min_bytes = Some(min_mib * MIB);
            if rng.next_bool() {
                let max_mib = min_mib + rng.next_u64_range(0, 32);
                s.size_max_bytes = Some(max_mib * MIB);
            }
            if rng.next_bool() {
                s.padding_min_bytes = Some(rng.next_u64_range(0, 2) * MIB);
            }
            if rng.next_bool() {
                s.attributes = GPT_ATTR_FACTORY_RESET;
            }
            specs.push(s);
        }

        let before = disk.clone();
        match disk.plan_and_apply_partitions(&specs) {
            Err(_) => {
                // Atomic rollback on failure.
                assert_eq!(
                    disk, before,
                    "seed={seed:#x} trial={trial}: failed plan mutated GptDisk"
                );
            }
            Ok(plan) => {
                assert_eq!(plan.len(), specs.len());
                disk.validate()
                    .unwrap_or_else(|e| panic!("seed={seed:#x} trial={trial}: validate failed: {e:?}"));

                // Every existing partition stayed at its exact `first_lba` and never shrank.
                for &(uid, old_first, old_last, _, _) in &existing_meta {
                    let p = disk
                        .find_by_unique_guid(&uid)
                        .expect("existing partition disappeared");
                    assert_eq!(
                        p.first_lba, old_first,
                        "seed={seed:#x} trial={trial}: existing first_lba moved"
                    );
                    assert!(
                        p.last_lba >= old_last,
                        "seed={seed:#x} trial={trial}: existing partition shrank"
                    );
                }

                // Alignment, bounds, and non-overlap checks.
                let mut sorted: Vec<_> = disk.partitions().to_vec();
                sorted.sort_by_key(|p| p.first_lba);
                for (idx, p) in sorted.iter().enumerate() {
                    assert!(
                        p.first_lba >= disk.first_usable_lba()
                            && p.last_lba <= disk.last_usable_lba(),
                        "seed={seed:#x} trial={trial}: partition out of usable bounds"
                    );
                    assert_eq!(
                        p.first_lba % GPT_ALIGN_LBAS,
                        0,
                        "seed={seed:#x} trial={trial}: partition not 1 MiB aligned"
                    );
                    assert_eq!(
                        p.lba_len() % GPT_BLOCK_ALIGN_LBAS,
                        0,
                        "seed={seed:#x} trial={trial}: partition len not 4 KiB aligned"
                    );
                    if idx > 0 {
                        assert!(
                            sorted[idx - 1].last_lba < p.first_lba,
                            "seed={seed:#x} trial={trial}: overlapping partitions"
                        );
                    }
                }

                // Idempotency: re-running with the exact same specs produces zero Create/Grow!
                let after_first = disk.clone();
                let plan_again = disk.plan_and_apply_partitions(&specs).unwrap_or_else(|e| {
                    panic!("seed={seed:#x} trial={trial}: idempotent re-run failed: {e:?}")
                });
                assert!(
                    plan_again
                        .iter()
                        .all(|e| e.action == GptPlanAction::Unchanged),
                    "seed={seed:#x} trial={trial}: re-run was not idempotent: {plan_again:?}"
                );
                assert_eq!(
                    disk, after_first,
                    "seed={seed:#x} trial={trial}: idempotent re-run mutated disk"
                );
            }
        }

        // Guaranteed-fail specs MUST leave `disk` atomically unchanged.
        let snap = disk.clone();
        let mut bad_min_gt_max = GptPartitionSpec::new(GPT_TYPE_VAR, "bad-range");
        bad_min_gt_max.size_min_bytes = Some(16 * MIB);
        bad_min_gt_max.size_max_bytes = Some(8 * MIB);
        assert_eq!(
            disk.plan_and_apply_partitions(&[bad_min_gt_max]),
            Err(Errno::EINVAL)
        );
        assert_eq!(disk, snap);

        let mut bad_huge = GptPartitionSpec::new(test_guid(0xEE), "huge");
        bad_huge.size_min_bytes = Some(disk_bytes + 16 * MIB);
        assert_eq!(
            disk.plan_and_apply_partitions(&[bad_huge]),
            Err(Errno::ENOSPC)
        );
        assert_eq!(disk, snap);
    }
}

// ============================================================================
// Suite 3: BlockStore::grow_to boundaries (512B & 4096B) & fault injection
// ============================================================================

struct FaultCountingBacking {
    inner: Rc<MemBlockBacking>,
    writes: Cell<u64>,
    flushes: Cell<u64>,
    fail_next_write: Cell<bool>,
    fail_next_flush: Cell<bool>,
    fail_write_at_offset: Cell<Option<u64>>,
}

impl FaultCountingBacking {
    fn new(inner: Rc<MemBlockBacking>) -> Self {
        Self {
            inner,
            writes: Cell::new(0),
            flushes: Cell::new(0),
            fail_next_write: Cell::new(false),
            fail_next_flush: Cell::new(false),
            fail_write_at_offset: Cell::new(None),
        }
    }

    fn reset_counts(&self) {
        self.writes.set(0);
        self.flushes.set(0);
    }
}

impl BlockBacking for FaultCountingBacking {
    fn byte_len(&self) -> u64 {
        self.inner.byte_len()
    }

    fn sector_size(&self) -> u32 {
        self.inner.sector_size()
    }

    fn is_read_only(&self) -> bool {
        self.inner.is_read_only()
    }

    fn read_at<'a>(&'a self, offset: u64, dst: &'a mut [u8]) -> BoxFuture<'a, usize> {
        self.inner.read_at(offset, dst)
    }

    fn write_at<'a>(&'a self, offset: u64, src: &'a [u8]) -> BoxFuture<'a, usize> {
        Box::pin(async move {
            self.writes.set(self.writes.get() + 1);
            if self.fail_next_write.replace(false) {
                return Err(Errno::EIO);
            }
            if let Some(target_off) = self.fail_write_at_offset.get()
                && offset == target_off
            {
                self.fail_write_at_offset.set(None);
                return Err(Errno::EIO);
            }
            self.inner.write_at(offset, src).await
        })
    }

    fn flush(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            self.flushes.set(self.flushes.get() + 1);
            if self.fail_next_flush.replace(false) {
                return Err(Errno::EIO);
            }
            self.inner.flush().await
        })
    }
}

fn cowfs_write_file<H: HeadStore + 'static, P: PackStore + 'static>(
    fs: &CowFs<H, P>,
    name: &str,
    data: &[u8],
) {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true);
    let (_, fd) = run(fs.create(&Cred::root(), &fs.root(), name, 0o644, &opts)).unwrap();
    let mut off = 0u64;
    while (off as usize) < data.len() {
        let w = run(fs.write_at(&fd, &data[off as usize..], WriteAt::Offset(off))).unwrap();
        assert!(w.len > 0);
        off += w.len as u64;
    }
    run(fs.release(&fd)).unwrap();
}

fn cowfs_read_file<H: HeadStore + 'static, P: PackStore + 'static>(
    fs: &CowFs<H, P>,
    name: &str,
) -> Vec<u8> {
    let entry = run(fs.lookup(&Cred::root(), &fs.root(), name)).unwrap();
    let mut opts = OpenOptions::new();
    opts.read(true);
    let fd = run(fs.open(&Cred::root(), &entry.handle, &opts)).unwrap();
    let mut out = Vec::new();
    let mut buf = vec![0u8; 32 * 1024];
    let mut off = 0u64;
    loop {
        let n = run(fs.read_at(&fd, &mut buf, off)).unwrap();
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
        off += n as u64;
    }
    run(fs.release(&fd)).unwrap();
    out
}

#[test]
fn block_store_grow_to_boundaries_512_4096_and_fault_injection() {
    for sector_size in [512u32, 4096u32] {
        let vol = VolumeId(format!("grow-vol-{sector_size}"));
        let init_size = 256 * 1024usize;
        let mem = Rc::new(MemBlockBacking::new(init_size, sector_size).unwrap());
        let backing = Rc::new(FaultCountingBacking::new(Rc::clone(&mem)));
        let store = Rc::new(run(format_block_store(Rc::clone(&backing), vol.clone())).unwrap());
        let now = Timespec { sec: 1000, nsec: 0 };
        run(CowFs::format_volume(&*store, &*store, vol.clone(), 0, 0, 0o755, now)).unwrap();

        let cur_total = store.total_bytes();
        assert_eq!(cur_total, init_size as u64);

        // Shrink rejected -> EINVAL.
        assert_eq!(run(store.grow_to(cur_total - 1)), Err(Errno::EINVAL));

        // Grow underlying backing to 512 KiB.
        let grown_backing = 512 * 1024usize;
        mem.grow(grown_backing).unwrap();

        // Exact no-op & sub-sector delta return Ok(cur_total) with ZERO writes and ZERO flushes!
        backing.reset_counts();
        assert_eq!(run(store.grow_to(cur_total)), Ok(cur_total));
        assert_eq!(backing.writes.get(), 0, "sector={sector_size}: no-op wrote");
        assert_eq!(backing.flushes.get(), 0, "sector={sector_size}: no-op flushed");

        assert_eq!(
            run(store.grow_to(cur_total + u64::from(sector_size) - 1)),
            Ok(cur_total)
        );
        assert_eq!(
            backing.writes.get(),
            0,
            "sector={sector_size}: sub-sector delta wrote"
        );
        assert_eq!(
            backing.flushes.get(),
            0,
            "sector={sector_size}: sub-sector delta flushed"
        );

        // Oversized targets rejected -> ENOSPC.
        assert_eq!(
            run(store.grow_to(grown_backing as u64 + 1)),
            Err(Errno::ENOSPC)
        );
        assert_eq!(run(store.grow_to(u64::MAX)), Err(Errno::ENOSPC));

        // Read-only backing rejected -> EROFS.
        mem.set_read_only(true);
        assert_eq!(run(store.grow_to(grown_backing as u64)), Err(Errno::EROFS));
        mem.set_read_only(false);

        // Valid grow to unaligned mid-size floors down to sector_size boundary.
        let target_unaligned = cur_total + 64 * 1024 + u64::from(sector_size) - 1;
        let expected_aligned = cur_total + 64 * 1024;
        let prev_seqno = store.seqno();
        let prev_slot = store.active_superblock_slot();
        backing.reset_counts();
        assert_eq!(run(store.grow_to(target_unaligned)), Ok(expected_aligned));
        assert_eq!(store.total_bytes(), expected_aligned);
        assert_eq!(store.seqno(), prev_seqno + 1);
        assert_eq!(store.active_superblock_slot(), 1 - prev_slot);
        assert_eq!(backing.writes.get(), 1);
        assert_eq!(backing.flushes.get(), 1);

        // Write active CowFs data, commit, snapshot, grow again, write more, snapshot, fsck!
        let fs = run(CowFs::open(
            Rc::clone(&store),
            Rc::clone(&store),
            vol.clone(),
            CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
            CowFsConfig::local_browser(clock_at(2000)),
        ))
        .unwrap();
        let mut payload_a = vec![0u8; 70 * 1024];
        SplitMix64::new(0xA001 + u64::from(sector_size)).fill_bytes(&mut payload_a);
        cowfs_write_file(&fs, "alpha.bin", &payload_a);
        run(fs.commit_tx_group()).unwrap();
        let snap1_head = run(store.read_head(&vol)).unwrap();
        run(store.create_snapshot(&vol, "snap1", &snap1_head, Timespec { sec: 2050, nsec: 0 }))
            .unwrap();

        // Grow store while CowFs is mounted, then write another 70 KiB file!
        mem.grow(768 * 1024).unwrap();
        assert_eq!(run(store.grow_to(768 * 1024)), Ok(768 * 1024));
        let mut payload_b = vec![0u8; 70 * 1024];
        SplitMix64::new(0xB002 + u64::from(sector_size)).fill_bytes(&mut payload_b);
        cowfs_write_file(&fs, "beta.bin", &payload_b);
        run(fs.commit_tx_group()).unwrap();
        run(fs.close_clean()).unwrap();
        drop(fs);

        // Fault injection 1: Fail superblock write during `grow_to` -> `commit_uncertain == true`.
        mem.grow(1024 * 1024).unwrap();
        let next_slot = 1 - store.active_superblock_slot();
        let next_sb_off = if next_slot == 0 { 0 } else { 4096 };
        backing.fail_write_at_offset.set(Some(next_sb_off));
        assert_eq!(run(store.grow_to(1024 * 1024)), Err(Errno::EIO));

        // Second `grow_to` MUST fail immediately with `EIO` and zero writes!
        backing.reset_counts();
        assert_eq!(run(store.grow_to(1024 * 1024)), Err(Errno::EIO));
        assert_eq!(
            backing.writes.get(),
            0,
            "sector={sector_size}: uncertain store should not write on retry"
        );
        drop(store);

        // Reopen cleanly from intact alternate superblock slot -> zero data loss + fsck passes!
        let recovered1 = Rc::new(run(open_block_store(Rc::clone(&backing))).unwrap());
        assert_eq!(recovered1.total_bytes(), 768 * 1024);
        let rep1 = run(verify_volume(&*recovered1, &*recovered1, &vol)).unwrap();
        assert!(rep1.ok, "sector={sector_size}: fsck failed after write fault: {:?}", rep1.errors);
        let (_, snap_rep) = run(verify_snapshot(&*recovered1, &*recovered1, &vol, "snap1")).unwrap();
        assert!(snap_rep.ok, "snapshot fsck failed: {:?}", snap_rep.errors);

        // Fault injection 2: Fail `flush()` after superblock write during `grow_to`.
        backing.fail_next_flush.set(true);
        assert_eq!(run(recovered1.grow_to(1024 * 1024)), Err(Errno::EIO));
        // Second grow_to fails immediately with EIO (commit_uncertain).
        backing.reset_counts();
        assert_eq!(run(recovered1.grow_to(1024 * 1024)), Err(Errno::EIO));
        assert_eq!(backing.writes.get(), 0);
        drop(recovered1);

        // Reopen after flush fault: superblock was written so either old or new valid slot wins,
        // fsck passes with 0 errors, and both files read back byte-for-byte intact!
        let recovered2 = Rc::new(run(open_block_store(Rc::clone(&backing))).unwrap());
        assert!(matches!(
            recovered2.total_bytes(),
            786_432 | 1_048_576
        ));
        let rep2 = run(verify_volume(&*recovered2, &*recovered2, &vol)).unwrap();
        assert!(rep2.ok, "sector={sector_size}: fsck failed after flush fault: {:?}", rep2.errors);
        let fs_ro = run(CowFs::open(
            Rc::clone(&recovered2),
            Rc::clone(&recovered2),
            vol.clone(),
            CowFsOpenMode::ReadOnly,
            CowFsConfig::local_browser(clock_at(3000)),
        ))
        .unwrap();
        assert_eq!(cowfs_read_file(&fs_ro, "alpha.bin"), payload_a);
        assert_eq!(cowfs_read_file(&fs_ro, "beta.bin"), payload_b);
        run(fs_ro.close_clean()).unwrap();
    }

    // SliceBlockBacking whose length is 512B-aligned but NOT 4096B-aligned (`min_bytes + 512`).
    let unaligned_len = BLOCK_STORE_MIN_BYTES + 512;
    let raw_buf = vec![0u8; (unaligned_len + 8192) as usize];
    {
        // With 4096B sector_size, format_block_store strictly rejects non-4096-multiple backing.
        let slice_4k = Rc::new(
            SliceBlockBacking::new(Cursor::new(raw_buf.clone()), 4096, 4096 + unaligned_len, 4096, false)
                .unwrap(),
        );
        assert_eq!(
            run(format_block_store(slice_4k, VolumeId("unaligned-4k".into()))).err(),
            Some(Errno::EINVAL)
        );
    }
    {
        // With 512B sector_size, `min_bytes + 512` formats cleanly and `grow_to` floors cleanly.
        let slice_512 = Rc::new(
            SliceBlockBacking::new(
                Cursor::new(raw_buf),
                4096,
                4096 + unaligned_len + 1024,
                512,
                false,
            )
            .unwrap(),
        );
        let store = run(format_block_store(
            Rc::clone(&slice_512),
            VolumeId("aligned-512".into()),
        ))
        .unwrap();
        assert_eq!(store.total_bytes(), unaligned_len + 1024);
        assert_eq!(
            run(store.grow_to(unaligned_len + 1024)),
            Ok(unaligned_len + 1024)
        );
        // Re-wrapping only the first `min_bytes + 512` bytes with 4096B sector size fails open `EINVAL`.
        let inner_vec = {
            drop(store);
            Rc::try_unwrap(slice_512).ok().unwrap().into_inner().into_inner()
        };
        let slice_4k_reopen = Rc::new(
            SliceBlockBacking::new(Cursor::new(inner_vec), 4096, 4096 + unaligned_len, 4096, false)
                .unwrap(),
        );
        assert_eq!(run(BlockStore::open(slice_4k_reopen)).err(), Some(Errno::EINVAL));
    }
}

// ============================================================================
// Suite 4: oci_snapshot NodePack & BlockDir adversarial fuzz
// ============================================================================

#[test]
fn oci_snapshot_nodepack_and_blockdir_adversarial_fuzz() {
    // --- NodePack structured attacks ---
    // Bad magic & truncated header.
    assert_eq!(decode_nodepack(b""), Err(Errno::EIO));
    assert_eq!(decode_nodepack(b"BADMAGIC\x00\x02\x00\x00\x00\x00"), Err(Errno::EIO));

    // Wrong version -> EPROTONOSUPPORT.
    let mut bad_ver = Vec::new();
    bad_ver.extend_from_slice(&NODEPACK_MAGIC);
    bad_ver.extend_from_slice(&99u16.to_be_bytes());
    bad_ver.extend_from_slice(&0u32.to_be_bytes());
    assert_eq!(decode_nodepack(&bad_ver), Err(Errno::EPROTONOSUPPORT));

    // count = u32::MAX OOM guard -> rejects immediately with EIO!
    let mut oom_np = Vec::new();
    oom_np.extend_from_slice(&NODEPACK_MAGIC);
    oom_np.extend_from_slice(&2u16.to_be_bytes());
    oom_np.extend_from_slice(&u32::MAX.to_be_bytes());
    assert_eq!(decode_nodepack(&oom_np), Err(Errno::EIO));

    // Build two real valid nodes.
    let n1 = b"node-payload-alpha".to_vec();
    let d1 = sha384(&n1);
    let n2 = b"node-payload-beta".to_vec();
    let d2 = sha384(&n2);
    let (lo_d, lo_b, hi_d, hi_b) = if d1 < d2 {
        (d1, n1, d2, n2)
    } else {
        (d2, n2, d1, n1)
    };

    let build_raw_nodepack = |items: &[(Digest, u32, &[u8])]| -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&NODEPACK_MAGIC);
        out.extend_from_slice(&2u16.to_be_bytes());
        out.extend_from_slice(&(items.len() as u32).to_be_bytes());
        for (d, len, body) in items {
            out.extend_from_slice(d.as_slice());
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(body);
        }
        out
    };

    // Valid round-trip.
    let valid_np = build_raw_nodepack(&[(lo_d, lo_b.len() as u32, &lo_b), (hi_d, hi_b.len() as u32, &hi_b)]);
    assert_eq!(decode_nodepack(&valid_np).unwrap().len(), 2);

    // Unsorted digests.
    let unsorted_np = build_raw_nodepack(&[(hi_d, hi_b.len() as u32, &hi_b), (lo_d, lo_b.len() as u32, &lo_b)]);
    assert_eq!(decode_nodepack(&unsorted_np), Err(Errno::EIO));

    // Duplicate digests.
    let dup_np = build_raw_nodepack(&[(lo_d, lo_b.len() as u32, &lo_b), (lo_d, lo_b.len() as u32, &lo_b)]);
    assert_eq!(decode_nodepack(&dup_np), Err(Errno::EIO));

    // len > NODE_MAX_BYTES.
    let huge_body = vec![0xABu8; NODE_MAX_BYTES + 1];
    let huge_d = sha384(&huge_body);
    let huge_np = build_raw_nodepack(&[(huge_d, (NODE_MAX_BYTES + 1) as u32, &huge_body)]);
    assert_eq!(decode_nodepack(&huge_np), Err(Errno::EIO));

    // len == 0 with non-empty digest fails digest check; truncated body fails; trailing byte fails.
    let zero_bad_d = build_raw_nodepack(&[(lo_d, 0, &[])]);
    assert_eq!(decode_nodepack(&zero_bad_d), Err(Errno::EIO));
    let mut trunc_np = valid_np.clone();
    trunc_np.pop();
    assert_eq!(decode_nodepack(&trunc_np), Err(Errno::EIO));
    let mut trail_np = valid_np.clone();
    trail_np.push(0x00);
    assert_eq!(decode_nodepack(&trail_np), Err(Errno::EIO));

    // --- BlockDir structured attacks (both encrypted = false and encrypted = true) ---
    let p0 = sha384(b"pack-0");
    let b1 = sha384(b"block-1");
    let b2 = sha384(b"block-2");
    let (b_lo, b_hi) = if b1 < b2 { (b1, b2) } else { (b2, b1) };

    let build_raw_blockdir = |packs: &[Digest], entries: &[(Digest, u32, u32, u32)]| -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&BLOCKDIR_MAGIC);
        out.extend_from_slice(&2u16.to_be_bytes());
        out.extend_from_slice(&(packs.len() as u32).to_be_bytes());
        for p in packs {
            out.extend_from_slice(p.as_slice());
        }
        out.extend_from_slice(&(entries.len() as u32).to_be_bytes());
        for (d, pidx, off, len) in entries {
            out.extend_from_slice(d.as_slice());
            out.extend_from_slice(&pidx.to_be_bytes());
            out.extend_from_slice(&off.to_be_bytes());
            out.extend_from_slice(&len.to_be_bytes());
        }
        out
    };

    for encrypted in [false, true] {
        // Bad magic, short input, wrong version.
        assert_eq!(decode_blockdir_with_mode(b"", encrypted), Err(Errno::EIO));
        assert_eq!(
            decode_blockdir_with_mode(b"BADMAGIC\x00\x02\x00\x00\x00\x00\x00\x00\x00\x00", encrypted),
            Err(Errno::EIO)
        );
        let mut bad_bd_ver = Vec::new();
        bad_bd_ver.extend_from_slice(&BLOCKDIR_MAGIC);
        bad_bd_ver.extend_from_slice(&7u16.to_be_bytes());
        bad_bd_ver.extend_from_slice(&0u32.to_be_bytes());
        bad_bd_ver.extend_from_slice(&0u32.to_be_bytes());
        assert_eq!(
            decode_blockdir_with_mode(&bad_bd_ver, encrypted),
            Err(Errno::EPROTONOSUPPORT)
        );

        // OOM guards: pack_count = u32::MAX and entry_count = u32::MAX.
        let mut oom_packs = Vec::new();
        oom_packs.extend_from_slice(&BLOCKDIR_MAGIC);
        oom_packs.extend_from_slice(&2u16.to_be_bytes());
        oom_packs.extend_from_slice(&u32::MAX.to_be_bytes());
        oom_packs.extend_from_slice(&0u32.to_be_bytes());
        assert_eq!(decode_blockdir_with_mode(&oom_packs, encrypted), Err(Errno::EIO));

        let mut oom_entries = Vec::new();
        oom_entries.extend_from_slice(&BLOCKDIR_MAGIC);
        oom_entries.extend_from_slice(&2u16.to_be_bytes());
        oom_entries.extend_from_slice(&0u32.to_be_bytes());
        oom_entries.extend_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(decode_blockdir_with_mode(&oom_entries, encrypted), Err(Errno::EIO));

        let valid_len = if encrypted {
            PACK_ENC_FRAMING_BYTES + 1
        } else {
            16
        };
        let valid_bd = build_raw_blockdir(&[p0], &[(b_lo, 0, 0, valid_len), (b_hi, 0, 64, valid_len)]);
        let parsed = decode_blockdir_with_mode(&valid_bd, encrypted).unwrap();
        assert_eq!(parsed.len(), 2);
        if encrypted {
            assert_eq!(parsed[0].1.flags, PACK_FLAG_ENC_AES256GCM);
            assert_eq!(parsed[0].1.raw_len, 0);
        } else {
            assert_eq!(parsed[0].1.flags, 0);
            assert_eq!(parsed[0].1.raw_len, valid_len);
        }

        // Unsorted & duplicate digests.
        assert_eq!(
            decode_blockdir_with_mode(
                &build_raw_blockdir(&[p0], &[(b_hi, 0, 0, valid_len), (b_lo, 0, 64, valid_len)]),
                encrypted,
            ),
            Err(Errno::EIO)
        );
        assert_eq!(
            decode_blockdir_with_mode(
                &build_raw_blockdir(&[p0], &[(b_lo, 0, 0, valid_len), (b_lo, 0, 64, valid_len)]),
                encrypted,
            ),
            Err(Errno::EIO)
        );

        // pack_idx OOB.
        assert_eq!(
            decode_blockdir_with_mode(&build_raw_blockdir(&[p0], &[(b_lo, 1, 0, valid_len)]), encrypted),
            Err(Errno::EIO)
        );

        // offset + len overflow.
        assert_eq!(
            decode_blockdir_with_mode(
                &build_raw_blockdir(&[p0], &[(b_lo, 0, u32::MAX - 4, valid_len)]),
                encrypted,
            ),
            Err(Errno::EIO)
        );

        // len == 0 rejected.
        assert_eq!(
            decode_blockdir_with_mode(&build_raw_blockdir(&[p0], &[(b_lo, 0, 0, 0)]), encrypted),
            Err(Errno::EIO)
        );

        // Exact BlockLoc::validate max/min length boundaries.
        if encrypted {
            // len <= PACK_ENC_FRAMING_BYTES rejected; +1 ok.
            assert_eq!(
                decode_blockdir_with_mode(
                    &build_raw_blockdir(&[p0], &[(b_lo, 0, 0, PACK_ENC_FRAMING_BYTES)]),
                    true,
                ),
                Err(Errno::EIO)
            );
            let max_enc = EXTENT_MAX_BYTES + PACK_ENC_FRAMING_BYTES;
            assert!(
                decode_blockdir_with_mode(&build_raw_blockdir(&[p0], &[(b_lo, 0, 0, max_enc)]), true)
                    .is_ok()
            );
            assert_eq!(
                decode_blockdir_with_mode(
                    &build_raw_blockdir(&[p0], &[(b_lo, 0, 0, max_enc + 1)]),
                    true,
                ),
                Err(Errno::EIO)
            );
        } else {
            let max_plain = EXTENT_MAX_BYTES;
            assert!(
                decode_blockdir_with_mode(&build_raw_blockdir(&[p0], &[(b_lo, 0, 0, max_plain)]), false)
                    .is_ok()
            );
            assert_eq!(
                decode_blockdir_with_mode(
                    &build_raw_blockdir(&[p0], &[(b_lo, 0, 0, max_plain + 1)]),
                    false,
                ),
                Err(Errno::EIO)
            );
        }

        // Trailing bytes rejected.
        let mut trail = valid_bd.clone();
        trail.push(0);
        assert_eq!(decode_blockdir_with_mode(&trail, encrypted), Err(Errno::EIO));
    }

    // --- 500-iter PRNG mutation fuzz loop seeded from real encode_nodepacks / encode_blockdirs ---
    let real_nps = encode_nodepacks(vec![(lo_d, lo_b), (hi_d, hi_b)]).unwrap();
    let real_bds = encode_blockdirs(
        &[p0],
        vec![(b_lo, 0, 0, 64), (b_hi, 0, 64, 128)],
    )
    .unwrap();

    let seed = 0x0C15_4A95_F022u64;
    let mut rng = SplitMix64::new(seed);
    for iter in 0..500usize {
        // Fuzz decode_nodepack.
        let mut np_buf = real_nps[0].clone();
        match rng.next_usize(4) {
            0 => {
                let cut = rng.next_usize(np_buf.len());
                np_buf.truncate(cut);
            }
            1 => {
                let extra = rng.next_usize(32) + 1;
                let start = np_buf.len();
                np_buf.resize(start + extra, 0);
                rng.fill_bytes(&mut np_buf[start..]);
            }
            2 => {
                let flips = rng.next_usize(4) + 1;
                for _ in 0..flips {
                    let idx = rng.next_usize(np_buf.len());
                    np_buf[idx] ^= (rng.next_u64() as u8) | 1;
                }
            }
            _ => {
                let len = rng.next_usize(128);
                np_buf = vec![0u8; len];
                rng.fill_bytes(&mut np_buf);
            }
        }
        if let Ok(decoded) = decode_nodepack(&np_buf) {
            for pair in decoded.windows(2) {
                assert!(
                    pair[0].0 < pair[1].0,
                    "seed={seed:#x} iter={iter}: nodepack not strictly sorted"
                );
            }
        }

        // Fuzz decode_blockdir + decode_blockdir_with_mode(_, true).
        let mut bd_buf = real_bds[0].clone();
        match rng.next_usize(4) {
            0 => {
                let cut = rng.next_usize(bd_buf.len());
                bd_buf.truncate(cut);
            }
            1 => {
                let extra = rng.next_usize(32) + 1;
                let start = bd_buf.len();
                bd_buf.resize(start + extra, 0);
                rng.fill_bytes(&mut bd_buf[start..]);
            }
            2 => {
                let flips = rng.next_usize(4) + 1;
                for _ in 0..flips {
                    let idx = rng.next_usize(bd_buf.len());
                    bd_buf[idx] ^= (rng.next_u64() as u8) | 1;
                }
            }
            _ => {
                let len = rng.next_usize(128);
                bd_buf = vec![0u8; len];
                rng.fill_bytes(&mut bd_buf);
            }
        }
        if let Ok(decoded) = decode_blockdir(&bd_buf) {
            for pair in decoded.windows(2) {
                assert!(
                    pair[0].0 < pair[1].0,
                    "seed={seed:#x} iter={iter}: plaintext blockdir not strictly sorted"
                );
            }
        }
        if let Ok(decoded) = decode_blockdir_with_mode(&bd_buf, true) {
            for pair in decoded.windows(2) {
                assert!(
                    pair[0].0 < pair[1].0,
                    "seed={seed:#x} iter={iter}: encrypted blockdir not strictly sorted"
                );
            }
        }
    }
}

// ============================================================================
// Suite 5: archive_pack malicious OSCOWA2 & cowpack packer limits
// ============================================================================

fn build_archive_with_nodes(nodes: &[(Digest, Vec<u8>)], root_digest: Digest) -> Vec<u8> {
    let mut writer = ArchiveWriter::new();
    let mut out = writer.header_bytes().to_vec();
    for (d, raw) in nodes {
        if let Some(len_be) = writer.record_node(*d, raw).unwrap() {
            out.extend_from_slice(&len_be);
            out.extend_from_slice(raw);
        }
    }
    for chunk in writer.finish_chunks(root_digest).unwrap() {
        out.extend_from_slice(&chunk);
    }
    out
}

fn make_entry(path: &str, kind: CowPackEntryKind) -> CowPackEntry {
    CowPackEntry {
        path: path.to_string(),
        kind,
        mode: 0o644,
        uid: 0,
        gid: 0,
        mtime: Timespec { sec: 100, nsec: 0 },
        xattrs: BTreeMap::new(),
    }
}

#[test]
fn archive_pack_malicious_oscowa2_and_cowpack_limits() {
    // 1. Pack a valid small archive & verify normal open works.
    let base_entries = vec![
        make_entry("hello.txt", CowPackEntryKind::File(b"hello archive!".to_vec())),
        make_entry("big.bin", CowPackEntryKind::File(vec![0x5Au8; 8192])),
    ];
    let (valid_bytes, res) =
        pack_entries_to_cowpack_vec(&base_entries, &CowPackOptions::default()).unwrap();
    let reader = Rc::new(SliceArchiveReader(Rc::new(valid_bytes.clone())));
    let (hs, ps) = run(ArchiveHeadStore::open(Rc::clone(&reader), "arch".into())).unwrap();

    // Locate the root node and a non-root leaf node inside the archive via PagedArchiveIndex.
    let root_entry = run(hs.index().find_node(&*reader, &res.root_digest))
        .unwrap()
        .expect("root in archive index");
    assert!(hs.index().nodes.len() >= 2);
    let mut leaf_entry = None;
    for i in 0..hs.index().nodes.len() {
        let e = run(hs.index().node_at(&*reader, i)).unwrap();
        if e.digest != res.root_digest {
            leaf_entry = Some(e);
            break;
        }
    }
    let leaf_entry = leaf_entry.expect("at least one non-root node");

    // Corrupt 4-byte length prefix of root node -> ArchiveHeadStore::open fails EIO.
    {
        let mut bad = valid_bytes.clone();
        let prefix_off = (root_entry.offset - 4) as usize;
        bad[prefix_off] ^= 0xFF;
        let r = Rc::new(SliceArchiveReader(Rc::new(bad)));
        assert_eq!(
            run(open_archive_cowfs(
                r,
                "bad-prefix-root".into(),
                CowFsConfig::local_browser(clock_at(10)),
            ))
            .err(),
            Some(Errno::EIO)
        );
    }

    // Corrupt 4-byte length prefix of non-root leaf node -> open succeeds, get_node fails EIO!
    {
        let mut bad = valid_bytes.clone();
        let prefix_off = (leaf_entry.offset - 4) as usize;
        bad[prefix_off + 3] ^= 0x01;
        let r = Rc::new(SliceArchiveReader(Rc::new(bad)));
        let (bad_hs, _) = run(ArchiveHeadStore::open(r, "bad-prefix-leaf".into())).unwrap();
        assert_eq!(
            run(bad_hs.get_node(&leaf_entry.digest)),
            Err(Errno::EIO),
            "corrupted 4-byte node length prefix must fail EIO"
        );
    }

    // 2. Archive whose `root_digest` points to a valid `Node::Leaf` instead of `RootObject` -> EIO.
    {
        let (leaf_d, leaf_raw) = Node::empty_leaf().encode().unwrap();
        let bogus_arch = build_archive_with_nodes(&[(leaf_d, leaf_raw)], leaf_d);
        let r = Rc::new(SliceArchiveReader(Rc::new(bogus_arch)));
        assert_eq!(
            run(open_archive_cowfs(
                r,
                "leaf-as-root".into(),
                CowFsConfig::local_browser(clock_at(10)),
            ))
            .err(),
            Some(Errno::EIO)
        );
    }

    // 3. Archive whose `root_digest` points to a `RootObject` with wrong `format_version` -> EPROTONOSUPPORT.
    {
        let (leaf_d, leaf_raw) = Node::empty_leaf().encode().unwrap();
        let mut subvols = BTreeMap::new();
        subvols.insert("@".to_string(), leaf_d);
        let root_obj = RootObject {
            format_version: COWFS_FORMAT_VERSION,
            features: 0,
            volume_uuid: "bad-ver".to_string(),
            subvols,
            next_ino: 2,
            generation: 1,
            parent_root: None,
            allocated_bytes: 0,
            inode_count: 1,
            subvol_catalog: None,
        };
        let (_, mut root_raw) = root_obj.encode().unwrap();
        // Patch format_version at bytes [8..12] right after 8-byte COWFS_ROOT_MAGIC.
        root_raw[8..12].copy_from_slice(&(COWFS_FORMAT_VERSION + 1).to_be_bytes());
        let bad_root_d = sha384(&root_raw);
        let arch = build_archive_with_nodes(&[(leaf_d, leaf_raw), (bad_root_d, root_raw)], bad_root_d);
        let r = Rc::new(SliceArchiveReader(Rc::new(arch)));
        assert_eq!(
            run(open_archive_cowfs(
                r,
                "future-ver".into(),
                CowFsConfig::local_browser(clock_at(10)),
            ))
            .err(),
            Some(Errno::EPROTONOSUPPORT)
        );
    }

    // 4. Exhaustive RO `EROFS` matrix on ArchiveHeadStore & ArchivePackStore.
    {
        struct DummyGuard;
        impl WriterLockGuard for DummyGuard {}

        let head = hs.synthetic_head();
        let vol = VolumeId("arch".into());
        let now = Timespec { sec: 50, nsec: 0 };
        let mut dummy_lease = WriterLease {
            volume: vol.clone(),
            incarnation: 1,
            fence: 1,
            epoch: 0,
            head: head.clone(),
            forked_from: None,
            expires_at: None,
            guard: Rc::new(DummyGuard),
        };
        let dummy_commit = CommitRequest {
            op_id: [1u8; 16],
            volume: vol.clone(),
            expected_incarnation: 1,
            expected_fence: 1,
            expected_epoch: 0,
            new_root: res.root_digest,
            put_nodes: vec![],
            put_packs: vec![],
            put_blocks: vec![],
            committed_at: now,
        };
        let dummy_recv = ReceiveCommitRequest {
            op_id: [2u8; 16],
            volume: vol.clone(),
            expected_lease: None,
            new_root: res.root_digest,
            put_nodes: vec![],
            put_packs: vec![],
            put_blocks: vec![],
            snapshot_name: None,
            committed_at: now,
        };
        let dummy_fork = ForkRequest {
            source_volume: vol.clone(),
            source_snapshot: None,
            source_root: res.root_digest,
            new_volume: VolumeId("forked".into()),
            ephemeral_if_unmodified: false,
            created_at: now,
        };

        assert_eq!(run(hs.create_volume(&head, &[])), Err(Errno::EROFS));
        assert_eq!(run(hs.commit_received_root(&dummy_recv)), Err(Errno::EROFS));
        assert_eq!(
            run(hs.acquire_writer(&vol, WriterMode::Exclusive)).err(),
            Some(Errno::EROFS)
        );
        assert_eq!(run(hs.renew_writer(&mut dummy_lease)), Err(Errno::EROFS));
        assert_eq!(run(hs.release_writer(dummy_lease.clone())), Err(Errno::EROFS));
        assert_eq!(run(hs.commit_head(&dummy_commit)), Err(Errno::EROFS));
        assert_eq!(run(hs.create_snapshot(&vol, "s1", &head, now)), Err(Errno::EROFS));
        assert_eq!(run(hs.delete_snapshot(&vol, "s1")), Err(Errno::EROFS));
        assert_eq!(run(hs.fork_volume(&dummy_fork)), Err(Errno::EROFS));
        assert_eq!(run(hs.delete_volume(&vol)), Err(Errno::EROFS));
        assert_eq!(
            run(hs.delete_volume_with_lease(dummy_lease.clone(), false)),
            Err(Errno::EROFS)
        );
        assert_eq!(
            run(hs.reformat_volume_with_lease(dummy_lease, &head, &[])),
            Err(Errno::EROFS)
        );
        assert_eq!(run(hs.acquire_gc_lock(true)).err(), Some(Errno::EROFS));
        assert!(run(hs.acquire_gc_lock(false)).is_ok());
        assert_eq!(run(hs.prune_abandoned_ephemeral_forks(now, 0)), Err(Errno::EROFS));
        assert_eq!(
            run(hs.sweep_metadata(&HashSet::new(), &HashSet::new(), now, 0)),
            Err(Errno::EROFS)
        );

        let pid = PackId("00".repeat(48));
        assert_eq!(run(ps.write_pack(&pid, b"data")), Err(Errno::EROFS));
        assert_eq!(run(ps.delete_pack(&pid)), Err(Errno::EROFS));
    }

    // 5. `pack_entries_to_cowpack_vec` adversarial paths & limit boundaries.
    let opts = CowPackOptions::default();

    // Duplicate paths -> EEXIST.
    assert_eq!(
        pack_entries_to_cowpack_vec(
            &[
                make_entry("dup.txt", CowPackEntryKind::File(b"1".to_vec())),
                make_entry("dup.txt", CowPackEntryKind::File(b"2".to_vec())),
            ],
            &opts,
        ),
        Err(Errno::EEXIST)
    );

    // Invalid paths: traversal, dot, empty, double slash, trailing slash, NUL -> EINVAL.
    for bad_path in [
        "../escape",
        "a/../b",
        ".",
        "a/./b",
        "",
        "/",
        "//abs",
        "dir/",
        "a\0b",
    ] {
        assert_eq!(
            pack_entries_to_cowpack_vec(
                &[make_entry(bad_path, CowPackEntryKind::File(b"x".to_vec()))],
                &opts,
            ),
            Err(Errno::EINVAL),
            "bad path `{bad_path:?}` must return EINVAL"
        );
    }

    // Leading single slash `/abs` is normalized cleanly; >255B component fails ENAMETOOLONG.
    assert!(
        pack_entries_to_cowpack_vec(
            &[make_entry("/abs_ok", CowPackEntryKind::File(b"ok".to_vec()))],
            &opts,
        )
        .is_ok()
    );
    let too_long_comp = "x".repeat(256);
    assert_eq!(
        pack_entries_to_cowpack_vec(
            &[make_entry(&too_long_comp, CowPackEntryKind::File(b"x".to_vec()))],
            &opts,
        ),
        Err(Errno::ENAMETOOLONG)
    );

    // File-as-parent conflict (`"a"` file + `"a/b"` file) in both orders -> ENOTDIR.
    assert_eq!(
        pack_entries_to_cowpack_vec(
            &[
                make_entry("a", CowPackEntryKind::File(b"file".to_vec())),
                make_entry("a/b", CowPackEntryKind::File(b"child".to_vec())),
            ],
            &opts,
        ),
        Err(Errno::ENOTDIR)
    );
    assert_eq!(
        pack_entries_to_cowpack_vec(
            &[
                make_entry("a/b", CowPackEntryKind::File(b"child".to_vec())),
                make_entry("a", CowPackEntryKind::File(b"file".to_vec())),
            ],
            &opts,
        ),
        Err(Errno::ENOTDIR)
    );

    // Exact `max_total_bytes` fit vs `+1` (`ENOSPC`) and `max_file_bytes` fit vs `+1` (`EFBIG`).
    let lim_opts = CowPackOptions {
        limits: CowPackLimits {
            max_total_bytes: 1024,
            max_file_bytes: 600,
            max_inodes: 4,
            max_depth: 2,
            ..CowPackLimits::default()
        },
        ..CowPackOptions::default()
    };
    assert!(
        pack_entries_to_cowpack_vec(
            &[
                make_entry("f1", CowPackEntryKind::File(vec![1u8; 600])),
                make_entry("f2", CowPackEntryKind::File(vec![2u8; 424])),
            ],
            &lim_opts,
        )
        .is_ok()
    );
    assert_eq!(
        pack_entries_to_cowpack_vec(
            &[
                make_entry("f1", CowPackEntryKind::File(vec![1u8; 600])),
                make_entry("f2", CowPackEntryKind::File(vec![2u8; 425])),
            ],
            &lim_opts,
        ),
        Err(Errno::ENOSPC)
    );
    assert_eq!(
        pack_entries_to_cowpack_vec(
            &[make_entry("big", CowPackEntryKind::File(vec![1u8; 601]))],
            &lim_opts,
        ),
        Err(Errno::EFBIG)
    );
    // max_depth = 2 -> "d1/f" ok, "d1/d2/f" fails ELOOP.
    assert!(
        pack_entries_to_cowpack_vec(
            &[make_entry("d1/f", CowPackEntryKind::File(b"x".to_vec()))],
            &lim_opts,
        )
        .is_ok()
    );
    assert_eq!(
        pack_entries_to_cowpack_vec(
            &[make_entry("d1/d2/f", CowPackEntryKind::File(b"x".to_vec()))],
            &lim_opts,
        ),
        Err(Errno::ELOOP)
    );
}

// ============================================================================
// Suite 6: send_recv malicious OSCOWS2 ledger & stream attacks
// ============================================================================

struct ChunkedSource<'a> {
    bytes: &'a [u8],
    pos: usize,
    chunk_size: usize,
}

impl<'a> ChunkedSource<'a> {
    fn new(bytes: &'a [u8], chunk_size: usize) -> Self {
        Self {
            bytes,
            pos: 0,
            chunk_size: chunk_size.max(1),
        }
    }
}

impl StreamSource for ChunkedSource<'_> {
    fn read_chunk<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxFuture<'a, usize> {
        Box::pin(async move {
            let rem = self.bytes.len().saturating_sub(self.pos);
            if rem == 0 || buf.is_empty() {
                return Ok(0);
            }
            let n = rem.min(buf.len()).min(self.chunk_size);
            buf[..n].copy_from_slice(&self.bytes[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        })
    }
}

#[derive(Clone)]
enum CapturedFrame {
    Block(Digest, Vec<u8>),
    Node(Digest, Vec<u8>),
}

fn decode_stream_frames(raw: &[u8]) -> (StreamHeader, Vec<CapturedFrame>) {
    let mut dec = StreamDecoder::new();
    dec.feed(raw).unwrap();
    dec.finish().unwrap();
    let mut hdr = None;
    let mut frames = Vec::new();
    while let Some(ev) = dec.next_event() {
        match ev {
            StreamEvent::Header(h) => hdr = Some(h),
            StreamEvent::Block { digest, bytes } => frames.push(CapturedFrame::Block(digest, bytes)),
            StreamEvent::Node { digest, bytes } => frames.push(CapturedFrame::Node(digest, bytes)),
            StreamEvent::End { .. } => {}
        }
    }
    (hdr.expect("header"), frames)
}

fn reencode_stream(hdr: &StreamHeader, frames: &[CapturedFrame]) -> Vec<u8> {
    let mut enc = StreamEncoder::new();
    let mut out = enc.encode_header(hdr).unwrap();
    for f in frames {
        match f {
            CapturedFrame::Block(d, b) => out.extend_from_slice(&enc.encode_block(d, b).unwrap()),
            CapturedFrame::Node(d, b) => out.extend_from_slice(&enc.encode_node(d, b).unwrap()),
        }
    }
    out.extend_from_slice(&enc.encode_end().unwrap());
    out
}

/// Build a raw wire stream with custom header flags/parent_root and valid END SHA-384 framing.
fn build_raw_header_stream(
    flags: u16,
    source_vol: &str,
    parent_root: Digest,
    target_root: Digest,
    frames: &[CapturedFrame],
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&STREAM_MAGIC);
    out.extend_from_slice(&STREAM_VERSION.to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&(source_vol.len() as u16).to_be_bytes());
    out.extend_from_slice(source_vol.as_bytes());
    out.extend_from_slice(parent_root.as_slice());
    out.extend_from_slice(target_root.as_slice());

    let mut nodes = 0u64;
    let mut blocks = 0u64;
    for f in frames {
        match f {
            CapturedFrame::Node(d, b) => {
                nodes += 1;
                out.push(FRAME_NODE);
                out.extend_from_slice(&((CasDigest::LEN + b.len()) as u32).to_be_bytes());
                out.extend_from_slice(d.as_slice());
                out.extend_from_slice(b);
            }
            CapturedFrame::Block(d, b) => {
                blocks += 1;
                out.push(FRAME_BLOCK);
                out.extend_from_slice(&((CasDigest::LEN + b.len()) as u32).to_be_bytes());
                out.extend_from_slice(d.as_slice());
                out.extend_from_slice(b);
            }
        }
    }
    let mut hasher = Sha384::new();
    hasher.update(&out);
    let stream_sha: [u8; 48] = hasher.finalize().into();

    out.push(FRAME_END);
    out.extend_from_slice(&64u32.to_be_bytes());
    out.extend_from_slice(&stream_sha);
    out.extend_from_slice(&nodes.to_be_bytes());
    out.extend_from_slice(&blocks.to_be_bytes());
    out
}

#[test]
fn send_recv_malicious_oscows2_ledger_and_stream_attacks() {
    let src_hs = Rc::new(MemoryHeadStore::new());
    let src_ps = Rc::new(MemoryPackStore::new());
    let src_vol = VolumeId("src-vol".into());
    let t0 = Timespec { sec: 5000, nsec: 0 };
    run(CowFs::format_volume(&*src_hs, &*src_ps, src_vol.clone(), 0, 0, 0o755, t0)).unwrap();

    let src_fs = run(CowFs::open(
        Rc::clone(&src_hs),
        Rc::clone(&src_ps),
        src_vol.clone(),
        CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
        CowFsConfig::local_browser(clock_at(5001)),
    ))
    .unwrap();

    // Create enough files + large extent data so B+tree has height >= 1 (Internal + Leaf + Block).
    let mut rng = SplitMix64::new(0x5E4D_8EC0);
    for i in 0..80usize {
        let mut content = vec![0u8; 320];
        rng.fill_bytes(&mut content);
        cowfs_write_file(&src_fs, &format!("item-{i:03}-padding-to-force-split.dat"), &content);
    }
    let mut big = vec![0u8; 72 * 1024];
    rng.fill_bytes(&mut big);
    cowfs_write_file(&src_fs, "large-extent.bin", &big);
    run(src_fs.commit_tx_group()).unwrap();

    let h1 = run(src_hs.read_head(&src_vol)).unwrap();
    run(src_hs.create_snapshot(&src_vol, "s1", &h1, Timespec { sec: 5100, nsec: 0 })).unwrap();

    // Mutate and create snapshot s2 for incremental testing.
    let mut big2 = vec![0u8; 68 * 1024];
    rng.fill_bytes(&mut big2);
    cowfs_write_file(&src_fs, "inc-extent.bin", &big2);
    run(src_fs.commit_tx_group()).unwrap();
    let h2 = run(src_hs.read_head(&src_vol)).unwrap();
    run(src_hs.create_snapshot(&src_vol, "s2", &h2, Timespec { sec: 5200, nsec: 0 })).unwrap();
    run(src_fs.close_clean()).unwrap();

    // Capture valid full stream (`s1`) and incremental stream (`s1 -> s2`).
    let mut full_sink = VecSink::default();
    let full_resp = run(send_snapshot(
        &*src_hs,
        &*src_ps,
        &src_vol,
        None,
        "s1",
        None,
        false,
        &mut full_sink,
    ))
    .unwrap();
    assert!(full_resp.blocks_sent >= 1);
    assert!(full_resp.nodes_sent >= 3, "expected Internal + Leaves + RootObject");

    let mut inc_sink = VecSink::default();
    let inc_resp = run(send_snapshot(
        &*src_hs,
        &*src_ps,
        &src_vol,
        None,
        "s2",
        Some("s1"),
        false,
        &mut inc_sink,
    ))
    .unwrap();
    assert!(inc_resp.parent_root.is_some());

    let (full_hdr, full_frames) = decode_stream_frames(&full_sink.0);

    // Find indices of a BLOCK frame, a Leaf referencing a block, an Internal node, and RootObject.
    let first_block_idx = full_frames
        .iter()
        .position(|f| matches!(f, CapturedFrame::Block(_, _)))
        .expect("at least one BLOCK frame");
    let first_leaf_idx = full_frames
        .iter()
        .position(|f| matches!(f, CapturedFrame::Node(d, raw) if *d != full_hdr.target_root && matches!(Node::decode_verified(d, raw), Ok(Node::Leaf { .. }))))
        .expect("at least one Leaf frame");
    let first_internal_idx = full_frames
        .iter()
        .position(|f| matches!(f, CapturedFrame::Node(d, raw) if *d != full_hdr.target_root && matches!(Node::decode_verified(d, raw), Ok(Node::Internal { .. }))))
        .expect("at least one Internal frame");
    let root_idx = full_frames
        .iter()
        .position(|f| matches!(f, CapturedFrame::Node(d, _) if *d == full_hdr.target_root))
        .expect("RootObject frame");

    let recv_now = Timespec { sec: 6000, nsec: 0 };

    // 1. Out-of-order: Internal node emitted BEFORE its child Leaf -> EIO.
    {
        let mut frames = full_frames.clone();
        let internal = frames.remove(first_internal_idx);
        frames.insert(first_leaf_idx, internal);
        let bad = reencode_stream(&full_hdr, &frames);
        let dst_hs = MemoryHeadStore::new();
        let dst_ps = MemoryPackStore::new();
        let dst_vol = VolumeId("oob-internal".into());
        assert_eq!(
            run(receive_snapshot(
                &dst_hs,
                &dst_ps,
                ReceiveTarget::UnmountedVolume(&dst_vol),
                None,
                recv_now,
                &mut SliceSource::new(&bad),
            )),
            Err(Errno::EIO)
        );
        assert_eq!(run(dst_hs.read_head(&dst_vol)), Err(Errno::ENOENT));
    }

    // 2. Out-of-order: Leaf referencing a BLOCK emitted BEFORE that BLOCK -> EIO.
    {
        let mut frames = full_frames.clone();
        let blk = frames.remove(first_block_idx);
        // Move the block right before RootObject (after every Leaf).
        let insert_at = frames.len() - 1;
        frames.insert(insert_at, blk);
        let bad = reencode_stream(&full_hdr, &frames);
        let dst_hs = MemoryHeadStore::new();
        let dst_ps = MemoryPackStore::new();
        let dst_vol = VolumeId("oob-block".into());
        assert_eq!(
            run(receive_snapshot(
                &dst_hs,
                &dst_ps,
                ReceiveTarget::UnmountedVolume(&dst_vol),
                None,
                recv_now,
                &mut SliceSource::new(&bad),
            )),
            Err(Errno::EIO)
        );
        assert_eq!(run(dst_hs.read_head(&dst_vol)), Err(Errno::ENOENT));
    }

    // 3. Out-of-order: RootObject emitted first -> EIO.
    {
        let mut frames = full_frames.clone();
        let root_f = frames.remove(root_idx);
        frames.insert(0, root_f);
        let bad = reencode_stream(&full_hdr, &frames);
        let dst_hs = MemoryHeadStore::new();
        let dst_ps = MemoryPackStore::new();
        let dst_vol = VolumeId("oob-root".into());
        assert_eq!(
            run(receive_snapshot(
                &dst_hs,
                &dst_ps,
                ReceiveTarget::UnmountedVolume(&dst_vol),
                None,
                recv_now,
                &mut SliceSource::new(&bad),
            )),
            Err(Errno::EIO)
        );
    }

    // 4. Unreferenced orphan NODE injected -> `ledger.unused != 0` rejects EIO!
    {
        let mut frames = full_frames.clone();
        let (orphan_d, orphan_raw) = Node::empty_leaf().encode().unwrap();
        frames.insert(0, CapturedFrame::Node(orphan_d, orphan_raw));
        let bad = reencode_stream(&full_hdr, &frames);
        let dst_hs = MemoryHeadStore::new();
        let dst_ps = MemoryPackStore::new();
        let dst_vol = VolumeId("orphan-node".into());
        assert_eq!(
            run(receive_snapshot(
                &dst_hs,
                &dst_ps,
                ReceiveTarget::UnmountedVolume(&dst_vol),
                None,
                recv_now,
                &mut SliceSource::new(&bad),
            )),
            Err(Errno::EIO)
        );
    }

    // 5. Unreferenced orphan BLOCK injected -> `ledger.unused != 0` rejects EIO!
    {
        let mut frames = full_frames.clone();
        let orphan_blk = b"this-block-is-never-referenced-by-any-extent".to_vec();
        let orphan_bd = sha384(&orphan_blk);
        frames.insert(0, CapturedFrame::Block(orphan_bd, orphan_blk));
        let bad = reencode_stream(&full_hdr, &frames);
        let dst_hs = MemoryHeadStore::new();
        let dst_ps = MemoryPackStore::new();
        let dst_vol = VolumeId("orphan-block".into());
        assert_eq!(
            run(receive_snapshot(
                &dst_hs,
                &dst_ps,
                ReceiveTarget::UnmountedVolume(&dst_vol),
                None,
                recv_now,
                &mut SliceSource::new(&bad),
            )),
            Err(Errno::EIO)
        );
    }

    // 6. Incremental stream claiming `parent_root` belonging to a DIFFERENT volume in the same store -> ENOENT!
    {
        let shared_hs = MemoryHeadStore::new();
        let shared_ps = MemoryPackStore::new();
        let vol_a = VolumeId("vol-a".into());
        let vol_b = VolumeId("vol-b".into());
        // Receive full `s1` into `vol-a`, and format an unrelated empty `vol-b` in the SAME store.
        run(receive_snapshot(
            &shared_hs,
            &shared_ps,
            ReceiveTarget::UnmountedVolume(&vol_a),
            Some("s1"),
            recv_now,
            &mut SliceSource::new(&full_sink.0),
        ))
        .unwrap();
        run(CowFs::format_volume(&shared_hs, &shared_ps, vol_b.clone(), 0, 0, 0o755, recv_now))
            .unwrap();
        let vol_b_before = run(shared_hs.read_head(&vol_b)).unwrap();

        // Attempting to apply `s1 -> s2` incremental stream onto `vol-b` MUST fail ENOENT!
        assert_eq!(
            run(receive_snapshot(
                &shared_hs,
                &shared_ps,
                ReceiveTarget::UnmountedVolume(&vol_b),
                Some("s2"),
                recv_now,
                &mut SliceSource::new(&inc_sink.0),
            )),
            Err(Errno::ENOENT)
        );
        assert_eq!(run(shared_hs.read_head(&vol_b)).unwrap().root, vol_b_before.root);
    }

    // 7. Flag/parent header mismatches (with valid END SHA-384 framing) -> EIO!
    {
        let dst_hs = MemoryHeadStore::new();
        let dst_ps = MemoryPackStore::new();
        let dst_vol = VolumeId("flag-mismatch".into());

        // (a) STREAM_FLAG_INCREMENTAL with all-zero parent_root.
        let bad_inc_zero = build_raw_header_stream(
            STREAM_FLAG_INCREMENTAL,
            "src-vol",
            CasDigest::ZERO,
            full_hdr.target_root,
            &full_frames,
        );
        assert_eq!(
            run(receive_snapshot(
                &dst_hs,
                &dst_ps,
                ReceiveTarget::UnmountedVolume(&dst_vol),
                None,
                recv_now,
                &mut SliceSource::new(&bad_inc_zero),
            )),
            Err(Errno::EIO)
        );

        // (b) flags == 0 (non-incremental) with non-zero parent_root.
        let bad_full_nonzero = build_raw_header_stream(
            0,
            "src-vol",
            h1.root,
            full_hdr.target_root,
            &full_frames,
        );
        assert_eq!(
            run(receive_snapshot(
                &dst_hs,
                &dst_ps,
                ReceiveTarget::UnmountedVolume(&dst_vol),
                None,
                recv_now,
                &mut SliceSource::new(&bad_full_nonzero),
            )),
            Err(Errno::EIO)
        );
    }

    // 8. Invalid snapshot names (`""`, `"a/b"`, `"a\0b"`) -> EINVAL; collision -> EEXIST.
    {
        let dst_hs = MemoryHeadStore::new();
        let dst_ps = MemoryPackStore::new();
        let dst_vol = VolumeId("snap-names".into());
        for bad_snap in ["", "a/b", "a\0b"] {
            assert_eq!(
                run(receive_snapshot(
                    &dst_hs,
                    &dst_ps,
                    ReceiveTarget::UnmountedVolume(&dst_vol),
                    Some(bad_snap),
                    recv_now,
                    &mut SliceSource::new(&full_sink.0),
                )),
                Err(Errno::EINVAL),
                "bad snapshot name `{bad_snap:?}` must return EINVAL"
            );
        }

        // First receive with snapshot `"s1"` succeeds; duplicate `"s1"` fails EEXIST!
        run(receive_snapshot(
            &dst_hs,
            &dst_ps,
            ReceiveTarget::UnmountedVolume(&dst_vol),
            Some("s1"),
            recv_now,
            &mut SliceSource::new(&full_sink.0),
        ))
        .unwrap();
        assert_eq!(
            run(receive_snapshot(
                &dst_hs,
                &dst_ps,
                ReceiveTarget::UnmountedVolume(&dst_vol),
                Some("s1"),
                recv_now,
                &mut SliceSource::new(&inc_sink.0),
            )),
            Err(Errno::EEXIST)
        );
    }

    // 9. Arbitrary chunk-size StreamSource (1 B, 13 B, 4097 B) yields identical committed root digest!
    for chunk_size in [1usize, 13, 4097] {
        let dst_hs = MemoryHeadStore::new();
        let dst_ps = MemoryPackStore::new();
        let dst_vol = VolumeId(format!("chunk-{chunk_size}"));

        let (head1, _) = run(receive_snapshot(
            &dst_hs,
            &dst_ps,
            ReceiveTarget::UnmountedVolume(&dst_vol),
            Some("s1"),
            recv_now,
            &mut ChunkedSource::new(&full_sink.0, chunk_size),
        ))
        .unwrap();
        assert_eq!(head1.root, h1.root, "chunk_size={chunk_size}: full root mismatch");

        let (head2, _) = run(receive_snapshot(
            &dst_hs,
            &dst_ps,
            ReceiveTarget::UnmountedVolume(&dst_vol),
            Some("s2"),
            Timespec { sec: 6100, nsec: 0 },
            &mut ChunkedSource::new(&inc_sink.0, chunk_size),
        ))
        .unwrap();
        assert_eq!(head2.root, h2.root, "chunk_size={chunk_size}: inc root mismatch");

        let rep = run(verify_volume(&dst_hs, &dst_ps, &dst_vol)).unwrap();
        assert!(
            rep.ok,
            "chunk_size={chunk_size}: verify_volume failed: {:?}",
            rep.errors
        );
    }
}

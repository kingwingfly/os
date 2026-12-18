//! `/sys` virtual filesystem (`sysfs` fstype, `SYSFS_MAGIC`, mirroring Linux `fs/sysfs/`),
//! built on [`crate::fs::kernfs::Kernfs`].
//!
//! Exposes a Linux-compatible device and kernel introspection tree:
//! - `/sys/block/{vd*,loop*}/{dev,ro,size,removable,queue/{logical_block_size,physical_block_size},loop/backing_file}`
//! - `/sys/bus/virtio/devices`
//! - `/sys/class/block/<name>` -> `../../block/<name>`
//! - `/sys/class/net/{lo,tun*}/{ifindex,mtu,operstate,type,flags,address}`
//! - `/sys/class/tty/{console/active,ptmx/dev}`, `/sys/class/misc`
//! - `/sys/devices/virtual/{block,net,tty}`
//! - `/sys/fs/{cgroup,fuse/connections}` (mountpoint for `cgroup2`)
//! - `/sys/kernel/{ostype,osrelease,hostname,pid_max,cgroup_features,debug,security}`

use crate::drivers::dmcrypt::{DM_MAJOR, DmCryptRegistry};
use crate::drivers::loopdev::LoopRegistry;
use crate::drivers::tundev::TunRegistry;
use crate::drivers::vblk::{VBLK_MAJOR, VblkRegistry, vblk_major_minor};
use crate::fs::kernfs::{Kernfs, KernfsNode, KernfsOps};
use crate::{FileType, FsId, Timespec, profiles};
use abi::contract::FsCapabilities;
use std::rc::Rc;
use std::sync::Arc;

/// Live child partition snapshot rendered under `/sys/block/<disk>/<part>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SysBlockPartition {
    pub name: String,
    pub partition: u32,
    pub start_lba: u64,
    pub sectors: u64,
    pub dev_major: u32,
    pub dev_minor: u32,
    pub read_only: bool,
}

/// Live block device snapshot rendered under `/sys/block/<name>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SysBlockDevice {
    pub name: String,
    pub dev_major: u32,
    pub dev_minor: u32,
    pub read_only: bool,
    /// Size in 512-byte sectors (Linux `/sys/block/<dev>/size` convention).
    pub sectors: u64,
    pub logical_block_size: u32,
    pub physical_block_size: u32,
    pub removable: bool,
    pub backing_file: Option<String>,
    pub partitions: Vec<SysBlockPartition>,
    pub slaves: Vec<String>,
}

/// Live network interface snapshot rendered under `/sys/class/net/<name>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SysNetDevice {
    pub name: String,
    pub ifindex: u32,
    pub mtu: u32,
    pub operstate: String,
    /// Linux `ARPHRD_*` (`772` for loopback, `65534` for TUN).
    pub link_type: u32,
    /// Linux `IFF_*` bitmask (`0x9` UP|LOOPBACK, `0x1091` UP|POINTOPOINT|RUNNING|NOARP).
    pub flags: u32,
    pub address: String,
}

/// Kernel identity attributes rendered under `/sys/kernel/*`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SysKernelInfo {
    pub ostype: String,
    pub osrelease: String,
    pub hostname: String,
    pub pid_max: u32,
    pub cgroup_features: String,
}

impl Default for SysKernelInfo {
    fn default() -> Self {
        Self {
            ostype: "OS".into(),
            osrelease: "2.0-os-wasm".into(),
            hostname: "localhost".into(),
            pid_max: 4_194_304,
            cgroup_features: "pids memory io devices kill".into(),
        }
    }
}

/// Non-secret device-mapper identity attributes rendered under `/sys/block/dm-N/dm/*`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SysDmInfo {
    pub name: String,
    pub uuid: String,
}

/// Pluggable live state provider for [`SysFs`].
pub trait SysFsProvider {
    fn block_devices(&self) -> Vec<SysBlockDevice> {
        Vec::new()
    }
    fn dm_info(&self, _block_name: &str) -> Option<SysDmInfo> {
        None
    }
    fn net_devices(&self) -> Vec<SysNetDevice> {
        vec![loopback_net_device()]
    }
    fn kernel_info(&self) -> SysKernelInfo {
        SysKernelInfo::default()
    }
}

/// Default loopback interface entry (`lo`, `ifindex 1`, `mtu 65536`).
pub fn loopback_net_device() -> SysNetDevice {
    SysNetDevice {
        name: "lo".into(),
        ifindex: 1,
        mtu: 65536,
        operstate: "unknown".into(),
        link_type: 772,
        flags: 0x9,
        address: "00:00:00:00:00:00".into(),
    }
}

/// Minimal provider with loopback `lo` and default kernel info.
#[derive(Clone, Copy, Debug, Default)]
pub struct DefaultSysFsProvider;
impl SysFsProvider for DefaultSysFsProvider {}

/// Live [`SysFsProvider`] reading directly from [`VblkRegistry`], [`LoopRegistry`],
/// [`DmCryptRegistry`], and [`TunRegistry`] so `/sys/block` and `/sys/class/net` reflect runtime
/// attach/detach immediately.
#[derive(Clone)]
pub struct RegistrySysFsProvider {
    vblk: Option<Rc<VblkRegistry>>,
    loop_reg: Option<LoopRegistry>,
    dm_reg: Option<Arc<DmCryptRegistry>>,
    tun_reg: Option<Rc<TunRegistry>>,
    kernel: SysKernelInfo,
    hostname_hook: Option<Rc<dyn Fn() -> String>>,
}

impl Default for RegistrySysFsProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl RegistrySysFsProvider {
    pub fn new() -> Self {
        Self {
            vblk: None,
            loop_reg: None,
            dm_reg: None,
            tun_reg: None,
            kernel: SysKernelInfo::default(),
            hostname_hook: None,
        }
    }

    pub fn with_vblk(mut self, vblk: Rc<VblkRegistry>) -> Self {
        self.vblk = Some(vblk);
        self
    }

    pub fn with_loop(mut self, loop_reg: LoopRegistry) -> Self {
        self.loop_reg = Some(loop_reg);
        self
    }

    pub fn with_dm(mut self, dm_reg: Arc<DmCryptRegistry>) -> Self {
        self.dm_reg = Some(dm_reg);
        self
    }

    pub fn with_tun(mut self, tun_reg: Rc<TunRegistry>) -> Self {
        self.tun_reg = Some(tun_reg);
        self
    }

    pub fn with_kernel_info(mut self, kernel: SysKernelInfo) -> Self {
        self.kernel = kernel;
        self
    }

    pub fn with_hostname_hook(mut self, hook: Rc<dyn Fn() -> String>) -> Self {
        self.hostname_hook = Some(hook);
        self
    }
}

impl SysFsProvider for RegistrySysFsProvider {
    fn block_devices(&self) -> Vec<SysBlockDevice> {
        let mut out = Vec::new();
        if let Some(vblk) = &self.vblk {
            for (idx, (name, dev)) in vblk.list_whole_disks().into_iter().enumerate() {
                let (major, minor) =
                    vblk_major_minor(&name).unwrap_or((VBLK_MAJOR, (idx as u32) * 129));
                let size_bytes = dev.size_bytes().unwrap_or(0);
                let partitions = vblk
                    .list_partitions_for(&name)
                    .into_iter()
                    .map(|(pname, part_num, pdev)| {
                        let (pmajor, pminor) = vblk_major_minor(&pname)
                            .unwrap_or((VBLK_MAJOR, minor.saturating_add(part_num)));
                        let pm = pdev.partition_meta();
                        let pbytes = pdev.size_bytes().unwrap_or(0);
                        SysBlockPartition {
                            name: pname,
                            partition: part_num,
                            start_lba: pm.as_ref().map(|m| m.start_lba).unwrap_or(0),
                            sectors: pbytes / 512,
                            dev_major: pmajor,
                            dev_minor: pminor,
                            read_only: pdev.is_read_only(),
                        }
                    })
                    .collect();
                out.push(SysBlockDevice {
                    name,
                    dev_major: major,
                    dev_minor: minor,
                    read_only: dev.is_read_only(),
                    sectors: size_bytes / 512,
                    logical_block_size: dev.logical_block_size(),
                    physical_block_size: dev.physical_block_size(),
                    removable: false,
                    backing_file: None,
                    partitions,
                    slaves: Vec::new(),
                });
            }
        }
        if let Some(loop_reg) = &self.loop_reg {
            for (idx, st) in loop_reg.list_bound() {
                let bytes = if st.sizelimit > 0 {
                    st.sizelimit
                } else {
                    st.backing_size.saturating_sub(st.offset)
                };
                out.push(SysBlockDevice {
                    name: format!("loop{idx}"),
                    dev_major: 7,
                    dev_minor: idx as u32,
                    read_only: st.read_only,
                    sectors: bytes / 512,
                    logical_block_size: 512,
                    physical_block_size: 512,
                    removable: false,
                    backing_file: if st.file_name.is_empty() {
                        None
                    } else {
                        Some(st.file_name)
                    },
                    partitions: Vec::new(),
                    slaves: Vec::new(),
                });
            }
        }
        if let Some(dm_reg) = &self.dm_reg {
            for st in dm_reg.list_devices() {
                let mut slaves = Vec::new();
                if let Some(dev_short) = st.backing_path.strip_prefix("/dev/")
                    && !dev_short.contains('/')
                    && !dev_short.is_empty()
                {
                    slaves.push(dev_short.to_string());
                }
                out.push(SysBlockDevice {
                    name: format!("dm-{}", st.dm_minor),
                    dev_major: DM_MAJOR,
                    dev_minor: st.dm_minor,
                    read_only: st.read_only,
                    sectors: st.data_size / 512,
                    logical_block_size: st.sector_size,
                    physical_block_size: st.sector_size,
                    removable: false,
                    backing_file: None,
                    partitions: Vec::new(),
                    slaves,
                });
            }
        }
        out
    }

    fn dm_info(&self, block_name: &str) -> Option<SysDmInfo> {
        let minor = block_name.strip_prefix("dm-")?.parse::<u32>().ok()?;
        let dm_reg = self.dm_reg.as_ref()?;
        let st = dm_reg
            .list_devices()
            .into_iter()
            .find(|d| d.dm_minor == minor)?;
        let uuid = if st.uuid.is_empty() {
            String::new()
        } else {
            format!("CRYPT-LUKS2-{}-{}", st.uuid, st.name)
        };
        Some(SysDmInfo {
            name: st.name,
            uuid,
        })
    }

    fn net_devices(&self) -> Vec<SysNetDevice> {
        let mut out = vec![loopback_net_device()];
        if let Some(tun) = &self.tun_reg {
            for (i, (name, mtu, up)) in tun.list_interfaces().into_iter().enumerate() {
                out.push(SysNetDevice {
                    name,
                    ifindex: (i as u32) + 2,
                    mtu: u32::from(mtu),
                    operstate: if up { "up".into() } else { "down".into() },
                    link_type: 65534,
                    flags: if up { 0x1091 } else { 0x1090 },
                    address: "00:00:00:00:00:00".into(),
                });
            }
        }
        out
    }

    fn kernel_info(&self) -> SysKernelInfo {
        let mut info = self.kernel.clone();
        if let Some(hook) = &self.hostname_hook {
            let h = hook();
            if !h.is_empty() {
                info.hostname = h;
            }
        }
        info
    }
}

/// [`KernfsOps`] adapter implementing the `/sys` tree over any [`SysFsProvider`].
pub struct SysFsOps<P = DefaultSysFsProvider> {
    provider: P,
}

impl<P: SysFsProvider> KernfsOps for SysFsOps<P> {
    fn capabilities(&self) -> FsCapabilities {
        profiles::SYSFS
    }

    fn resolve(&self, path: &str) -> Option<KernfsNode> {
        if path.is_empty() {
            return Some(KernfsNode::Dir {
                mode: 0o555,
                children: vec![
                    ("block".into(), FileType::Dir),
                    ("bus".into(), FileType::Dir),
                    ("class".into(), FileType::Dir),
                    ("devices".into(), FileType::Dir),
                    ("fs".into(), FileType::Dir),
                    ("kernel".into(), FileType::Dir),
                ],
            });
        }
        let ro_file = |bytes: Vec<u8>| KernfsNode::File {
            mode: 0o444,
            writable: false,
            bytes,
        };
        let segs: Vec<&str> = path.split('/').collect();
        match segs.as_slice() {
            ["block"] => {
                let mut children: Vec<(String, FileType)> = self
                    .provider
                    .block_devices()
                    .into_iter()
                    .map(|d| (d.name, FileType::Dir))
                    .collect();
                children.sort_by(|a, b| a.0.cmp(&b.0));
                Some(KernfsNode::Dir {
                    mode: 0o555,
                    children,
                })
            }
            ["block", dev_name, rest @ ..] => {
                let dev = self
                    .provider
                    .block_devices()
                    .into_iter()
                    .find(|d| d.name == *dev_name)?;
                match rest {
                    [] => {
                        let mut children: Vec<(String, FileType)> = vec![
                            ("dev".into(), FileType::File),
                            ("queue".into(), FileType::Dir),
                            ("removable".into(), FileType::File),
                            ("ro".into(), FileType::File),
                            ("size".into(), FileType::File),
                        ];
                        if dev.backing_file.is_some() {
                            children.push(("loop".into(), FileType::Dir));
                        }
                        if self.provider.dm_info(dev_name).is_some() {
                            children.push(("dm".into(), FileType::Dir));
                        }
                        if !dev.slaves.is_empty() {
                            children.push(("slaves".into(), FileType::Dir));
                        }
                        for p in &dev.partitions {
                            children.push((p.name.clone(), FileType::Dir));
                        }
                        children.sort_by(|a, b| a.0.cmp(&b.0));
                        Some(KernfsNode::Dir {
                            mode: 0o555,
                            children,
                        })
                    }
                    ["dev"] => Some(ro_file(
                        format!("{}:{}\n", dev.dev_major, dev.dev_minor).into_bytes(),
                    )),
                    ["ro"] => Some(ro_file(
                        format!("{}\n", if dev.read_only { 1 } else { 0 }).into_bytes(),
                    )),
                    ["size"] => Some(ro_file(format!("{}\n", dev.sectors).into_bytes())),
                    ["removable"] => Some(ro_file(
                        format!("{}\n", if dev.removable { 1 } else { 0 }).into_bytes(),
                    )),
                    ["queue"] => Some(KernfsNode::Dir {
                        mode: 0o555,
                        children: vec![
                            ("logical_block_size".into(), FileType::File),
                            ("physical_block_size".into(), FileType::File),
                        ],
                    }),
                    ["queue", "logical_block_size"] => {
                        Some(ro_file(format!("{}\n", dev.logical_block_size).into_bytes()))
                    }
                    ["queue", "physical_block_size"] => Some(ro_file(
                        format!("{}\n", dev.physical_block_size).into_bytes(),
                    )),
                    ["loop"] if dev.backing_file.is_some() => Some(KernfsNode::Dir {
                        mode: 0o555,
                        children: vec![("backing_file".into(), FileType::File)],
                    }),
                    ["loop", "backing_file"] => {
                        Some(ro_file(format!("{}\n", dev.backing_file?).into_bytes()))
                    }
                    ["dm"] if self.provider.dm_info(dev_name).is_some() => Some(KernfsNode::Dir {
                        mode: 0o555,
                        children: vec![
                            ("name".into(), FileType::File),
                            ("uuid".into(), FileType::File),
                        ],
                    }),
                    ["dm", "name"] => {
                        let dm = self.provider.dm_info(dev_name)?;
                        Some(ro_file(format!("{}\n", dm.name).into_bytes()))
                    }
                    ["dm", "uuid"] => {
                        let dm = self.provider.dm_info(dev_name)?;
                        Some(ro_file(format!("{}\n", dm.uuid).into_bytes()))
                    }
                    ["slaves"] if !dev.slaves.is_empty() => {
                        let mut children: Vec<(String, FileType)> = dev
                            .slaves
                            .iter()
                            .map(|s| (s.clone(), FileType::Symlink))
                            .collect();
                        children.sort_by(|a, b| a.0.cmp(&b.0));
                        Some(KernfsNode::Dir {
                            mode: 0o555,
                            children,
                        })
                    }
                    ["slaves", slave] if dev.slaves.iter().any(|s| s == slave) => {
                        Some(KernfsNode::Symlink {
                            target: format!("../../{slave}"),
                        })
                    }
                    [part_name, part_rest @ ..] => {
                        let part = dev.partitions.iter().find(|p| p.name == *part_name)?;
                        match part_rest {
                            [] => Some(KernfsNode::Dir {
                                mode: 0o555,
                                children: vec![
                                    ("dev".into(), FileType::File),
                                    ("partition".into(), FileType::File),
                                    ("ro".into(), FileType::File),
                                    ("size".into(), FileType::File),
                                    ("start".into(), FileType::File),
                                ],
                            }),
                            ["dev"] => Some(ro_file(
                                format!("{}:{}\n", part.dev_major, part.dev_minor).into_bytes(),
                            )),
                            ["partition"] => {
                                Some(ro_file(format!("{}\n", part.partition).into_bytes()))
                            }
                            ["ro"] => Some(ro_file(
                                format!("{}\n", if part.read_only { 1 } else { 0 }).into_bytes(),
                            )),
                            ["size"] => Some(ro_file(format!("{}\n", part.sectors).into_bytes())),
                            ["start"] => {
                                Some(ro_file(format!("{}\n", part.start_lba).into_bytes()))
                            }
                            _ => None,
                        }
                    }
                }
            }
            ["bus"] => Some(KernfsNode::Dir {
                mode: 0o555,
                children: vec![("virtio".into(), FileType::Dir)],
            }),
            ["bus", "virtio"] => Some(KernfsNode::Dir {
                mode: 0o555,
                children: vec![("devices".into(), FileType::Dir)],
            }),
            ["bus", "virtio", "devices"] => {
                let mut children: Vec<(String, FileType)> = self
                    .provider
                    .block_devices()
                    .into_iter()
                    .filter(|d| d.name.starts_with("vd"))
                    .map(|d| (d.name, FileType::Symlink))
                    .collect();
                children.sort_by(|a, b| a.0.cmp(&b.0));
                Some(KernfsNode::Dir {
                    mode: 0o555,
                    children,
                })
            }
            ["bus", "virtio", "devices", dev_name] if dev_name.starts_with("vd") => {
                self.provider
                    .block_devices()
                    .into_iter()
                    .find(|d| d.name == *dev_name)?;
                Some(KernfsNode::Symlink {
                    target: format!("../../../block/{dev_name}"),
                })
            }
            ["class"] => Some(KernfsNode::Dir {
                mode: 0o555,
                children: vec![
                    ("block".into(), FileType::Dir),
                    ("misc".into(), FileType::Dir),
                    ("net".into(), FileType::Dir),
                    ("tty".into(), FileType::Dir),
                ],
            }),
            ["class", "misc"] => Some(KernfsNode::Dir {
                mode: 0o555,
                children: vec![
                    ("device-mapper".into(), FileType::Dir),
                    ("loop-control".into(), FileType::Dir),
                    ("tun".into(), FileType::Dir),
                ],
            }),
            ["class", "misc", "device-mapper"] => Some(KernfsNode::Dir {
                mode: 0o555,
                children: vec![("dev".into(), FileType::File)],
            }),
            ["class", "misc", "device-mapper", "dev"] => Some(ro_file(b"10:236\n".to_vec())),
            ["class", "misc", "loop-control"] => Some(KernfsNode::Dir {
                mode: 0o555,
                children: vec![("dev".into(), FileType::File)],
            }),
            ["class", "misc", "loop-control", "dev"] => Some(ro_file(b"10:237\n".to_vec())),
            ["class", "misc", "tun"] => Some(KernfsNode::Dir {
                mode: 0o555,
                children: vec![("dev".into(), FileType::File)],
            }),
            ["class", "misc", "tun", "dev"] => Some(ro_file(b"10:200\n".to_vec())),
            ["class", "block"] => {
                let mut children: Vec<(String, FileType)> = Vec::new();
                for d in self.provider.block_devices() {
                    children.push((d.name, FileType::Symlink));
                    for p in d.partitions {
                        children.push((p.name, FileType::Symlink));
                    }
                }
                children.sort_by(|a, b| a.0.cmp(&b.0));
                Some(KernfsNode::Dir {
                    mode: 0o555,
                    children,
                })
            }
            ["class", "block", dev_name] => {
                let devs = self.provider.block_devices();
                if devs.iter().any(|d| d.name == *dev_name) {
                    return Some(KernfsNode::Symlink {
                        target: format!("../../block/{dev_name}"),
                    });
                }
                for d in &devs {
                    if d.partitions.iter().any(|p| p.name == *dev_name) {
                        return Some(KernfsNode::Symlink {
                            target: format!("../../block/{}/{dev_name}", d.name),
                        });
                    }
                }
                None
            }
            ["class", "net"] => {
                let mut children: Vec<(String, FileType)> = self
                    .provider
                    .net_devices()
                    .into_iter()
                    .map(|d| (d.name, FileType::Dir))
                    .collect();
                children.sort_by(|a, b| a.0.cmp(&b.0));
                Some(KernfsNode::Dir {
                    mode: 0o555,
                    children,
                })
            }
            ["class", "net", net_name, rest @ ..] => {
                let net = self
                    .provider
                    .net_devices()
                    .into_iter()
                    .find(|d| d.name == *net_name)?;
                match rest {
                    [] => Some(KernfsNode::Dir {
                        mode: 0o555,
                        children: vec![
                            ("address".into(), FileType::File),
                            ("flags".into(), FileType::File),
                            ("ifindex".into(), FileType::File),
                            ("mtu".into(), FileType::File),
                            ("operstate".into(), FileType::File),
                            ("type".into(), FileType::File),
                        ],
                    }),
                    ["address"] => Some(ro_file(format!("{}\n", net.address).into_bytes())),
                    ["flags"] => Some(ro_file(format!("0x{:x}\n", net.flags).into_bytes())),
                    ["ifindex"] => Some(ro_file(format!("{}\n", net.ifindex).into_bytes())),
                    ["mtu"] => Some(ro_file(format!("{}\n", net.mtu).into_bytes())),
                    ["operstate"] => Some(ro_file(format!("{}\n", net.operstate).into_bytes())),
                    ["type"] => Some(ro_file(format!("{}\n", net.link_type).into_bytes())),
                    _ => None,
                }
            }
            ["class", "tty"] => Some(KernfsNode::Dir {
                mode: 0o555,
                children: vec![
                    ("console".into(), FileType::Dir),
                    ("ptmx".into(), FileType::Dir),
                ],
            }),
            ["class", "tty", "console"] => Some(KernfsNode::Dir {
                mode: 0o555,
                children: vec![("active".into(), FileType::File)],
            }),
            ["class", "tty", "console", "active"] => Some(ro_file(b"tty0\n".to_vec())),
            ["class", "tty", "ptmx"] => Some(KernfsNode::Dir {
                mode: 0o555,
                children: vec![("dev".into(), FileType::File)],
            }),
            ["class", "tty", "ptmx", "dev"] => Some(ro_file(b"5:2\n".to_vec())),
            ["devices"] => Some(KernfsNode::Dir {
                mode: 0o555,
                children: vec![("virtual".into(), FileType::Dir)],
            }),
            ["devices", "virtual"] => Some(KernfsNode::Dir {
                mode: 0o555,
                children: vec![
                    ("block".into(), FileType::Dir),
                    ("net".into(), FileType::Dir),
                    ("tty".into(), FileType::Dir),
                ],
            }),
            ["devices", "virtual", "block"] => {
                let mut children: Vec<(String, FileType)> = self
                    .provider
                    .block_devices()
                    .into_iter()
                    .map(|d| (d.name, FileType::Symlink))
                    .collect();
                children.sort_by(|a, b| a.0.cmp(&b.0));
                Some(KernfsNode::Dir {
                    mode: 0o555,
                    children,
                })
            }
            ["devices", "virtual", "block", dev_name] => {
                self.provider
                    .block_devices()
                    .into_iter()
                    .find(|d| d.name == *dev_name)?;
                Some(KernfsNode::Symlink {
                    target: format!("../../../block/{dev_name}"),
                })
            }
            ["devices", "virtual", "net"] => {
                let mut children: Vec<(String, FileType)> = self
                    .provider
                    .net_devices()
                    .into_iter()
                    .map(|d| (d.name, FileType::Symlink))
                    .collect();
                children.sort_by(|a, b| a.0.cmp(&b.0));
                Some(KernfsNode::Dir {
                    mode: 0o555,
                    children,
                })
            }
            ["devices", "virtual", "net", net_name] => {
                self.provider
                    .net_devices()
                    .into_iter()
                    .find(|d| d.name == *net_name)?;
                Some(KernfsNode::Symlink {
                    target: format!("../../../class/net/{net_name}"),
                })
            }
            ["devices", "virtual", "tty"] => Some(KernfsNode::Dir {
                mode: 0o555,
                children: vec![
                    ("console".into(), FileType::Symlink),
                    ("ptmx".into(), FileType::Symlink),
                ],
            }),
            ["devices", "virtual", "tty", name @ ("console" | "ptmx")] => Some(KernfsNode::Symlink {
                target: format!("../../../class/tty/{name}"),
            }),
            ["fs"] => Some(KernfsNode::Dir {
                mode: 0o755,
                children: vec![
                    ("cgroup".into(), FileType::Dir),
                    ("fuse".into(), FileType::Dir),
                ],
            }),
            ["fs", "cgroup"] => Some(KernfsNode::Dir {
                mode: 0o755,
                children: Vec::new(),
            }),
            ["fs", "fuse"] => Some(KernfsNode::Dir {
                mode: 0o755,
                children: vec![("connections".into(), FileType::Dir)],
            }),
            ["fs", "fuse", "connections"] => Some(KernfsNode::Dir {
                mode: 0o755,
                children: Vec::new(),
            }),
            ["kernel"] => Some(KernfsNode::Dir {
                mode: 0o755,
                children: vec![
                    ("cgroup_features".into(), FileType::File),
                    ("debug".into(), FileType::Dir),
                    ("hostname".into(), FileType::File),
                    ("osrelease".into(), FileType::File),
                    ("ostype".into(), FileType::File),
                    ("pid_max".into(), FileType::File),
                    ("security".into(), FileType::Dir),
                ],
            }),
            ["kernel", "debug"] => Some(KernfsNode::Dir {
                mode: 0o700,
                children: Vec::new(),
            }),
            ["kernel", "security"] => Some(KernfsNode::Dir {
                mode: 0o755,
                children: Vec::new(),
            }),
            ["kernel", attr] => {
                let info = self.provider.kernel_info();
                let val = match *attr {
                    "ostype" => format!("{}\n", info.ostype),
                    "osrelease" => format!("{}\n", info.osrelease),
                    "hostname" => format!("{}\n", info.hostname),
                    "pid_max" => format!("{}\n", info.pid_max),
                    "cgroup_features" => format!("{}\n", info.cgroup_features),
                    _ => return None,
                };
                Some(ro_file(val.into_bytes()))
            }
            _ => None,
        }
    }
}

/// `/sys` virtual filesystem (`sysfs` fstype, `SYSFS_MAGIC`).
pub type SysFs<P = DefaultSysFsProvider> = Kernfs<SysFsOps<P>>;

impl<P: SysFsProvider> SysFs<P> {
    pub fn with_provider(id: FsId, mounted_at: Timespec, provider: P) -> Self {
        Kernfs::new(id, mounted_at, SysFsOps { provider })
    }
}

/// Construct a [`SysFs`] instance (convenience constructor matching `ProcFs::new`).
pub fn new_sysfs<P: SysFsProvider>(id: FsId, mounted_at: Timespec, provider: P) -> SysFs<P> {
    SysFs::with_provider(id, mounted_at, provider)
}

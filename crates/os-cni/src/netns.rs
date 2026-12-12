//! Network namespace interface drivers: `UserspaceNetnsDriver` + optional `LinuxTunNetnsDriver`.

use crate::spec::{
    CNI_ERR_INTERNAL, CNI_ERR_IO_FAILURE, CniAttachmentDescriptor, CniError, DriverMode,
    load_attachment, save_cni_attachment, validate_no_symlinks_on_existing_path,
};
use std::net::Ipv4Addr;
use std::path::Path;

pub trait NetnsDriver: Send + Sync {
    fn driver_name(&self) -> &'static str;

    fn setup_interface(
        &self,
        state_dir: &Path,
        desc: &CniAttachmentDescriptor,
    ) -> Result<String, CniError>;

    fn check_interface(
        &self,
        state_dir: &Path,
        desc: &CniAttachmentDescriptor,
    ) -> Result<(), CniError>;

    fn delete_interface(
        &self,
        state_dir: &Path,
        container_id: &str,
        netns: &str,
        ifname: &str,
    ) -> Result<(), CniError>;
}

/// Portable userspace CNI driver: persists atomic `0600` attachment descriptors consumed by
/// `containerd-shim-os` and `os-native` when wiring pods to `NativeOverlaySwitch`.
#[derive(Clone, Debug, Default)]
pub struct UserspaceNetnsDriver;

impl NetnsDriver for UserspaceNetnsDriver {
    fn driver_name(&self) -> &'static str {
        "userspace"
    }

    fn setup_interface(
        &self,
        state_dir: &Path,
        desc: &CniAttachmentDescriptor,
    ) -> Result<String, CniError> {
        let mut stored = desc.clone();
        stored.driver = "userspace".to_string();
        save_cni_attachment(state_dir, &stored)?;
        Ok("userspace".to_string())
    }

    fn check_interface(
        &self,
        state_dir: &Path,
        desc: &CniAttachmentDescriptor,
    ) -> Result<(), CniError> {
        let Some(existing) = load_attachment(
            state_dir,
            &desc.tenant,
            &desc.network,
            &desc.container_id,
            &desc.ifname,
        )?
        else {
            return Err(CniError::new(
                CNI_ERR_INTERNAL,
                "userspace CNI attachment missing",
                format!("no attachment descriptor for '{}'", desc.container_id),
            ));
        };
        if existing != *desc {
            return Err(CniError::new(
                CNI_ERR_INTERNAL,
                "userspace CNI attachment mismatch",
                format!("attachment drift for '{}'", desc.container_id),
            ));
        }
        Ok(())
    }

    fn delete_interface(
        &self,
        state_dir: &Path,
        container_id: &str,
        _netns: &str,
        _ifname: &str,
    ) -> Result<(), CniError> {
        let _ = (state_dir, container_id);
        Ok(())
    }
}

/// Optional Linux kernel `/dev/net/tun` + `setns(CLONE_NEWNET)` driver for privileged hosts
/// with `CAP_NET_ADMIN`, with transactional setup in both Linux and automatic mode.
#[derive(Clone, Debug)]
pub struct LinuxTunNetnsDriver {
    pub mode: DriverMode,
}

impl Default for LinuxTunNetnsDriver {
    fn default() -> Self {
        Self {
            mode: DriverMode::Auto,
        }
    }
}

impl NetnsDriver for LinuxTunNetnsDriver {
    fn driver_name(&self) -> &'static str {
        match self.mode {
            DriverMode::Userspace => "userspace",
            DriverMode::Linux => "linux-tun",
            DriverMode::Auto => "linux-tun",
        }
    }

    fn setup_interface(
        &self,
        state_dir: &Path,
        desc: &CniAttachmentDescriptor,
    ) -> Result<String, CniError> {
        if self.mode == DriverMode::Userspace {
            return UserspaceNetnsDriver.setup_interface(state_dir, desc);
        }
        #[cfg(target_os = "linux")]
        {
            setup_linux_tun_in_netns(desc, state_dir)?;
            Ok("linux-tun".into())
        }
        #[cfg(not(target_os = "linux"))]
        Err(CniError::new(
            CNI_ERR_IO_FAILURE,
            "linux-tun unavailable",
            "select userspace explicitly",
        ))
    }

    fn check_interface(
        &self,
        state_dir: &Path,
        desc: &CniAttachmentDescriptor,
    ) -> Result<(), CniError> {
        UserspaceNetnsDriver.check_interface(state_dir, desc)?;
        #[cfg(target_os = "linux")]
        if self.mode != DriverMode::Userspace
            && desc.driver == "linux-tun"
            && !desc.netns.is_empty()
        {
            check_linux_tun_in_netns(desc)?;
        }
        Ok(())
    }

    fn delete_interface(
        &self,
        state_dir: &Path,
        container_id: &str,
        netns: &str,
        ifname: &str,
    ) -> Result<(), CniError> {
        #[cfg(target_os = "linux")]
        if self.mode != DriverMode::Userspace && !netns.is_empty() && !ifname.is_empty() {
            teardown_linux_tun_in_netns(netns, ifname)?;
        }
        UserspaceNetnsDriver.delete_interface(state_dir, container_id, netns, ifname)
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::ffi::CString;
    use std::fs::{File, OpenOptions};
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::fs::OpenOptionsExt;

    fn error(e: io::Error) -> CniError {
        CniError::new(
            CNI_ERR_IO_FAILURE,
            "Linux network interface operation failed",
            e.to_string(),
        )
    }

    fn in_namespace(
        path: &str,
        absent_ok: bool,
        op: impl FnOnce() -> io::Result<()> + Send,
    ) -> Result<(), CniError> {
        validate_no_symlinks_on_existing_path(Path::new(path), "CNI_NETNS")?;
        let ns = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
        {
            Err(e) if absent_ok && e.kind() == io::ErrorKind::NotFound => return Ok(()),
            other => other.map_err(error)?,
        };
        std::thread::scope(|scope| {
            scope
                .spawn(move || {
                    if unsafe { libc::setns(ns.as_raw_fd(), libc::CLONE_NEWNET) } < 0 {
                        return Err(io::Error::last_os_error());
                    }
                    op()
                })
                .join()
        })
        .map_err(|_| CniError::new(CNI_ERR_INTERNAL, "netns worker panicked", ""))?
        .map_err(error)
    }

    fn ctl_socket() -> io::Result<File> {
        let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(unsafe { File::from_raw_fd(fd) })
    }

    fn ioctl(file: &File, cmd: libc::c_ulong, arg: *mut libc::c_void) -> io::Result<()> {
        if unsafe { libc::ioctl(file.as_raw_fd(), cmd, arg) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn ioctl_val(file: &File, cmd: libc::c_ulong, arg: libc::c_ulong) -> io::Result<()> {
        if unsafe { libc::ioctl(file.as_raw_fd(), cmd, arg) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn tun(name: &str, exclusive: bool) -> io::Result<File> {
        let fd = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/net/tun")?;
        let mut req = make_ifreq(name);
        let flags =
            libc::IFF_TUN | libc::IFF_NO_PI | if exclusive { libc::IFF_TUN_EXCL } else { 0 };
        req[16..18].copy_from_slice(&(flags as u16).to_ne_bytes());
        ioctl(&fd, libc::TUNSETIFF as _, req.as_mut_ptr().cast())?;
        Ok(fd)
    }

    fn address(ip: Ipv4Addr) -> libc::sockaddr {
        let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        addr.sin_family = libc::AF_INET as _;
        addr.sin_addr.s_addr = u32::from_ne_bytes(ip.octets());
        unsafe { std::mem::transmute(addr) }
    }

    fn parse_ip(ip: &str) -> io::Result<Ipv4Addr> {
        ip.parse().map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid attachment IPv4 address",
            )
        })
    }

    fn mask(prefix: u8) -> io::Result<Ipv4Addr> {
        if !(1..=32).contains(&prefix) {
            return Err(io::Error::other("invalid network prefix"));
        }
        Ok(Ipv4Addr::from(u32::MAX << (32 - prefix)))
    }

    pub(super) fn setup_linux_tun_in_netns(
        desc: &CniAttachmentDescriptor,
        state: &Path,
    ) -> Result<(), CniError> {
        in_namespace(&desc.netns, false, || {
            let ip = parse_ip(&desc.ip)?;
            let mask = mask(desc.prefix_len)?;
            let gateway = parse_ip(&desc.gateway)?;
            let interface = tun(&desc.ifname, true)?;
            // Until the last ioctl, closing this fd rolls back the link, addresses and routes.
            let sock = ctl_socket()?;
            for (cmd, addr) in [
                (libc::SIOCSIFADDR, ip),
                (libc::SIOCSIFDSTADDR, gateway),
                (libc::SIOCSIFNETMASK, mask),
            ] {
                let mut req = make_ifreq(&desc.ifname);
                write_sockaddr_in(&mut req[16..32], addr);
                ioctl(&sock, cmd as _, req.as_mut_ptr().cast())?;
            }
            let mut req = make_ifreq(&desc.ifname);
            req[16..20].copy_from_slice(&(desc.mtu as i32).to_ne_bytes());
            ioctl(&sock, libc::SIOCSIFMTU as _, req.as_mut_ptr().cast())?;
            ioctl(&sock, libc::SIOCGIFFLAGS as _, req.as_mut_ptr().cast())?;
            let flags = i16::from_ne_bytes([req[16], req[17]]) | libc::IFF_UP as i16;
            req[16..18].copy_from_slice(&flags.to_ne_bytes());
            ioctl(&sock, libc::SIOCSIFFLAGS as _, req.as_mut_ptr().cast())?;

            let dev = CString::new(desc.ifname.as_bytes()).map_err(io::Error::other)?;
            let mut route: libc::rtentry = unsafe { std::mem::zeroed() };
            route.rt_dst = address(ip & mask);
            route.rt_gateway = address(gateway);
            route.rt_genmask = address(mask);
            route.rt_flags = libc::RTF_UP | libc::RTF_GATEWAY;
            route.rt_dev = dev.as_ptr().cast_mut();
            route.rt_metric = 2;
            ioctl(
                &sock,
                libc::SIOCADDRT as _,
                (&mut route as *mut libc::rtentry).cast(),
            )?;
            save_cni_attachment(state, desc).map_err(io::Error::other)?;
            ioctl_val(&interface, libc::TUNSETPERSIST as _, 1)
        })
    }

    pub(super) fn check_linux_tun_in_netns(desc: &CniAttachmentDescriptor) -> Result<(), CniError> {
        in_namespace(&desc.netns, false, || {
            let sock = ctl_socket()?;
            let mut req = make_ifreq(&desc.ifname);
            ioctl(&sock, libc::SIOCGIFFLAGS as _, req.as_mut_ptr().cast())?;
            if i16::from_ne_bytes([req[16], req[17]]) & libc::IFF_UP as i16 == 0 {
                return Err(io::Error::other("interface down"));
            }
            let ip = parse_ip(&desc.ip)?;
            let mask = mask(desc.prefix_len)?;
            for (cmd, addr) in [(libc::SIOCGIFADDR, ip), (libc::SIOCGIFNETMASK, mask)] {
                ioctl(&sock, cmd as _, req.as_mut_ptr().cast())?;
                if req[20..24] != addr.octets() {
                    return Err(io::Error::other("interface address mismatch"));
                }
            }
            ioctl(&sock, libc::SIOCGIFMTU as _, req.as_mut_ptr().cast())?;
            if u32::from_ne_bytes(req[16..20].try_into().unwrap()) != u32::from(desc.mtu) {
                return Err(io::Error::other("interface MTU mismatch"));
            }
            let routes = std::fs::read_to_string("/proc/thread-self/net/route")?;
            if !has_route(
                &routes,
                &desc.ifname,
                ip & mask,
                parse_ip(&desc.gateway)?,
                mask,
            ) {
                return Err(io::Error::other("gateway route missing"));
            }
            Ok(())
        })
    }

    pub(super) fn has_route(
        routes: &str,
        interface: &str,
        dst: Ipv4Addr,
        gateway: Ipv4Addr,
        mask: Ipv4Addr,
    ) -> bool {
        routes.lines().any(|line| {
            let cols: Vec<_> = line.split_whitespace().collect();
            let bits = |i: usize| u32::from_str_radix(cols[i], 16).ok();
            cols.len() >= 8
                && cols[0] == interface
                && bits(3).is_some_and(|f| f & 3 == 3)
                && [(1, dst), (2, gateway), (7, mask)]
                    .iter()
                    .all(|&(i, addr)| bits(i) == Some(u32::from_ne_bytes(addr.octets())))
        })
    }

    pub(super) fn teardown_linux_tun_in_netns(path: &str, ifname: &str) -> Result<(), CniError> {
        in_namespace(path, true, || {
            let name = CString::new(ifname).map_err(io::Error::other)?;
            if unsafe { libc::if_nametoindex(name.as_ptr()) } == 0 {
                let e = io::Error::last_os_error();
                if matches!(
                    e.raw_os_error(),
                    Some(libc::ENODEV | libc::ENXIO | libc::ENOENT)
                ) {
                    return Ok(());
                }
                return Err(e);
            }
            let interface = tun(ifname, false)?;
            ioctl_val(&interface, libc::TUNSETPERSIST as _, 0)
        })
    }
}

#[cfg(target_os = "linux")]
use linux::{check_linux_tun_in_netns, setup_linux_tun_in_netns, teardown_linux_tun_in_netns};

#[cfg(target_os = "linux")]
fn make_ifreq(ifname: &str) -> [u8; 40] {
    let mut ifr = [0u8; 40];
    let bytes = ifname.as_bytes();
    let len = bytes.len().min(15);
    ifr[..len].copy_from_slice(&bytes[..len]);
    ifr
}

#[cfg(target_os = "linux")]
fn write_sockaddr_in(dst: &mut [u8], ip: Ipv4Addr) {
    dst.fill(0);
    let family = libc::AF_INET as u16;
    dst[0..2].copy_from_slice(&family.to_ne_bytes());
    dst[4..8].copy_from_slice(&ip.octets());
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    #[test]
    fn check_requires_advertised_gateway_route_on_the_right_link() {
        let dst = Ipv4Addr::new(10, 65, 0, 0);
        let gw = Ipv4Addr::new(10, 65, 0, 1);
        let mask = Ipv4Addr::new(255, 255, 255, 0);
        let native = |a: Ipv4Addr| u32::from_ne_bytes(a.octets());
        let table = format!(
            "eth1 {:08X} {:08X} 0003 0 0 1 {:08X}\n",
            native(dst),
            native(gw),
            native(mask)
        );
        assert!(linux::has_route(&table, "eth1", dst, gw, mask));
        assert!(!linux::has_route(&table, "eth0", dst, gw, mask));
        assert!(!linux::has_route(
            &table,
            "eth1",
            dst,
            Ipv4Addr::LOCALHOST,
            mask
        ));
        assert!(!linux::has_route(
            &table.replace("0003 ", "0001 "),
            "eth1",
            dst,
            gw,
            mask
        ));
    }
}

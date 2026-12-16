//! Native TPM 2.0 transport abstractions: Linux `/dev/tpmrm0`, external `swtpm` sockets,
//! pure-Rust wire-protocol simulator, and non-generic [`BoxedTransport`] wrapper.

use crate::sim::SimTpm2Transport;
use crate::wire::{MAX_TPM_PACKET_BYTES, TPM_HEADER_LEN};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::TcpStream;
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;
use zeroize::Zeroizing;

/// Default Linux kernel TPM 2.0 resource-managed character device.
pub const DEFAULT_TPM_RM_DEVICE: &str = "/dev/tpmrm0";
/// Default socket I/O timeout for external `swtpm` connections.
const SWTPM_IO_TIMEOUT: Duration = Duration::from_secs(30);
/// MSSIM / Microsoft TPM 2.0 simulator `TPM_SEND_COMMAND` framing opcode.
const MSSIM_SEND_COMMAND: u32 = 8;

/// Low-level synchronous TPM 2.0 command/response packet transport.
pub trait Tpm2Transport: Send {
    /// Transmit one complete big-endian TPM 2.0 command packet and return the complete response.
    fn transact(&mut self, command: &[u8]) -> io::Result<Vec<u8>>;

    /// Human-readable backend name reported in `TpmStatusResp::backend`.
    fn backend_name(&self) -> &'static str;
}

fn validate_command_packet(command: &[u8]) -> io::Result<()> {
    if command.len() < TPM_HEADER_LEN || command.len() > MAX_TPM_PACKET_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "TPM2 command packet size out of bounds",
        ));
    }
    let declared = u32::from_be_bytes([command[2], command[3], command[4], command[5]]) as usize;
    if declared != command.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "TPM2 command header size mismatches buffer length",
        ));
    }
    Ok(())
}

fn parse_response_size(header: &[u8]) -> io::Result<usize> {
    if header.len() < TPM_HEADER_LEN {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "truncated TPM2 response header",
        ));
    }
    let size = u32::from_be_bytes([header[2], header[3], header[4], header[5]]) as usize;
    if !(TPM_HEADER_LEN..=MAX_TPM_PACKET_BYTES).contains(&size) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid TPM2 response size: {size}"),
        ));
    }
    Ok(size)
}

/// Linux kernel `/dev/tpmrm0` (or explicit character device path) transport.
pub struct LinuxTpmRmTransport {
    file: File,
    path: PathBuf,
}

impl LinuxTpmRmTransport {
    /// Open the default Linux TPM 2.0 resource manager device (`/dev/tpmrm0`).
    pub fn open_default() -> io::Result<Self> {
        Self::open(DEFAULT_TPM_RM_DEVICE)
    }

    /// Open an explicit TPM 2.0 character device path (e.g. `/dev/tpmrm0`).
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        let path_buf = path.as_ref().to_path_buf();
        let file = OpenOptions::new().read(true).write(true).open(&path_buf)?;
        Ok(Self {
            file,
            path: path_buf,
        })
    }

    /// Return the character device path opened by this transport.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Tpm2Transport for LinuxTpmRmTransport {
    fn transact(&mut self, command: &[u8]) -> io::Result<Vec<u8>> {
        validate_command_packet(command)?;
        self.file.write_all(command)?;

        // Pre-allocate full MAX_TPM_PACKET_BYTES in a Zeroizing buffer so no Vec reallocations
        // leave unzeroized copies of unsealed secrets on the heap, and every read path wipes
        // the staging buffer on return or error.
        let mut buf = Zeroizing::new(vec![0u8; MAX_TPM_PACKET_BYTES]);
        let mut filled = 0usize;
        while filled < TPM_HEADER_LEN {
            let n = self.file.read(&mut buf[filled..])?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "EOF reading TPM2 response header from character device",
                ));
            }
            filled += n;
        }
        let response_size = parse_response_size(&buf[..TPM_HEADER_LEN])?;
        if filled > response_size {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "TPM2 character device returned more bytes than declared responseSize",
            ));
        }
        if filled < response_size {
            self.file.read_exact(&mut buf[filled..response_size])?;
        }
        let out = buf[..response_size].to_vec();
        Ok(out)
    }

    fn backend_name(&self) -> &'static str {
        "linux-tpmrm0"
    }
}

/// Wire framing mode for external `swtpm` sockets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SwtpmFraming {
    /// Raw TPM 2.0 command/response framing (`swtpm --server type=unixio|tcp`).
    Raw,
    /// Microsoft TPM 2.0 simulator / MSSIM framing (`TPM_SEND_COMMAND` + locality + length + ack).
    Mssim,
}

enum SwtpmStream {
    Tcp(TcpStream),
    #[cfg(unix)]
    Unix(UnixStream),
}

impl Read for SwtpmStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Tcp(s) => s.read(buf),
            #[cfg(unix)]
            Self::Unix(s) => s.read(buf),
        }
    }
}

impl Write for SwtpmStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Tcp(s) => s.write(buf),
            #[cfg(unix)]
            Self::Unix(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Tcp(s) => s.flush(),
            #[cfg(unix)]
            Self::Unix(s) => s.flush(),
        }
    }
}

/// Transport connecting to an external `swtpm` daemon over a Unix domain socket or TCP `host:port`.
pub struct SwtpmSocketTransport {
    stream: SwtpmStream,
    framing: SwtpmFraming,
}

impl SwtpmSocketTransport {
    /// Connect to an external `swtpm` TCP server (`host:port`).
    pub fn connect_tcp(addr: &str, framing: SwtpmFraming) -> io::Result<Self> {
        let stream = TcpStream::connect(addr)?;
        let _ = stream.set_read_timeout(Some(SWTPM_IO_TIMEOUT));
        let _ = stream.set_write_timeout(Some(SWTPM_IO_TIMEOUT));
        Ok(Self {
            stream: SwtpmStream::Tcp(stream),
            framing,
        })
    }

    /// Wrap an already-connected `TcpStream`.
    pub fn from_tcp_stream(stream: TcpStream, framing: SwtpmFraming) -> Self {
        let _ = stream.set_read_timeout(Some(SWTPM_IO_TIMEOUT));
        let _ = stream.set_write_timeout(Some(SWTPM_IO_TIMEOUT));
        Self {
            stream: SwtpmStream::Tcp(stream),
            framing,
        }
    }

    /// Connect to an external `swtpm` Unix domain socket path.
    #[cfg(unix)]
    pub fn connect_unix(path: impl AsRef<Path>, framing: SwtpmFraming) -> io::Result<Self> {
        let stream = UnixStream::connect(path)?;
        let _ = stream.set_read_timeout(Some(SWTPM_IO_TIMEOUT));
        let _ = stream.set_write_timeout(Some(SWTPM_IO_TIMEOUT));
        Ok(Self {
            stream: SwtpmStream::Unix(stream),
            framing,
        })
    }

    /// Wrap an already-connected `UnixStream` (useful for socketpair tests).
    #[cfg(unix)]
    pub fn from_unix_stream(stream: UnixStream, framing: SwtpmFraming) -> Self {
        let _ = stream.set_read_timeout(Some(SWTPM_IO_TIMEOUT));
        let _ = stream.set_write_timeout(Some(SWTPM_IO_TIMEOUT));
        Self {
            stream: SwtpmStream::Unix(stream),
            framing,
        }
    }

    /// Return the configured socket framing mode.
    pub const fn framing(&self) -> SwtpmFraming {
        self.framing
    }
}

impl Tpm2Transport for SwtpmSocketTransport {
    fn transact(&mut self, command: &[u8]) -> io::Result<Vec<u8>> {
        validate_command_packet(command)?;
        match self.framing {
            SwtpmFraming::Raw => {
                self.stream.write_all(command)?;
                self.stream.flush()?;
                let mut hdr = [0u8; TPM_HEADER_LEN];
                self.stream.read_exact(&mut hdr)?;
                let response_size = parse_response_size(&hdr)?;
                let mut resp = Zeroizing::new(vec![0u8; response_size]);
                resp[..TPM_HEADER_LEN].copy_from_slice(&hdr);
                if response_size > TPM_HEADER_LEN {
                    self.stream.read_exact(&mut resp[TPM_HEADER_LEN..])?;
                }
                Ok(std::mem::take(&mut *resp))
            }
            SwtpmFraming::Mssim => {
                // MSSIM request: u32(TPM_SEND_COMMAND = 8) || u8(locality = 0) || u32(len) || cmd
                let mut prefix = [0u8; 9];
                prefix[0..4].copy_from_slice(&MSSIM_SEND_COMMAND.to_be_bytes());
                prefix[4] = 0; // locality 0
                prefix[5..9].copy_from_slice(&(command.len() as u32).to_be_bytes());
                self.stream.write_all(&prefix)?;
                self.stream.write_all(command)?;
                self.stream.flush()?;

                // MSSIM response: u32(resp_len) || resp_bytes || u32(ack = 0)
                let mut len_buf = [0u8; 4];
                self.stream.read_exact(&mut len_buf)?;
                let resp_len = u32::from_be_bytes(len_buf) as usize;
                if !(TPM_HEADER_LEN..=MAX_TPM_PACKET_BYTES).contains(&resp_len) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("invalid swtpm MSSIM response length: {resp_len}"),
                    ));
                }
                let mut resp = Zeroizing::new(vec![0u8; resp_len]);
                self.stream.read_exact(&mut resp)?;
                let mut ack_buf = [0u8; 4];
                self.stream.read_exact(&mut ack_buf)?;
                let declared = parse_response_size(&resp[..TPM_HEADER_LEN])?;
                if declared != resp_len {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "swtpm MSSIM frame length mismatches TPM2 responseSize",
                    ));
                }
                Ok(std::mem::take(&mut *resp))
            }
        }
    }

    fn backend_name(&self) -> &'static str {
        "swtpm"
    }
}

/// Non-generic transport wrapper so `NativeTpm2Backend` can be stored directly without generics.
pub enum BoxedTransport {
    LinuxTpmRm(LinuxTpmRmTransport),
    Swtpm(SwtpmSocketTransport),
    Sim(Box<SimTpm2Transport>),
    Custom(Box<dyn Tpm2Transport>),
}

impl BoxedTransport {
    pub fn as_sim(&self) -> Option<&SimTpm2Transport> {
        match self {
            Self::Sim(sim) => Some(sim),
            _ => None,
        }
    }

    pub fn as_sim_mut(&mut self) -> Option<&mut SimTpm2Transport> {
        match self {
            Self::Sim(sim) => Some(sim),
            _ => None,
        }
    }
}

impl From<LinuxTpmRmTransport> for BoxedTransport {
    fn from(t: LinuxTpmRmTransport) -> Self {
        Self::LinuxTpmRm(t)
    }
}

impl From<SwtpmSocketTransport> for BoxedTransport {
    fn from(t: SwtpmSocketTransport) -> Self {
        Self::Swtpm(t)
    }
}

impl From<SimTpm2Transport> for BoxedTransport {
    fn from(t: SimTpm2Transport) -> Self {
        Self::Sim(Box::new(t))
    }
}

impl From<Box<dyn Tpm2Transport>> for BoxedTransport {
    fn from(t: Box<dyn Tpm2Transport>) -> Self {
        Self::Custom(t)
    }
}

impl Tpm2Transport for BoxedTransport {
    fn transact(&mut self, command: &[u8]) -> io::Result<Vec<u8>> {
        match self {
            Self::LinuxTpmRm(t) => t.transact(command),
            Self::Swtpm(t) => t.transact(command),
            Self::Sim(t) => t.transact(command),
            Self::Custom(t) => t.transact(command),
        }
    }

    fn backend_name(&self) -> &'static str {
        match self {
            Self::LinuxTpmRm(t) => t.backend_name(),
            Self::Swtpm(t) => t.backend_name(),
            Self::Sim(t) => t.backend_name(),
            Self::Custom(t) => t.backend_name(),
        }
    }
}

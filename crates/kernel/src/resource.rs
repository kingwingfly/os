//! Storage-byte admission policy, independent of any transport or command.
use abi::Errno;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

type Result<T> = std::result::Result<T, abi::Error>;

/// Canonical device key used for legacy device-less `io.max` writes (e.g. `"rbps=4096 wbps=max"`).
pub const DEFAULT_IO_DEVICE: &str = "0:0";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IoLimit {
    pub read: Option<u64>,
    pub write: Option<u64>,
}

/// Parse a Linux cgroup v2 block device key `"MAJ:MIN"` (two non-empty ASCII unsigned 32-bit
/// integers separated by a single `':'`).
pub fn parse_io_device_key(tok: &str) -> Option<(u32, u32)> {
    let (maj_s, min_s) = tok.split_once(':')?;
    if maj_s.is_empty()
        || min_s.is_empty()
        || min_s.contains(':')
        || !maj_s.bytes().all(|b| b.is_ascii_digit())
        || !min_s.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let maj = maj_s.parse::<u32>().ok()?;
    let min = min_s.parse::<u32>().ok()?;
    Some((maj, min))
}

/// Parsed single-line `io.max` mutation with optional per-device `MAJ:MIN` key and partial
/// direction updates (`None` = preserve existing direction limit, `Some(None)` = clear to `max`,
/// `Some(Some(bps))` = set finite byte rate).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IoMaxUpdate {
    /// Canonical `"MAJ:MIN"` device key (`"0:0"` when omitted by legacy callers).
    pub device: String,
    /// `true` for bare `"max"` (clears all device limits).
    pub clear_all: bool,
    /// Read byte-rate update (`None` leaves existing `rbps` untouched).
    pub read: Option<Option<u64>>,
    /// Write byte-rate update (`None` leaves existing `wbps` untouched).
    pub write: Option<Option<u64>>,
}

impl IoMaxUpdate {
    pub fn parse(value: &str) -> Result<Self> {
        let trimmed = value.trim();
        if trimmed.is_empty() {
            return Err(Errno::EINVAL.into());
        }
        if trimmed == "max" {
            return Ok(Self {
                device: DEFAULT_IO_DEVICE.to_string(),
                clear_all: true,
                read: Some(None),
                write: Some(None),
            });
        }
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        let (device, fields) = if parts[0].contains(':') {
            let (maj, min) = parse_io_device_key(parts[0]).ok_or(Errno::EINVAL)?;
            if parts.len() < 2 {
                return Err(Errno::EINVAL.into());
            }
            (format!("{maj}:{min}"), &parts[1..])
        } else {
            (DEFAULT_IO_DEVICE.to_string(), parts.as_slice())
        };

        if fields == ["max"] {
            return Ok(Self {
                device,
                clear_all: false,
                read: Some(None),
                write: Some(None),
            });
        }

        let mut read = None;
        let mut write = None;
        let mut seen = 0u8;
        for part in fields {
            let (name, raw_val) = part.split_once('=').ok_or(Errno::EINVAL)?;
            let (slot, bit) = match name {
                "rbps" => (&mut read, 1u8),
                "wbps" => (&mut write, 2u8),
                _ => return Err(Errno::EINVAL.into()),
            };
            if seen & bit != 0 {
                return Err(Errno::EINVAL.into());
            }
            seen |= bit;
            let parsed_val = if raw_val == "max" {
                None
            } else {
                if raw_val.is_empty() || !raw_val.bytes().all(|v| v.is_ascii_digit()) {
                    return Err(Errno::EINVAL.into());
                }
                Some(raw_val.parse::<u64>().map_err(|_| Errno::EINVAL)?)
            };
            *slot = Some(parsed_val);
        }
        if seen == 0 {
            return Err(Errno::EINVAL.into());
        }
        Ok(Self {
            device,
            clear_all: false,
            read,
            write,
        })
    }
}

/// Format active per-device `io.max` limits in ascending numeric `MAJ:MIN` order.
pub fn format_io_max(limits: &BTreeMap<String, IoLimit>) -> Option<String> {
    let mut entries: Vec<((u32, u32), &str, IoLimit)> = limits
        .iter()
        .filter(|(_, lim)| lim.read.is_some() || lim.write.is_some())
        .map(|(dev, &lim)| {
            let key = parse_io_device_key(dev).unwrap_or((u32::MAX, u32::MAX));
            (key, dev.as_str(), lim)
        })
        .collect();
    if entries.is_empty() {
        return None;
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(b.1)));
    let lines: Vec<String> = entries
        .into_iter()
        .map(|(_, dev, lim)| {
            format!(
                "{dev} rbps={} wbps={}",
                lim.read.map_or_else(|| "max".into(), |v| v.to_string()),
                lim.write.map_or_else(|| "max".into(), |v| v.to_string()),
            )
        })
        .collect();
    Some(lines.join("\n"))
}

impl IoLimit {
    pub fn parse(value: &str) -> Result<Self> {
        if value == "max" {
            return Ok(Self::default());
        }
        let mut result = Self::default();
        let mut seen = 0;
        for part in value.split_whitespace() {
            let (name, value) = part.split_once('=').ok_or(Errno::EINVAL)?;
            let (slot, bit) = match name {
                "rbps" => (&mut result.read, 1),
                "wbps" => (&mut result.write, 2),
                _ => return Err(Errno::EINVAL.into()),
            };
            if seen & bit != 0 {
                return Err(Errno::EINVAL.into());
            }
            seen |= bit;
            *slot = if value == "max" {
                None
            } else {
                if value.is_empty() || !value.bytes().all(|v| v.is_ascii_digit()) {
                    return Err(Errno::EINVAL.into());
                }
                Some(value.parse().map_err(|_| Errno::EINVAL)?)
            };
        }
        if seen == 0 {
            return Err(Errno::EINVAL.into());
        }
        Ok(result)
    }
}
/// Reserve a complete transfer before its first byte. No idle burst credit. The
/// caller commits all ancestor reservations atomically and waits outside its lock.
pub fn io_deadline(now: u64, previous: u64, rate: Option<u64>, bytes: u64) -> Result<u64> {
    if bytes == 0 || rate.is_none() {
        return Ok(now);
    }
    let rate = rate.unwrap();
    if rate == 0 {
        return Err(Errno::EAGAIN.into());
    }
    let duration = (u128::from(bytes) * 1000).div_ceil(u128::from(rate));
    let end = u128::from(previous.max(now)) + duration;
    if end > u128::from(now) + 30_000 {
        return Err(Errno::EAGAIN.into());
    }
    Ok(end as u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_pacing_has_no_idle_credit_and_denials_do_not_advance_it() {
        let a = io_deadline(1000, 0, Some(100), 50).unwrap();
        assert_eq!(a, 1500);
        assert_eq!(io_deadline(1000, a, Some(100), 50).unwrap(), 2000);
        assert_eq!(io_deadline(100_000, a, Some(100), 50).unwrap(), 100_500);
        assert!(io_deadline(1000, a, Some(100), 3000).is_err());
        assert!(io_deadline(0, 0, Some(1), u64::MAX).is_err());
        assert!(io_deadline(0, 0, Some(0), 1).is_err());
        assert_eq!(io_deadline(0, 9000, None, u64::MAX).unwrap(), 0);
    }
    #[test]
    fn only_declared_byte_rate_fields_are_accepted() {
        assert_eq!(
            IoLimit::parse("rbps=0 wbps=max").unwrap(),
            IoLimit {
                read: Some(0),
                write: None
            }
        );
        for invalid in [
            "",
            "100",
            "rbps=-1",
            "rbps=+1",
            "rbps=1.0",
            "rbps=1 rbps=2",
            "riops=10",
        ] {
            assert!(IoLimit::parse(invalid).is_err(), "{invalid}");
        }
    }
}

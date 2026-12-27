use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::SystemTime;

use prost::Message;

use super::{GeoError, GeoStore, lock, unmap};

#[derive(Message)]
struct Entry {
    #[prost(string, tag = "1")]
    code: String,
    #[prost(bytes = "vec", repeated, tag = "2")]
    ranges: Vec<Vec<u8>>,
    #[prost(bool, tag = "3")]
    reverse: bool,
}

#[derive(Message)]
struct Cidr {
    #[prost(bytes = "vec", tag = "1")]
    ip: Vec<u8>,
    #[prost(uint32, tag = "2")]
    prefix: u32,
}

#[derive(Default)]
pub struct Networks {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
    reverse: bool,
}

fn merge<T: Ord + Copy>(ranges: &mut Vec<(T, T)>) {
    ranges.sort_unstable();
    ranges.dedup_by(|next, prev| {
        if next.0 > prev.1 {
            return false;
        }
        prev.1 = prev.1.max(next.1);
        true
    });
    ranges.shrink_to_fit();
}

fn contains<T: Ord + Copy>(ranges: &[(T, T)], ip: T) -> bool {
    let end = ranges.partition_point(|&(start, _)| start <= ip);
    end > 0 && ip <= ranges[end - 1].1
}

impl Networks {
    pub(super) fn matches(&self, ip: IpAddr) -> bool {
        let hit = match unmap(ip) {
            IpAddr::V4(v) => contains(&self.v4, u32::from(v)),
            IpAddr::V6(v) => contains(&self.v6, u128::from(v)),
        };
        hit != self.reverse
    }

    fn add(&mut self, range: Cidr) -> Result<(), GeoError> {
        let prefix = range.prefix;
        match range.ip.as_slice() {
            bytes @ [_, _, _, _] if prefix <= 32 => {
                let ip = u32::from_be_bytes(bytes.try_into().unwrap());
                let host = u32::MAX.checked_shr(prefix).unwrap_or(0);
                self.v4.push((ip & !host, ip | host));
            }
            bytes if bytes.len() == 16 && prefix <= 128 => {
                let ip = u128::from_be_bytes(bytes.try_into().unwrap());
                let host = u128::MAX.checked_shr(prefix).unwrap_or(0);
                self.v6.push((ip & !host, ip | host));
            }
            _ => return Err(invalid("invalid address or prefix")),
        }
        Ok(())
    }
}

fn invalid(reason: impl std::fmt::Display) -> GeoError {
    GeoError::Load(format!("GeoIP.dat: {reason}"))
}

type Groups = HashMap<String, Arc<Networks>>;

fn parse(mut bytes: &[u8]) -> Result<Groups, GeoError> {
    let mut groups = Groups::new();
    let mut remaining = 1_000_000usize;
    while !bytes.is_empty() {
        if prost::encoding::decode_varint(&mut bytes).map_err(invalid)? != 10 {
            return Err(invalid("expected a GeoIP entry"));
        }
        let size = usize::try_from(prost::encoding::decode_varint(&mut bytes).map_err(invalid)?)
            .map_err(invalid)?;
        let (data, rest) = bytes
            .split_at_checked(size)
            .ok_or_else(|| invalid("truncated entry"))?;
        bytes = rest;
        let entry = Entry::decode(data).map_err(invalid)?;
        let code = entry.code.to_ascii_lowercase();
        if code.is_empty() || entry.ranges.is_empty() || groups.contains_key(&code) {
            return Err(invalid(format!("empty or duplicate entry: {code}")));
        }
        remaining = remaining
            .checked_sub(entry.ranges.len())
            .ok_or_else(|| invalid("too many networks"))?;
        let mut nets = Networks {
            reverse: entry.reverse,
            ..Default::default()
        };
        for raw in entry.ranges {
            nets.add(Cidr::decode(raw.as_slice()).map_err(invalid)?)?;
        }
        merge(&mut nets.v4);
        merge(&mut nets.v6);
        groups.insert(code, Arc::new(nets));
    }
    if groups.is_empty() {
        return Err(invalid("empty database"));
    }
    Ok(groups)
}

type Stamp = (PathBuf, u64, SystemTime);
pub(super) struct Database {
    stamp: Stamp,
    groups: Groups,
}

impl GeoStore {
    pub(super) fn dat_country(&self, name: &str) -> Result<Option<Arc<Networks>>, GeoError> {
        let path = self.dir().join("GeoIP.dat");
        let meta = match path.metadata() {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(invalid(err)),
        };
        if meta.len() > 32 * 1024 * 1024 {
            return Err(invalid("database exceeds 32 MiB"));
        }
        let stamp = (path, meta.len(), meta.modified().map_err(invalid)?);
        let mut cache = lock(&self.dat);
        if cache.as_ref().is_none_or(|db| db.stamp != stamp) {
            let data = (**self.opener.load())
                .open_bytes(&stamp.0)
                .map_err(invalid)?;
            let groups = parse(data.as_ref().as_ref())?;
            *cache = Some(Database { stamp, groups });
        }
        let group = cache.as_ref().and_then(|db| db.groups.get(name)).cloned();
        if group.is_none() && !self.exists(super::GeoFile::Mmdb) && name != "private" {
            return Err(invalid(format!("no group {name} and no MMDB fallback")));
        }
        Ok(group)
    }
}

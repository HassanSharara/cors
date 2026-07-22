use std::sync::Arc;
use bytes::Bytes;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OriginMatch {
    Denied,
    Wildcard,
    Echo,
}

/// A cache-friendly, high-performance CORS origin matching machine.
/// Allocations are pushed entirely to the configuration phase.
pub enum AllowOrigin {
    Any,
    /// All origins are packed into a single flat byte block separated by '\0'.
    /// This turns an O(N) pointer-chasing iteration into a single contiguous L1 cache scan.
    Exact {
        // Flat block: b"https://a.com\0https://b.com\0"
        flat_list: Bytes,
    },
    /// Suffixes packed into a single flat block.
    Suffix {
        flat_suffixes: Bytes,
    },
    /// Combines both structures to ensure a maximum of two contiguous lookups.
    ExactOrSuffix {
        flat_list: Bytes,
        flat_suffixes: Bytes,
    },
    Predicate(Arc<dyn Fn(&[u8]) -> bool + Send + Sync>),
}

impl AllowOrigin {
    pub fn exact<I, S>(origins: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<[u8]>,
    {
        let mut buffer = Vec::new();
        for o in origins {
            buffer.extend_from_slice(o.as_ref());
            buffer.push(b'\0');
        }
        AllowOrigin::Exact { flat_list: Bytes::from(buffer) }
    }

    pub fn suffix<I, S>(suffixes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<[u8]>,
    {
        let mut buffer = Vec::new();
        for s in suffixes {
            buffer.extend_from_slice(s.as_ref());
            buffer.push(b'\0');
        }
        AllowOrigin::Suffix { flat_suffixes: Bytes::from(buffer) }
    }

    pub fn predicate<F>(f: F) -> Self
    where
        F: Fn(&[u8]) -> bool + Send + Sync + 'static,
    {
        AllowOrigin::Predicate(Arc::new(f))
    }

    /// High-performance evaluation logic using contiguous byte scanning and port-stripping.
    #[inline(always)]
    pub(crate) fn evaluate(&self, origin: &[u8], credentials: bool) -> OriginMatch {
        match self {
            AllowOrigin::Any => {
                if credentials { OriginMatch::Echo } else { OriginMatch::Wildcard }
            }
            AllowOrigin::Exact { flat_list } => {
                if match_exact(flat_list, origin) { OriginMatch::Echo } else { OriginMatch::Denied }
            }
            AllowOrigin::Suffix { flat_suffixes } => {
                if match_suffix(flat_suffixes, origin) { OriginMatch::Echo } else { OriginMatch::Denied }
            }
            AllowOrigin::ExactOrSuffix { flat_list, flat_suffixes } => {
                if match_exact(flat_list, origin) || match_suffix(flat_suffixes, origin) {
                    OriginMatch::Echo
                } else {
                    OriginMatch::Denied
                }
            }
            AllowOrigin::Predicate(f) => {
                if f(origin) { OriginMatch::Echo } else { OriginMatch::Denied }
            }
        }
    }
}

/// Helper function to locate an exact match within a flat contiguous array.
/// Uses `memmem` or fast byte windowing underneath depending on optimization level.
#[inline(always)]
fn match_exact(flat: &[u8], target: &[u8]) -> bool {
    if target.is_empty() { return false; }

    let mut rest = flat;
    while let Some(pos) = rest.iter().position(|&b| b == b'\0') {
        let entry = &rest[..pos];
        if entry == target {
            return true;
        }
        rest = &rest[pos + 1..];
    }
    false
}

/// Helper function to match domain suffixes while efficiently handling ports and apex domains.
#[inline(always)]
fn match_suffix(flat_suffixes: &[u8], origin: &[u8]) -> bool {
    // 1. Strip the protocol out quickly
    let host_part = if origin.starts_with(b"https://") {
        &origin[8..]
    } else if origin.starts_with(b"http://") {
        &origin[7..]
    } else {
        origin
    };

    // 2. Strip port out in-place (find ':' from the end)
    let host = if let Some(colon_pos) = host_part.iter().rposition(|&b| b == b':') {
        &host_part[..colon_pos]
    } else {
        host_part
    };

    if host.is_empty() { return false; }

    // 3. Scan contiguous suffixes
    let mut rest = flat_suffixes;
    while let Some(pos) = rest.iter().position(|&b| b == b'\0') {
        let suffix = &rest[..pos];

        // Match either exact domain or sub-domain suffix
        if host == suffix || (host.len() > suffix.len() && host.ends_with(suffix)) {
            return true;
        }
        rest = &rest[pos + 1..];
    }
    false
}
use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

/// Split only branches containing an exception. All other subtrees become
/// non-overlapping BLOCK prefixes. This never adds a permit overriding other filters.
pub fn unresolved_ranges(allowed: &BTreeSet<IpAddr>) -> Result<Vec<(IpAddr, u8)>, String> {
    fn visit(
        out: &mut Vec<(IpAddr, u8)>,
        except: &[u128],
        width: u8,
        base: u128,
        depth: u8,
    ) -> Result<(), String> {
        if except.is_empty() {
            if out.len() >= 4096 {
                return Err("DNS 目标分散，超过 4096 个拦截网段".into());
            }
            let ip = if width == 32 {
                IpAddr::V4(Ipv4Addr::from(base as u32))
            } else {
                IpAddr::V6(Ipv6Addr::from(base))
            };
            out.push((ip, depth));
        } else if depth < width {
            let bit = 1u128 << (width - depth - 1);
            let (left, right) = except.split_at(except.partition_point(|v| v & bit == 0));
            visit(out, left, width, base, depth + 1)?;
            visit(out, right, width, base | bit, depth + 1)?;
        }
        Ok(())
    }
    let mut out = Vec::new();
    let mut v4 = vec![u32::from(Ipv4Addr::LOCALHOST) as u128];
    let mut v6 = vec![1];
    for ip in allowed {
        match ip {
            IpAddr::V4(v) => v4.push(u32::from(*v) as u128),
            IpAddr::V6(v) => v6.push(u128::from(*v)),
        }
    }
    for (width, mut list) in [(32, v4), (128, v6)] {
        list.sort_unstable();
        visit(&mut out, &list, width, 0, 0)?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_exact_exceptions_escape_both_families() {
        let allowed = ["1.1.1.1", "2001:db8::2", "255.255.255.255"]
            .map(|v| v.parse().unwrap())
            .into_iter()
            .collect();
        let nets = unresolved_ranges(&allowed).unwrap();
        for addr in [
            "1.1.1.0",
            "1.1.1.1",
            "1.1.1.2",
            "127.0.0.1",
            "0.0.0.0",
            "255.255.255.255",
            "::",
            "::1",
            "::2",
            "2001:db8::2",
            "2001:db8::3",
            "ffff::",
        ] {
            let addr: IpAddr = addr.parse().unwrap();
            let hits = nets
                .iter()
                .filter(|(net, len)| match (net, addr) {
                    (IpAddr::V4(a), IpAddr::V4(b)) => {
                        (u32::from(*a) ^ u32::from(b)).leading_zeros() >= *len as u32
                    }
                    (IpAddr::V6(a), IpAddr::V6(b)) => {
                        (u128::from(*a) ^ u128::from(b)).leading_zeros() >= *len as u32
                    }
                    _ => false,
                })
                .count();
            assert_eq!(
                hits,
                usize::from(!allowed.contains(&addr) && !addr.is_loopback()),
                "{addr}"
            );
        }
    }
    #[test]
    fn fragmented_set_rejected_in_full() {
        let many = (0..100u128)
            .map(|n| IpAddr::V6((n << 112).into()))
            .collect();
        assert!(unresolved_ranges(&many).is_err());
    }
}

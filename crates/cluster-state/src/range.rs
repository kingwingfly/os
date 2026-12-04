use crate::{ClusterCall, ClusterError, ClusterGrant, ClusterReply, ClusterStore, RangeEnd};
use abi::Errno;

fn page_request(
    prefix: &str,
    after: Option<&str>,
    revision: u64,
    limit: u32,
) -> Result<(ClusterCall, bool), ClusterError> {
    let end = crate::prefix_range_end(prefix).ok_or_else(|| ClusterError::new(Errno::EINVAL))?;
    let mut key = after.unwrap_or(prefix).to_owned();
    // At maximum key length there is no valid extension. Read the boundary row again
    // and discard it, keeping the caller's cursor exclusive.
    let repeat = after.is_some() && key.len() == crate::CLUSTER_KEY_MAX_BYTES;
    if after.is_some() && !repeat {
        key.push('-');
    }
    Ok((
        ClusterCall::Range {
            key,
            range_end: RangeEnd::Key(end),
            revision,
            limit: Some(if repeat {
                limit.clamp(1, crate::CLUSTER_RANGE_MAX_LIMIT - 1) + 1
            } else {
                limit.clamp(1, crate::CLUSTER_RANGE_MAX_LIMIT)
            }),
            keys_only: false,
            count_only: false,
        },
        repeat,
    ))
}

/// Read a stable cluster range. '-' is the lowest byte allowed after a complete key.
pub async fn scan_page<C: ClusterStore>(
    store: &C,
    grant: &ClusterGrant,
    prefix: &str,
    after: Option<&str>,
    revision: u64,
    limit: u32,
    now: u64,
) -> Result<(u64, Vec<crate::KeyValue>, bool), ClusterError> {
    let (call, repeat) = page_request(prefix, after, revision, limit)?;
    let reply = store.rpc(grant, call, now).await?;
    let ClusterReply::Range {
        revision: head,
        mut kvs,
        more,
        ..
    } = reply
    else {
        return Err(ClusterError::new(Errno::EIO));
    };
    if repeat && kvs.first().is_some_and(|kv| Some(kv.key.as_str()) == after) {
        kvs.remove(0);
    }
    if (more && (kvs.is_empty() || (revision == 0 && head == 0)))
        || kvs.windows(2).any(|rows| rows[0].key >= rows[1].key)
        || kvs.iter().any(|kv| {
            !kv.key.starts_with(prefix) || after.is_some_and(|last| kv.key.as_str() <= last)
        })
    {
        return Err(ClusterError::because(
            Errno::EIO,
            "invalid cluster range page",
        ));
    }
    Ok((if revision == 0 { head } else { revision }, kvs, more))
}

pub async fn scan_prefix<C: ClusterStore>(
    store: &C,
    grant: &ClusterGrant,
    prefix: &str,
    page_size: u32,
    now: u64,
) -> Result<(u64, Vec<crate::KeyValue>), ClusterError> {
    scan_prefix_at(store, grant, prefix, page_size, 0, now).await
}

pub async fn scan_prefix_at<C: ClusterStore>(
    store: &C,
    grant: &ClusterGrant,
    prefix: &str,
    page_size: u32,
    mut revision: u64,
    now: u64,
) -> Result<(u64, Vec<crate::KeyValue>), ClusterError> {
    let mut rows: Vec<crate::KeyValue> = Vec::new();
    loop {
        let (pinned, page, more) = scan_page(
            store,
            grant,
            prefix,
            rows.last().map(|kv| kv.key.as_str()),
            revision,
            page_size,
            now,
        )
        .await?;
        revision = pinned;
        rows.extend(page);
        if !more {
            return Ok((revision, rows));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn longest_cursor_reserves_a_row_without_exceeding_the_range_limit() {
        let key = "x".repeat(crate::CLUSTER_KEY_MAX_BYTES);
        for (limit, expected) in [(0, 2), (512, 512), (u32::MAX, 512)] {
            let (call, repeat) = page_request("x", Some(&key), 17, limit).unwrap();
            assert!(repeat);
            assert!(
                matches!(call, ClusterCall::Range { key: start, revision: 17, limit: Some(n), .. } if start == key && n == expected)
            );
        }
    }
}

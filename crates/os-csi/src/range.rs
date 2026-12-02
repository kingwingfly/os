use abi::Errno;
use os_cluster_state::{
    ClusterCall, ClusterError, ClusterGrant, ClusterReply, ClusterStore, RangeEnd,
};

/// Read a stable cluster range. '-' is the lowest byte allowed after a complete key.
pub(crate) async fn scan_page<C: ClusterStore>(
    store: &C,
    grant: &ClusterGrant,
    prefix: &str,
    after: Option<&str>,
    revision: u64,
    limit: u32,
    now: u64,
) -> Result<(u64, Vec<os_cluster_state::KeyValue>, bool), ClusterError> {
    let end = os_cluster_state::prefix_range_end(prefix)
        .ok_or_else(|| ClusterError::new(Errno::EINVAL))?;
    let mut key = after.unwrap_or(prefix).to_owned();
    // At maximum key length there is no valid extension. Read the boundary row again
    // and discard it, keeping the caller's cursor exclusive.
    let repeat = after.is_some() && key.len() == os_cluster_state::CLUSTER_KEY_MAX_BYTES;
    if after.is_some() && !repeat {
        key.push('-');
    }
    let reply = store
        .rpc(
            grant,
            ClusterCall::Range {
                key,
                range_end: RangeEnd::Key(end),
                revision,
                limit: Some(limit.saturating_add(u32::from(repeat))),
                keys_only: false,
                count_only: false,
            },
            now,
        )
        .await?;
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
    if (more && kvs.is_empty())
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

pub(crate) async fn scan_prefix<C: ClusterStore>(
    store: &C,
    grant: &ClusterGrant,
    prefix: &str,
    page_size: u32,
    now: u64,
) -> Result<(u64, Vec<os_cluster_state::KeyValue>), ClusterError> {
    scan_prefix_at(store, grant, prefix, page_size, 0, now).await
}

pub(crate) async fn scan_prefix_at<C: ClusterStore>(
    store: &C,
    grant: &ClusterGrant,
    prefix: &str,
    page_size: u32,
    mut revision: u64,
    now: u64,
) -> Result<(u64, Vec<os_cluster_state::KeyValue>), ClusterError> {
    let mut rows: Vec<os_cluster_state::KeyValue> = Vec::new();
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

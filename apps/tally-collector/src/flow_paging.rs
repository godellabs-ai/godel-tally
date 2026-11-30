//! Durable subdivision of a dense cloud flow-log interval.
use crate::pull_support::NativeNetworkSnapshot;
use anyhow::{Context, Result, ensure};
use chrono::{DateTime, Duration, Utc};
use std::fmt;

#[derive(Debug)]
pub(super) struct WindowTooLarge;

impl fmt::Display for WindowTooLarge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("cloud-network read exceeded the provider or import limit")
    }
}
impl std::error::Error for WindowTooLarge {}

#[derive(Debug)]
struct Slice {
    from: i64,
    until: i64,
    width: i64,
}

impl Slice {
    fn decode(value: &str) -> Option<Self> {
        let mut fields = value.strip_prefix("slice:")?.split(':');
        let from = fields.next()?.parse().ok()?;
        let until = fields.next()?.parse().ok()?;
        let width = fields.next()?.parse().ok()?;
        (fields.next().is_none()
            && from >= 0
            && from < until
            && width > 0
            && DateTime::from_timestamp_millis(until).is_some())
        .then_some(Self { from, until, width })
    }
}

pub(super) fn has_more(cursor: &str) -> bool {
    cursor.split_once(':').is_some_and(|(prefix, value)| {
        matches!(
            prefix,
            "aws-network-v1" | "azure-network-v1" | "gcp-network-v1"
        ) && Slice::decode(value).is_some()
    })
}

/// A normal poll overlaps five minutes for late arrivals. Once split, persist the exclusive
/// end, original target and successful width. Subsequent slices tile the interval exactly.
pub(super) async fn collect<Fut>(
    prefix: &str,
    before: &str,
    settled: DateTime<Utc>,
    initial_lookback: u32,
    mut fetch: impl FnMut(DateTime<Utc>, DateTime<Utc>) -> Fut,
) -> Result<NativeNetworkSnapshot>
where
    Fut: Future<Output = Result<NativeNetworkSnapshot>> + Send,
{
    let until = settled.timestamp_millis();
    let (from, target, mut end) = if before.is_empty() {
        (until - i64::from(initial_lookback) * 1000, until, until)
    } else {
        let value = before
            .strip_prefix(prefix)
            .context("wrong cloud flow cursor")?;
        if let Some(slice) = Slice::decode(value) {
            ensure!(slice.until <= until, "cloud flow target is in the future");
            (
                slice.from,
                slice.until,
                slice.from.saturating_add(slice.width).min(slice.until),
            )
        } else {
            let previous = DateTime::from_timestamp_millis(value.parse()?)
                .context("invalid cloud flow cursor")?;
            let start = previous
                .checked_sub_signed(Duration::minutes(5))
                .context("invalid overlap")?;
            (start.timestamp_millis(), until, until)
        }
    };
    if from >= end {
        return Ok(NativeNetworkSnapshot {
            data: Vec::new(),
            record_count: 0,
            cursor_after: before.to_owned(),
        });
    }
    let start = DateTime::from_timestamp_millis(from).context("invalid flow start")?;
    loop {
        let through = DateTime::from_timestamp_millis(end).context("invalid flow end")?;
        match fetch(start, through).await {
            Ok(mut snapshot) => {
                snapshot.cursor_after = if end == target {
                    format!("{prefix}{end}")
                } else {
                    // A sparse slice can grow again after a dense portion of the backfill.
                    let width = end - from;
                    let next_width =
                        if snapshot.record_count < tally_connectors::MAX_BATCH_OBSERVATIONS / 2 {
                            width.saturating_mul(2)
                        } else {
                            width
                        };
                    format!("{prefix}slice:{end}:{target}:{next_width}")
                };
                return Ok(snapshot);
            }
            Err(error) if error.is::<WindowTooLarge>() && end - from > 1 => {
                end = from + (end - from) / 2;
            }
            Err(error) => return Err(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn empty() -> NativeNetworkSnapshot {
        NativeNetworkSnapshot {
            data: Vec::new(),
            record_count: 0,
            cursor_after: String::new(),
        }
    }

    #[tokio::test]
    async fn dense_flow_intervals_resume_without_gaps_or_repeated_overlap() -> Result<()> {
        for prefix in ["aws-network-v1:", "azure-network-v1:", "gcp-network-v1:"] {
            let now = DateTime::from_timestamp(1_800_000_000, 0).unwrap();
            let target = now.timestamp_millis();
            let legacy = format!("{prefix}{}", target - 700_000);
            let mut cursor = legacy;
            let mut committed_end = target - 1_000_000;
            for step in 0..8 {
                let snapshot = collect(
                    prefix,
                    &cursor,
                    now + Duration::seconds(step),
                    3600,
                    |start, end| {
                        assert_eq!(start.timestamp_millis(), committed_end);
                        if (end - start).num_milliseconds() > 125_000 {
                            return std::future::ready(Err(WindowTooLarge.into()));
                        }
                        committed_end = end.timestamp_millis();
                        std::future::ready(Ok(empty()))
                    },
                )
                .await?;
                cursor = snapshot.cursor_after;
                assert_eq!(has_more(&cursor), step < 7);
            }
            assert_eq!(committed_end, target);
            assert_eq!(cursor, format!("{prefix}{target}"));
        }
        Ok(())
    }

    #[tokio::test]
    async fn transport_failures_do_not_split_and_saturated_single_milliseconds_fail() {
        let prefix = "gcp-network-v1:";
        let now = DateTime::from_timestamp(1_800_000_000, 0).unwrap();
        let mut calls = 0;
        let result = collect(prefix, "", now, 3600, |_, _| {
            calls += 1;
            std::future::ready(Err(anyhow::anyhow!("read failed")))
        })
        .await;
        assert!(result.is_err());
        assert_eq!(calls, 1);
        let end = now.timestamp_millis();
        let cursor = format!("{prefix}slice:{}:{end}:1", end - 1);
        assert!(
            collect(prefix, &cursor, now, 60, |_, _| std::future::ready(Err(
                WindowTooLarge.into()
            )))
            .await
            .unwrap_err()
            .is::<WindowTooLarge>()
        );
    }
}

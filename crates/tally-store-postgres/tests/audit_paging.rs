//! The audit log can be read past its newest 500 rows, filtered by actor, action and time (BUG-066).
use chrono::{Duration, Utc};
use tally_store_postgres::{AuditFilter, PostgresStore};

#[tokio::test]
#[ignore = "requires TALLY_DISPOSABLE_POSTGRES_URL pointing to a fresh database"]
async fn audit_events_page_without_gaps_or_repeats_and_filter() {
    let url = std::env::var("TALLY_DISPOSABLE_POSTGRES_URL").unwrap();
    let store = PostgresStore::connect(&url).await.unwrap();
    store.migrate().await.unwrap();
    let pool = sqlx::PgPool::connect(&url).await.unwrap();
    let start = Utc::now() - Duration::days(1);
    // 1,200 events, each at a distinct second except pairs that share one, so the cursor must
    // break ties on the id; every third event is by `admin@example.test`.
    sqlx::query(
        "INSERT INTO audit_log (audit_id, at, actor, action, entity_type, entity_id, detail)
         SELECT gen_random_uuid(), $1::timestamptz + (g / 2) * interval '1 second',
                CASE WHEN g % 3 = 0 THEN 'admin@example.test' ELSE 'member@example.test' END,
                CASE WHEN g % 5 = 0 THEN 'auth.signed_in' ELSE 'registry.sanction.updated' END,
                'account', g::text, '{}'::jsonb
         FROM generate_series(1, 1200) g",
    )
    .bind(start)
    .execute(&pool)
    .await
    .unwrap();

    let mut seen = std::collections::HashSet::new();
    let mut newest_first = Vec::new();
    let mut after = None;
    let mut pages = 0;
    loop {
        let (events, next) = store
            .list_audit_page(&AuditFilter {
                limit: 500,
                after,
                ..AuditFilter::default()
            })
            .await
            .unwrap();
        pages += 1;
        assert!(events.len() <= 500);
        for event in events {
            assert!(seen.insert(event.audit_id), "repeated event");
            newest_first.push((event.at, event.audit_id));
        }
        match next {
            Some(position) => after = Some(position),
            None => break,
        }
    }
    assert_eq!(pages, 3);
    assert_eq!(seen.len(), 1200, "older events are reachable");
    assert!(
        newest_first.windows(2).all(|pair| pair[0] >= pair[1]),
        "newest first"
    );

    let admin_only = store
        .list_audit_page(&AuditFilter {
            limit: 500,
            actor: Some("admin@example.test".into()),
            ..AuditFilter::default()
        })
        .await
        .unwrap()
        .0;
    assert_eq!(admin_only.len(), 400);
    assert!(
        admin_only
            .iter()
            .all(|event| event.actor == "admin@example.test")
    );

    let signed_in = store
        .list_audit_page(&AuditFilter {
            limit: 500,
            action: Some("auth.signed_in".into()),
            ..AuditFilter::default()
        })
        .await
        .unwrap()
        .0;
    assert_eq!(signed_in.len(), 240);

    let windowed = store
        .list_audit_page(&AuditFilter {
            limit: 500,
            since: Some(start + Duration::seconds(100)),
            until: Some(start + Duration::seconds(200)),
            ..AuditFilter::default()
        })
        .await
        .unwrap()
        .0;
    assert!(!windowed.is_empty());
    assert!(
        windowed
            .iter()
            .all(|event| event.at >= start + Duration::seconds(100)
                && event.at < start + Duration::seconds(200))
    );
}

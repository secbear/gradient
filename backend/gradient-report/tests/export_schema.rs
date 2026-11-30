/*
 * SPDX-FileCopyrightText: 2026 Wavelens GmbH <info@wavelens.io>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

#![expect(
    clippy::disallowed_methods,
    reason = "schema export builds its statement from a table name the test owns"
)]

//! A mock connection is replaying canned rows without asking Postgres. This test is checking the
//! hand-written export SQL against a real schema. Point `GRADIENT_REPORT_TEST_DB` at a migrated
//! database to opt in. The commands below are setting one up.
//!
//! ```text
//! initdb -D "$PGDATA" -U postgres --auth=trust && pg_ctl -D "$PGDATA" start
//! createdb -U postgres report_test
//! DATABASE_URL=postgres://postgres@localhost/report_test \
//!   cargo run -p gradient-migration -- up
//! GRADIENT_REPORT_TEST_DB=postgres://postgres@localhost/report_test \
//!   cargo test -p gradient-report --test export_schema
//! ```

use gradient_report::{
    Redactor, ReportOptions, eval_scope_tables, export_tables, fetch_rows, instance_tables,
};
use sea_orm::prelude::Uuid;
use sea_orm::{ConnectionTrait, Database, DatabaseBackend, Statement, TransactionTrait};

const LOG_SQL: [(&str, &str); 2] = [
    (
        "failed attempts",
        "SELECT a.id::text FROM build_attempt a \
         WHERE a.derivation_build IN (SELECT derivation_build FROM build_job WHERE evaluation = $1) \
           AND a.outcome IN (3, 4)",
    ),
    (
        "count attempts",
        "SELECT count(*)::text FROM build_attempt a \
         WHERE a.derivation_build IN (SELECT derivation_build FROM build_job WHERE evaluation = $1)",
    ),
];

#[test]
fn every_export_query_runs_against_the_migrated_schema() {
    #[expect(
        clippy::disallowed_methods,
        reason = "the test picks its database from the environment"
    )]
    let Ok(url) = std::env::var("GRADIENT_REPORT_TEST_DB") else {
        eprintln!("skipped: set GRADIENT_REPORT_TEST_DB to a migrated database");
        return;
    };

    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
        .block_on(async move {
            let db = Database::connect(url).await.expect("connect");
            // An id matching nothing is still type-checking every predicate. That half broke before
            // because `uuid = text` is not an operator.
            let scope = Uuid::now_v7();
            let mut failures = Vec::new();

            for spec in eval_scope_tables().iter().chain(instance_tables()) {
                if let Err(e) = fetch_rows(&db, spec, scope).await {
                    failures.push(format!("{}: {e:#}", spec.name));
                }
            }

            for (name, sql) in LOG_SQL {
                let result = db
                    .query_all_raw(Statement::from_sql_and_values(
                        DatabaseBackend::Postgres,
                        sql,
                        [sea_orm::Value::Uuid(Some(scope))],
                    ))
                    .await;
                if let Err(e) = result {
                    failures.push(format!("{name}: {e:#}"));
                }
            }

            assert!(failures.is_empty(), "{}", failures.join("\n"));

            let transaction = db.begin().await.expect("test transaction");
            transaction
                .execute_unprepared(&format!(
                    r#"
                    INSERT INTO evaluation (id, repository, commit, wildcard, status, created_at)
                    VALUES ('{scope}', 'https://example.invalid/resources.git', '{scope}', '*', 6, now());
                    INSERT INTO derivation (id, hash, name, architecture, created_at)
                    VALUES ('{scope}', '{hash}', 'resource-export', 'x86_64-linux', now());
                    INSERT INTO derivation_build (id, derivation, created_at, updated_at)
                    VALUES ('{scope}', '{scope}', now(), now());
                    INSERT INTO build_job (id, evaluation, derivation, derivation_build, created_at)
                    VALUES ('{scope}', '{scope}', '{scope}', '{scope}', now());
                    INSERT INTO build_attempt (id, build_job, derivation_build, outcome, created_at, resource_usage)
                    VALUES ('{measured}', '{scope}', '{scope}', 3, now(),
                            '{{"cpu_time_ms":1234,"disk_read_bytes":0,"disk_write_bytes":null,"peak_ram_mb":512,"build_time_ms":3000,"oom_killed":false}}'::jsonb),
                           ('{unmeasured}', '{scope}', '{scope}', 3, now(), NULL);
                    "#,
                    hash = scope.simple(),
                    measured = Uuid::now_v7(),
                    unmeasured = Uuid::now_v7(),
                ))
                .await
                .expect("seed failed attempts");
            let spec = eval_scope_tables()
                .iter()
                .find(|spec| spec.name == "build_attempt")
                .expect("attempt export");
            let report = rusqlite::Connection::open_in_memory().expect("report");
            let options = ReportOptions {
                anonymize_identities: true,
                anonymize_packages: true,
                include_logs: false,
                include_instance: false,
                include_exec: false,
            };
            export_tables(
                &transaction,
                &report,
                std::slice::from_ref(spec),
                scope,
                &Redactor::new(options),
            )
            .await
            .expect("export attempt measurements");
            let rows: Vec<(i64, Option<serde_json::Value>)> = report
                .prepare("SELECT outcome, resource_usage FROM build_attempt ORDER BY resource_usage IS NULL")
                .expect("attempt query")
                .query_map([], |row| {
                    let resource_usage: Option<String> = row.get(1)?;
                    Ok((row.get(0)?, resource_usage.map(|json| serde_json::from_str(&json).expect("resource JSON"))))
                })
                .expect("attempt rows")
                .collect::<Result<_, _>>()
                .expect("read attempts");
            assert_eq!(
                rows,
                vec![
                    (3, Some(serde_json::json!({
                        "cpu_time_ms": 1234,
                        "disk_read_bytes": 0,
                        "disk_write_bytes": null,
                        "peak_ram_mb": 512,
                        "build_time_ms": 3000,
                        "oom_killed": false,
                    }))),
                    (3, None),
                ],
                "failed attempt measurements, zeroes and nulls survive native export"
            );
            transaction.rollback().await.expect("rollback test rows");
        });
}

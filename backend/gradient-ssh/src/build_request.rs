/*
 * SPDX-FileCopyrightText: 2026 Wavelens GmbH <info@wavelens.io>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use crate::build_wait::{BuildOutcome, wait};
use crate::session::Session;
use crate::store_paths::stored_derivation;
use futures::StreamExt as _;
use gradient_db::Hold;
use gradient_db::build_request_task::ensure_build_request_task;
use gradient_db::lookup::by_id;
use gradient_derivation::{Derivation, discovered_derivation, parse_drv};
use gradient_entity::evaluation::{EvaluationKind, EvaluationStatus};
use gradient_graph::{RecordBatch, Transition};
use gradient_types::permissions::Permission;
use gradient_types::*;
use gradient_util::shutdown::CancellationToken;
use gradient_wire::types::DiscoveredDerivation;
use harmonia_protocol::log::LogMessage;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, EntityTrait, IntoActiveModel, QueryFilter, QueryOrder, Select,
    TransactionTrait,
};
use std::collections::HashSet;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncReadExt as _;

const CONCURRENT_READS: usize = 32;
const RECORD_BATCH_SIZE: usize = 50;
const ADMISSION_TIMEOUT: Duration = Duration::from_secs(30);
const SETTLEMENT_ATTEMPTS: usize = 3;
const SETTLEMENT_TIMEOUT: Duration = Duration::from_secs(30);
const SETTLEMENT_RETRY_DELAY: Duration = Duration::from_secs(1);

static EVALUATION_LOOKUP: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

const JOINABLE: [EvaluationStatus; 3] = [
    EvaluationStatus::EvaluatingDerivation,
    EvaluationStatus::Building,
    EvaluationStatus::Waiting,
];

struct Target {
    task: TaskId,
    evaluation: EvaluationId,
    hold: Hold,
}

enum Added {
    Yes,
    EvaluationEnded,
}

pub trait DrvSource: Sync {
    fn read(
        &self,
        drv_path: &str,
    ) -> impl Future<Output = anyhow::Result<Option<Derivation>>> + Send;
}

struct CacheDrvSource<'a> {
    session: &'a Session,
}

impl DrvSource for CacheDrvSource<'_> {
    async fn read(&self, drv_path: &str) -> anyhow::Result<Option<Derivation>> {
        let path = StorePath::parse_stored(drv_path)?;
        let hash = path.hash();
        let handles = &self.session.handles;
        if gradient_db::cache_paths::served_path(
            &handles.db.web_db,
            self.session.readable_cache_ids_or_closed_error()?,
            hash,
        )
        .await?
        .is_none()
        {
            return Ok(None);
        }

        let Some(reader) = crate::nar::open_raw(&handles.db.storage.nar_storage, hash).await?
        else {
            return Ok(None);
        };

        let mut events = std::pin::pin!(harmonia_file_nar::parse_nar(reader));
        while let Some(event) = events.next().await {
            if let harmonia_file_nar::NarEvent::File { mut reader, .. } = event? {
                let mut contents = Vec::new();
                reader.read_to_end(&mut contents).await?;
                let drv = parse_drv(&contents)?;
                return stored_derivation(&self.session.mapper, drv).map(Some);
            }
        }

        anyhow::bail!("{drv_path} is not a single-file NAR")
    }
}

pub fn drv_name(drv_path: &str) -> String {
    let name = StorePath::parse_stored(drv_path)
        .map_or_else(|_| drv_path.to_owned(), |path| path.name().to_owned());
    match name.strip_suffix(".drv") {
        Some(name) => name.to_owned(),
        None => name,
    }
}

pub async fn closure(
    source: &impl DrvSource,
    roots: &[String],
) -> anyhow::Result<Vec<(String, Derivation)>> {
    let mut seen: HashSet<String> = roots.iter().cloned().collect();
    let mut frontier = roots.to_vec();
    let mut found = Vec::new();
    while !frontier.is_empty() {
        let read: Vec<_> = futures::stream::iter(std::mem::take(&mut frontier))
            .map(|path| async move { (source.read(&path).await, path) })
            .buffer_unordered(CONCURRENT_READS)
            .collect()
            .await;

        for (drv, path) in read {
            let drv = drv?.ok_or_else(|| {
                anyhow::anyhow!("{path} is not in the project caches, copy it first")
            })?;
            anyhow::ensure!(
                drv.outputs.iter().all(|o| !o.path.is_empty()),
                "{path} is content-addressed, not supported over SSH"
            );

            for input in &drv.input_derivations {
                if seen.insert(input.path.clone()) {
                    frontier.push(input.path.clone());
                }
            }

            found.push((path, drv));
        }
    }

    Ok(found)
}

#[derive(Debug)]
pub struct Started {
    pub evaluation: EvaluationId,
    pub closure: Vec<String>,
    pub requested: Vec<(String, Derivation)>,
}

pub async fn start(session: &Arc<Session>, drv_paths: &[String]) -> anyhow::Result<Started> {
    anyhow::ensure!(
        session.may(Permission::TriggerEvaluation),
        "building in {} needs TriggerEvaluation",
        session.project.name
    );

    let source = CacheDrvSource { session };
    let closure = tokio::select! {
        biased;
        () = session.closed.cancelled() => anyhow::bail!("the SSH build request closed"),
        result = closure(&source, drv_paths) => result?,
    };
    let (evaluation, closure) = admit(session, closure, drv_paths).await?;
    let requested: HashSet<&str> = drv_paths.iter().map(String::as_str).collect();
    let paths = closure.iter().map(|(path, _)| path.clone()).collect();
    let requested_drvs = closure
        .into_iter()
        .filter(|(path, _)| requested.contains(path.as_str()))
        .collect();

    Ok(Started {
        evaluation,
        closure: paths,
        requested: requested_drvs,
    })
}

async fn admit(
    session: &Arc<Session>,
    closure: Vec<(String, Derivation)>,
    drv_paths: &[String],
) -> anyhow::Result<(EvaluationId, Vec<(String, Derivation)>)> {
    let cancelled = session.closed.child_token();
    let _cancel_on_drop = cancelled.clone().drop_guard();
    let owned_session = Arc::clone(session);
    let request_closed = cancelled.clone();
    let drv_paths = drv_paths.to_vec();
    // A cancelled caller stops further admission, but an in-flight write must settle.
    let admission = session.handles.db.shutdown.spawn(async move {
        let result = add_to_user_evaluation(
            &owned_session, &closure, &drv_paths, &request_closed,
        ).await;
        if let Err(error) = &result
            && !request_closed.is_cancelled()
        {
            tracing::error!(%error, project = %owned_session.project.id, user = %owned_session.user.id,
                "SSH build admission failed");
        }
        let evaluation = result?;
        Ok::<_, anyhow::Error>((evaluation, closure))
    });
    let admitted = admission.await??;
    check_submission_open(&cancelled)?;
    Ok(admitted)
}

async fn add_to_user_evaluation(
    session: &Session,
    closure: &[(String, Derivation)],
    drv_paths: &[String],
    cancelled: &CancellationToken,
) -> anyhow::Result<EvaluationId> {
    let target = evaluation_for(session, drv_paths, cancelled).await?;
    let evaluation = target.evaluation;
    if let Added::Yes = add(session, target, closure, drv_paths, cancelled).await? {
        return Ok(evaluation);
    }

    let target = evaluation_for(session, drv_paths, cancelled).await?;
    let evaluation = target.evaluation;
    match add(session, target, closure, drv_paths, cancelled).await? {
        Added::Yes => Ok(evaluation),
        Added::EvaluationEnded => {
            anyhow::bail!("evaluation {evaluation} ended before the builds were added")
        }
    }
}

async fn evaluation_for(
    session: &Session,
    drv_paths: &[String],
    cancelled: &CancellationToken,
) -> anyhow::Result<Target> {
    let deadline = tokio::time::Instant::now() + ADMISSION_TIMEOUT;
    let _lookup = admission_step(cancelled, deadline, EVALUATION_LOOKUP.lock()).await?;
    let handles = &session.handles;
    let task = admission_step(
        cancelled,
        deadline,
        ensure_build_request_task(
            &handles.db.web_db,
            session.project.id,
            session.user.id,
            handles.db.config.eval.default_keep_evaluations(),
        ),
    )
    .await??;

    let running = admission_step(cancelled, deadline, async {
        running_evaluation(task.id, session.user.id)
            .one(&handles.db.web_db)
            .await
    })
    .await??;
    let evaluation = match running {
        Some(running) => running.id,
        None => create_evaluation(session, task.id, drv_paths, cancelled, deadline).await?,
    };

    Ok(Target {
        task: task.id,
        evaluation,
        hold: handles.db.memory.held_evaluations.hold(evaluation).await,
    })
}

async fn admission_step<F: Future>(
    cancelled: &CancellationToken,
    deadline: tokio::time::Instant,
    operation: F,
) -> anyhow::Result<F::Output> {
    tokio::select! {
        biased;
        () = cancelled.cancelled() => anyhow::bail!("the SSH build request closed"),
        result = tokio::time::timeout_at(deadline, operation) => {
            result.map_err(|error| anyhow::Error::from(error).context("SSH build admission timed out"))
        }
    }
}

fn running_evaluation(task: TaskId, user: UserId) -> Select<EEvaluation> {
    EEvaluation::find()
        .filter(CEvaluation::Task.eq(task))
        .filter(CEvaluation::Kind.eq(EvaluationKind::Ssh))
        .filter(CEvaluation::StartedBy.eq(user))
        .filter(CEvaluation::Status.is_in(JOINABLE))
        .order_by_desc(CEvaluation::CreatedAt)
}

async fn create_evaluation(
    session: &Session,
    task: TaskId,
    drv_paths: &[String],
    cancelled: &CancellationToken,
    deadline: tokio::time::Instant,
) -> anyhow::Result<EvaluationId> {
    let handles = &session.handles;

    let evaluation_id = EvaluationId::now_v7();
    let names: Vec<String> = drv_paths.iter().map(|p| drv_name(p)).collect();
    let tx = admission_step(cancelled, deadline, handles.db.web_db.inner().begin()).await??;
    let commit = MCommit {
        id: CommitId::now_v7(),
        message: format!("SSH build of {}", names.join(" ")),
        hash: vec![0; 20],
        author: Some(session.user.id),
        author_name: session.user.name.clone(),
    }
    .into_active_model();
    let commit = admission_step(cancelled, deadline, commit.insert(&tx)).await??;

    let created = now();
    let evaluation = MEvaluation {
        id: evaluation_id,
        task: Some(task),
        repository: "ssh".into(),
        commit: commit.id,
        wildcard: names.join(" "),
        status: EvaluationStatus::EvaluatingDerivation,
        kind: EvaluationKind::Ssh,
        started_by: Some(session.user.id),
        concurrent: true,
        branch: gradient_types::branch_key::NO_BRANCH.to_owned(),
        created_at: created,
        updated_at: created,
        eval_drv_started_at: Some(created),
        ..Default::default()
    }
    .into_active_model();
    let evaluation = admission_step(cancelled, deadline, evaluation.insert(&tx)).await??;
    check_submission_open(cancelled)?;
    anyhow::ensure!(
        tokio::time::Instant::now() < deadline,
        "SSH build admission timed out"
    );
    committed_evaluation(session, evaluation.id, tx.commit().await).await
}

async fn committed_evaluation(
    session: &Session,
    evaluation_id: EvaluationId,
    committed: Result<(), sea_orm::DbErr>,
) -> anyhow::Result<EvaluationId> {
    if let Err(error) = committed {
        let handles = &session.handles;
        // A lost commit acknowledgement is not proof that PostgreSQL rolled back.
        let recovered = finish_admission(evaluation_id, || async {
            anyhow::ensure!(
                by_id::<EEvaluation, _>(&handles.db.web_db, evaluation_id)
                    .await?
                    .is_some(),
                "the evaluation commit outcome is not confirmed"
            );
            handles
                .graph
                .transition(Transition::EvalStreamCompleted {
                    evaluation: evaluation_id,
                })
                .await?;
            Ok(())
        })
        .await;
        let error =
            anyhow::Error::from(error).context(format!("commit SSH evaluation {evaluation_id}"));
        return Err(match recovered {
            Ok(()) => error,
            Err(recovery) => error.context(format!(
                "evaluation settlement is unconfirmed: {recovery:#}"
            )),
        });
    }

    Ok(evaluation_id)
}

async fn add(
    session: &Session,
    target: Target,
    closure: &[(String, Derivation)],
    drv_paths: &[String],
    cancelled: &CancellationToken,
) -> anyhow::Result<Added> {
    let Target {
        task,
        evaluation,
        hold,
        ..
    } = target;
    let mut added = add_batches(session, task, evaluation, closure, drv_paths, cancelled).await;
    if matches!(added, Ok(Added::Yes)) {
        added = match ended(session, evaluation).await {
            Ok(true) => Ok(Added::EvaluationEnded),
            Ok(false) => added,
            Err(error) => Err(error),
        };
    }
    drop(hold);

    if !matches!(added, Ok(Added::EvaluationEnded)) {
        finish_admission(evaluation, || async {
            session
                .handles
                .graph
                .transition(Transition::EvalStreamCompleted { evaluation })
                .await?;
            Ok(())
        })
        .await?;
    }
    added
}

async fn finish_admission<F, Complete>(
    evaluation: EvaluationId,
    mut complete: Complete,
) -> anyhow::Result<()>
where
    F: Future<Output = anyhow::Result<()>>,
    Complete: FnMut() -> F,
{
    let mut attempt = 0;
    let deadline = tokio::time::Instant::now() + SETTLEMENT_TIMEOUT;
    loop {
        attempt += 1;
        let result = match tokio::time::timeout_at(deadline, complete()).await {
            Ok(result) => result,
            Err(error) => Err(error.into()),
        };
        let unconfirmed = |error: anyhow::Error| {
            tracing::error!(%evaluation, %error, attempt, "SSH evaluation settlement outcome is unconfirmed");
            error.context(format!("settle SSH evaluation {evaluation}"))
        };
        match result {
            Ok(()) => return Ok(()),
            Err(error)
                if attempt == SETTLEMENT_ATTEMPTS || tokio::time::Instant::now() >= deadline =>
            {
                return Err(unconfirmed(error));
            }
            Err(error) => {
                tracing::warn!(%evaluation, %error, attempt, "retrying SSH evaluation settlement");
                if tokio::time::timeout_at(deadline, tokio::time::sleep(SETTLEMENT_RETRY_DELAY))
                    .await
                    .is_err()
                {
                    return Err(unconfirmed(error));
                }
            }
        }
    }
}

async fn ended(session: &Session, evaluation: EvaluationId) -> anyhow::Result<bool> {
    Ok(
        by_id::<EEvaluation, _>(&session.handles.db.web_db, evaluation)
            .await?
            .is_none_or(|e| EvaluationStatus::TERMINAL.contains(&e.status)),
    )
}

async fn add_batches(
    session: &Session,
    task: TaskId,
    evaluation: EvaluationId,
    closure: &[(String, Derivation)],
    drv_paths: &[String],
    cancelled: &CancellationToken,
) -> anyhow::Result<Added> {
    let handles = &session.handles;
    let derivations = discovered(closure, drv_paths)?;
    for batch in derivations.chunks(RECORD_BATCH_SIZE) {
        check_submission_open(cancelled)?;
        let report = handles
            .graph
            .record(RecordBatch {
                evaluation,
                task: Some(task),
                derivations: batch.to_vec(),
                warnings: vec![],
                errors: vec![],
                continuation: None,
            })
            .await?;
        if report.skipped {
            return Ok(Added::EvaluationEnded);
        }
    }

    Ok(Added::Yes)
}

fn check_submission_open(cancelled: &CancellationToken) -> anyhow::Result<()> {
    anyhow::ensure!(!cancelled.is_cancelled(), "the SSH build request closed");
    Ok(())
}

fn discovered(
    closure: &[(String, Derivation)],
    drv_paths: &[String],
) -> anyhow::Result<Vec<DiscoveredDerivation>> {
    let requested: HashSet<&str> = drv_paths.iter().map(String::as_str).collect();
    closure
        .iter()
        .map(|(path, drv)| {
            let base = StorePath::parse_stored(path)?.base();
            let attr = requested
                .contains(path.as_str())
                .then(|| entry_point_name(&base));
            let mut discovered = discovered_derivation(attr, base, drv);
            for dependency in &mut discovered.dependencies {
                *dependency = StorePath::parse_stored(dependency)?.base();
            }

            Ok(discovered)
        })
        .collect()
}

// Entry points are unique per evaluation and name; many derivations share a name like `source`.
fn entry_point_name(base: &str) -> String {
    base.strip_suffix(".drv").unwrap_or(base).to_owned()
}

pub async fn run(
    session: &Arc<Session>,
    drv_paths: &[String],
    log: impl Fn(LogMessage) + Send + Sync,
) -> anyhow::Result<BuildOutcome> {
    let started = start(session, drv_paths).await?;
    log(LogMessage::message(format!(
        "Gradient evaluation {}",
        started.evaluation
    )));
    wait(session, &started, log).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::SshHandles;
    use gradient_derivation::DerivationOutput;
    use gradient_fixtures::mock::{empty_db, mock_db};
    use gradient_test_support::state::TestState;
    use sea_orm::{DbBackend, QueryTrait};
    use std::collections::HashMap;
    use std::sync::Mutex;

    struct Fake {
        drvs: HashMap<String, Derivation>,
        reads: Mutex<Vec<String>>,
    }

    impl DrvSource for Fake {
        async fn read(&self, drv_path: &str) -> anyhow::Result<Option<Derivation>> {
            self.reads.lock().expect("reads").push(drv_path.to_string());
            Ok(self.drvs.get(drv_path).cloned())
        }
    }

    fn path(name: &str) -> String {
        format!("/nix/store/{}-{name}.drv", "0".repeat(32))
    }

    fn drv(inputs: &[&str]) -> Derivation {
        Derivation {
            outputs: vec![DerivationOutput {
                name: "out".into(),
                path: format!("/nix/store/{}-out", "1".repeat(32)),
                hash_algo: String::new(),
                hash: String::new(),
            }],
            input_derivations: inputs
                .iter()
                .map(|i| gradient_derivation::InputDrv::new(path(i), vec!["out".into()]))
                .collect(),
            input_sources: vec![],
            system: "x86_64-linux".into(),
            builder: "/bin/sh".into(),
            args: vec![],
            environment: HashMap::new(),
        }
    }

    fn fake(drvs: &[(&str, Derivation)]) -> Fake {
        Fake {
            drvs: drvs.iter().map(|(n, d)| (path(n), d.clone())).collect(),
            reads: Mutex::new(Vec::new()),
        }
    }

    #[tokio::test]
    async fn closure_visits_each_drv_once() {
        let source = fake(&[("a", drv(&["b", "c"])), ("b", drv(&["c"])), ("c", drv(&[]))]);

        let closure = closure(&source, &[path("a")]).await.expect("closure");

        let mut found: Vec<String> = closure.into_iter().map(|(p, _)| p).collect();
        found.sort();
        assert_eq!(found, [path("a"), path("b"), path("c")]);
        assert_eq!(source.reads.lock().expect("reads").len(), 3);
    }

    #[tokio::test]
    async fn a_drv_missing_from_the_cache_names_the_path() {
        let source = fake(&[("a", drv(&["b"]))]);

        let e = closure(&source, &[path("a")]).await.expect_err("missing");
        assert!(e.to_string().contains(&path("b")), "{e}");
        assert!(e.to_string().contains("copy"), "{e}");
    }

    #[tokio::test]
    async fn a_content_addressed_derivation_is_refused() {
        let mut floating = drv(&[]);
        floating.outputs[0].path = String::new();
        let source = fake(&[("a", floating)]);

        let e = closure(&source, &[path("a")]).await.expect_err("ca");
        assert!(e.to_string().contains("content-addressed"), "{e}");
    }

    #[tokio::test]
    async fn building_without_trigger_evaluation_is_refused() {
        let db = empty_db();
        let session = session(db.clone()).await;

        let e = start(&session, &[path("a")]).await.expect_err("refused");
        assert!(e.to_string().contains("TriggerEvaluation"), "{e}");
        assert!(db.into_transaction_log().is_empty());
    }

    #[tokio::test]
    async fn abandoned_or_revoked_admission_stops_while_waiting_for_the_lookup_lock() {
        use std::time::Duration;
        for revoke_session in [false, true] {
            let held = EVALUATION_LOOKUP.lock().await;
            let db = empty_db();
            let session = session(db.clone()).await;
            let state = session.handles.db.shutdown.clone();
            let roots = [path("a")];
            let mut request = Box::pin(admit(&session, vec![(path("a"), drv(&[]))], &roots));
            assert!(
                tokio::time::timeout(Duration::from_millis(20), &mut request)
                    .await
                    .is_err()
            );
            if revoke_session {
                session.closed.cancel();
                assert!(
                    tokio::time::timeout(Duration::from_secs(2), &mut request)
                        .await
                        .unwrap()
                        .is_err()
                );
            } else {
                drop(request);
                assert!(!session.closed.is_cancelled());
            }
            tokio::time::timeout(Duration::from_secs(2), async {
                while state.pending() != 0 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("cancelled admission retained its task");
            drop(held);
            assert!(db.into_transaction_log().is_empty());
            assert!(state.cancel_and_drain(Duration::from_secs(2)).await);
        }
    }

    #[tokio::test]
    async fn cancelled_admission_settles_its_evaluation_without_finishing_another_request() {
        use gradient_fixtures::shape::shape;
        for another_request in [false, true] {
            let evaluation = EvaluationId::now_v7();
            let db = shape().evaluation(evaluation).into_database().await;
            let row = db.find::<EEvaluation>(evaluation).await.unwrap();
            let task = db.find::<ETask>(row.task.unwrap()).await.unwrap();
            let project = db.find::<EProject>(task.project).await.unwrap();
            let graph = gradient_graph::Graph::new();
            let state = TestState::new()
                .web_db(db.connection())
                .worker_db(db.connection())
                .graph(Arc::clone(&graph))
                .build();
            let writer = graph.spawn(state.db(), None, None).await.unwrap();
            let session = Arc::new(
                Session::open(
                    SshHandles::for_tests(&state),
                    gradient_fixtures::rows::user(),
                    project,
                    0,
                    vec![],
                )
                .await
                .unwrap(),
            );
            let other_hold = if another_request {
                Some(state.memory.db.held_evaluations.hold(evaluation).await)
            } else {
                None
            };
            let target = Target {
                task: task.id,
                evaluation,
                hold: state.memory.db.held_evaluations.hold(evaluation).await,
            };
            let cancelled = session.closed.child_token();
            cancelled.cancel();
            let result = add(
                &session,
                target,
                &[(path("a"), drv(&[]))],
                &[path("a")],
                &cancelled,
            )
            .await;
            assert!(result.is_err());
            assert!(db.rows::<EDerivation>().await.is_empty());
            assert_eq!(
                state.memory.db.held_evaluations.holds(evaluation).await,
                another_request
            );
            let expected = if another_request {
                EvaluationStatus::Building
            } else {
                EvaluationStatus::Completed
            };
            assert_eq!(
                db.find::<EEvaluation>(evaluation).await.unwrap().status,
                expected
            );
            drop(other_hold);
            graph
                .transition(Transition::EvalStreamCompleted { evaluation })
                .await
                .unwrap();
            assert_eq!(
                db.find::<EEvaluation>(evaluation).await.unwrap().status,
                EvaluationStatus::Completed
            );
            writer.stop_and_wait(None, None).await.unwrap();
            assert!(
                state
                    .shutdown
                    .cancel_and_drain(std::time::Duration::from_secs(2))
                    .await
            );
            drop((session, writer, state, graph));
            db.finish().await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn settlement_retries_survive_a_lost_caller_and_exhausted_deadlines_report_the_evaluation()
     {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::sync::oneshot;
        let shutdown = gradient_util::shutdown::Shutdown::new();
        let evaluation = EvaluationId::now_v7();
        let attempts = Arc::new(AtomicUsize::new(0));
        let called = Arc::clone(&attempts);
        let (result, received) = oneshot::channel();
        let task = shutdown.spawn(async move {
            let settled = finish_admission(evaluation, || {
                let attempt = called.fetch_add(1, Ordering::SeqCst);
                async move {
                    anyhow::ensure!(attempt > 0, "database temporarily unavailable");
                    Ok(())
                }
            })
            .await;
            result.send(settled).unwrap();
        });
        drop(task);
        assert!(received.await.unwrap().is_ok());
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
        assert!(shutdown.cancel_and_drain(Duration::from_secs(2)).await);

        for stalled in [false, true] {
            let called = AtomicUsize::new(0);
            let started = tokio::time::Instant::now();
            let error = finish_admission(evaluation, || {
                called.fetch_add(1, Ordering::SeqCst);
                async move {
                    if stalled {
                        std::future::pending::<anyhow::Result<()>>().await
                    } else {
                        anyhow::bail!("database unavailable")
                    }
                }
            })
            .await
            .unwrap_err();
            assert_eq!(
                called.load(Ordering::SeqCst),
                if stalled { 1 } else { SETTLEMENT_ATTEMPTS }
            );
            assert!(error.to_string().contains(&evaluation.to_string()));
            if stalled {
                assert_eq!(started.elapsed(), SETTLEMENT_TIMEOUT);
            }
        }
    }

    #[tokio::test]
    async fn uncertain_commit_reconciliation_only_checks_the_generated_evaluation_id() {
        use gradient_fixtures::shape::shape;
        use sea_orm::sea_query::Expr;
        for committed_row_exists in [false, true] {
            let evaluation = EvaluationId::now_v7();
            let other = EvaluationId::now_v7();
            let db = shape()
                .evaluation(evaluation)
                .evaluation(other)
                .into_database()
                .await;
            let row = db.find::<EEvaluation>(evaluation).await.unwrap();
            let task = db.find::<ETask>(row.task.unwrap()).await.unwrap();
            EEvaluation::update_many()
                .col_expr(CEvaluation::Concurrent, Expr::value(true))
                .col_expr(CEvaluation::Kind, Expr::value(EvaluationKind::Ssh))
                .filter(CEvaluation::Id.is_in([evaluation, other]))
                .exec(&db.connection())
                .await
                .unwrap();
            EEvaluation::update_many()
                .col_expr(CEvaluation::Task, Expr::value(Some(task.id)))
                .filter(CEvaluation::Id.eq(other))
                .exec(&db.connection())
                .await
                .unwrap();
            let project = db.find::<EProject>(task.project).await.unwrap();
            let graph = gradient_graph::Graph::new();
            let state = TestState::new()
                .web_db(db.connection())
                .worker_db(db.connection())
                .graph(Arc::clone(&graph))
                .build();
            let writer = graph.spawn(state.db(), None, None).await.unwrap();
            let session = Arc::new(
                Session::open(
                    SshHandles::for_tests(&state),
                    gradient_fixtures::rows::user(),
                    project,
                    0,
                    vec![],
                )
                .await
                .unwrap(),
            );
            let generated = if committed_row_exists {
                evaluation
            } else {
                EvaluationId::now_v7()
            };
            let error = committed_evaluation(
                &session,
                generated,
                Err(sea_orm::DbErr::Custom("commit acknowledgement lost".into())),
            )
            .await
            .unwrap_err();
            assert!(format!("{error:#}").contains("commit acknowledgement lost"));
            assert!(format!("{error:#}").contains(&generated.to_string()));
            assert_eq!(
                db.find::<EEvaluation>(other).await.unwrap().status,
                EvaluationStatus::EvaluatingDerivation
            );
            if committed_row_exists {
                assert_eq!(
                    db.find::<EEvaluation>(evaluation).await.unwrap().status,
                    EvaluationStatus::Completed
                );
            } else {
                assert!(db.find::<EEvaluation>(generated).await.is_none());
                assert_eq!(
                    db.find::<EEvaluation>(evaluation).await.unwrap().status,
                    EvaluationStatus::EvaluatingDerivation
                );
            }
            writer.stop_and_wait(None, None).await.unwrap();
            assert!(
                state
                    .shutdown
                    .cancel_and_drain(Duration::from_secs(2))
                    .await
            );
            drop((session, writer, state, graph));
            db.finish().await;
        }
    }

    #[tokio::test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test blocks task lookup while admission owns its mutex"
    )]
    async fn a_cancelled_database_lookup_releases_admission_without_waiting_for_the_query() {
        use gradient_fixtures::shape::shape;
        use sea_orm::{ConnectionTrait, Statement};
        let evaluation = EvaluationId::now_v7();
        let db = shape().evaluation(evaluation).into_database().await;
        let row = db.find::<EEvaluation>(evaluation).await.unwrap();
        let task = db.find::<ETask>(row.task.unwrap()).await.unwrap();
        let project = db.find::<EProject>(task.project).await.unwrap();
        let state = TestState::new()
            .web_db(db.connection())
            .worker_db(db.connection())
            .build();
        let session = Arc::new(
            Session::open(
                SshHandles::for_tests(&state),
                gradient_fixtures::rows::user(),
                project,
                0,
                vec![],
            )
            .await
            .unwrap(),
        );
        let connection = db.connection();
        let lock = connection.begin().await.unwrap();
        lock.execute_raw(Statement::from_string(
            DbBackend::Postgres,
            "LOCK TABLE task IN ACCESS EXCLUSIVE MODE".to_owned(),
        ))
        .await
        .unwrap();
        let roots = [path("a")];
        let mut request = Box::pin(admit(&session, vec![(path("a"), drv(&[]))], &roots));
        assert!(
            tokio::time::timeout(Duration::from_millis(20), &mut request)
                .await
                .is_err()
        );
        tokio::time::timeout(Duration::from_secs(5), async {
            while db.texts("SELECT pid::text FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'").await.is_empty() {
                tokio::task::yield_now().await;
            }
        }).await.expect("admission did not reach the blocked lookup");
        drop(request);
        let released = tokio::time::timeout(Duration::from_secs(2), EVALUATION_LOOKUP.lock())
            .await
            .expect("cancelled lookup retained the admission mutex");
        drop(released);
        assert!(!session.closed.is_cancelled());
        lock.rollback().await.unwrap();
        assert_eq!(db.rows::<EEvaluation>().await.len(), 1);
        assert!(
            state
                .shutdown
                .cancel_and_drain(Duration::from_secs(2))
                .await
        );
        drop((session, state, connection));
        db.finish().await;
    }

    async fn session(db: sea_orm::DatabaseConnection) -> Arc<Session> {
        Arc::new(
            Session::open(
                SshHandles::for_tests(&TestState::new().web_db(db).build()),
                gradient_fixtures::rows::user(),
                gradient_fixtures::rows::project(),
                0,
                vec![],
            )
            .await
            .unwrap(),
        )
    }

    fn build_request_task() -> MTask {
        MTask {
            id: TaskId::now_v7(),
            project: gradient_fixtures::rows::project().id,
            name: gradient_db::build_request_task::BUILD_REQUEST_TASK_NAME.into(),
            managed: true,
            ..Default::default()
        }
    }

    fn ssh_evaluation(task: &MTask) -> MEvaluation {
        MEvaluation {
            id: EvaluationId::now_v7(),
            task: Some(task.id),
            kind: EvaluationKind::Ssh,
            status: EvaluationStatus::Building,
            started_by: Some(gradient_fixtures::rows::user().id),
            ..Default::default()
        }
    }

    fn commit() -> MCommit {
        MCommit {
            id: CommitId::now_v7(),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn a_second_request_joins_the_running_evaluation() {
        let task = build_request_task();
        let running = ssh_evaluation(&task);
        let db = mock_db()
            .append_query_results([vec![task.clone()]])
            .append_query_results([vec![running.clone()]])
            .into_connection();
        let session = session(db).await;

        let target = evaluation_for(&session, &[path("a")], &session.closed)
            .await
            .expect("target");

        assert_eq!(target.evaluation, running.id);
        assert!(
            session
                .handles
                .db
                .memory
                .held_evaluations
                .holds(running.id)
                .await
        );
        drop(target);
        assert!(
            !session
                .handles
                .db
                .memory
                .held_evaluations
                .holds(running.id)
                .await
        );
    }

    #[tokio::test]
    async fn a_request_without_a_running_evaluation_creates_an_evaluation() {
        let task = build_request_task();
        let created = ssh_evaluation(&task);
        let db = mock_db()
            .append_query_results([vec![task.clone()]])
            .append_query_results([Vec::<MEvaluation>::new()])
            .append_query_results([vec![commit()]])
            .append_query_results([vec![created.clone()]])
            .into_connection();
        let session = session(db).await;

        let target = evaluation_for(&session, &[path("a")], &session.closed)
            .await
            .expect("target");

        assert_eq!(target.evaluation, created.id);
        assert!(
            session
                .handles
                .db
                .memory
                .held_evaluations
                .holds(created.id)
                .await
        );
    }

    #[test]
    fn the_lookup_matches_task_kind_user_and_the_statuses_that_take_batches() {
        let task = TaskId::now_v7();
        let user = UserId::now_v7();

        let sql = running_evaluation(task, user)
            .build(DbBackend::Postgres)
            .to_string();

        assert!(sql.contains(&format!("\"task\" = '{task}'")), "{sql}");
        assert!(sql.contains(&format!("\"started_by\" = '{user}'")), "{sql}");
        assert!(sql.contains("\"kind\" ="), "{sql}");
        assert!(sql.contains("\"status\" IN (2, 3, 4)"), "{sql}");
    }

    #[test]
    fn requests_joining_one_evaluation_with_alike_named_derivations_keep_separate_entry_points() {
        let first = format!("/nix/store/{}-source.drv", "a".repeat(32));
        let second = format!("/nix/store/{}-source.drv", "b".repeat(32));

        let entry_point = |path: &String| {
            let found = discovered(&[(path.clone(), drv(&[]))], std::slice::from_ref(path))
                .expect("discovered");
            found[0].attr.clone()
        };

        assert_ne!(entry_point(&first), entry_point(&second));
    }

    #[test]
    fn drv_names_drop_the_hash_and_suffix() {
        assert_eq!(drv_name(&path("hello-2.12")), "hello-2.12");
    }
}

/*
 * SPDX-FileCopyrightText: 2026 Wavelens GmbH <info@wavelens.io>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use std::collections::HashSet;
use std::sync::Arc;

use anyhow::ensure;
use chrono::NaiveDateTime;
use gradient_pool::score::rules::TransferLimitRule;
use gradient_pool::score::{
    BuildEstimate, CandidateEstimate, InstanceContext, JobContext, ScoreRule, ScoredJob,
    WorkerContext, WorkerMetricsView,
};
use gradient_types::ids::{DerivationBuildId, ProjectId};
use gradient_wire::types::{BuildRequirement, BuildSpecKind};
use ractor::ActorId;
use tokio::sync::OwnedSemaphorePermit;

use crate::Scheduler;
use crate::actor::SchedulerMsg;
use crate::jobs::{PendingBuildJob, PendingJob, score_missing_store_paths};
use crate::pending_job_input_store_paths::PendingJobInputStorePath;
use crate::pending_jobs::{PendingJobSortKey, PendingJobs};

const MAX_PROJECTS: usize = 256;
const MAX_VISITED_PER_PAGE: usize = 512;
pub(crate) const MAX_BUILDS_PER_PAGE: usize = 128;
const MAX_FEATURES_PER_BUILD: usize = 128;
const MAX_REQUIREMENT_BYTES: usize = 4_096;
const MAX_RAM_FLOOR_POINTS: usize = 128;
const MAX_COLD_INPUTS_PER_BUILD: usize = 4_096;
pub(crate) const MAX_WORKERS: usize = 1_024;
pub(crate) const MAX_ASSIGNED_JOBS: usize = 4_096;

fn validate_project_scope(projects: &HashSet<ProjectId>) -> anyhow::Result<()> {
    ensure!(
        projects.len() <= MAX_PROJECTS,
        "too many projects to assess"
    );
    Ok(())
}

pub struct AdmittedBuildCapacityRequest<T> {
    payload: T,
    admission: OwnedSemaphorePermit,
}

impl<T> AdmittedBuildCapacityRequest<T> {
    pub(crate) fn capture<R>(self, capture: impl FnOnce(&T) -> R) -> R {
        let result = capture(&self.payload);
        drop(self.admission);
        result
    }
}

impl Scheduler {
    /// Capture local build capacity and the first live queue page for a caller-resolved scope.
    pub async fn build_capacity_snapshot(
        &self,
        mut projects: HashSet<ProjectId>,
    ) -> anyhow::Result<BuildCapacitySnapshot> {
        validate_project_scope(&projects)?;
        let admission = self.try_admit_build_capacity_capture()?;
        projects.shrink_to_fit();
        let instance = self.scoring.instance.load_full();
        self.call(|reply| SchedulerMsg::BuildCapacitySnapshot {
            request: AdmittedBuildCapacityRequest {
                payload: Arc::new(projects),
                admission,
            },
            instance,
            reply,
        })
        .await?
    }

    /// Continue reading the live Build queue on this scheduler. The caller must supply the
    /// current authorized project scope. A scope change or core restart requires a new capture.
    pub async fn next_build_queue_page(
        &self,
        projects: &HashSet<ProjectId>,
        cursor: BuildQueueCursor,
    ) -> anyhow::Result<BuildQueuePage> {
        validate_project_scope(projects)?;
        cursor.validate_scope(projects)?;
        let admission = self.try_admit_build_capacity_capture()?;
        self.call(|reply| SchedulerMsg::NextBuildQueuePage {
            request: AdmittedBuildCapacityRequest {
                payload: cursor,
                admission,
            },
            reply,
        })
        .await?
    }

    fn try_admit_build_capacity_capture(&self) -> anyhow::Result<OwnedSemaphorePermit> {
        Arc::clone(&self.capacity_capture)
            .try_acquire_owned()
            .map_err(|_| anyhow::anyhow!("a build capacity capture is already in progress"))
    }
}

#[derive(Debug)]
pub struct QueuedBuild {
    pub id: DerivationBuildId,
    pub project: ProjectId,
    pub ready_at: NaiveDateTime,
    pub requirement: BuildRequirement,
    pub is_fixed_output: bool,
    pub prefer_local_build: bool,
    pub estimate: BuildEstimate,
    closure_size: Option<i64>,
    substitute_outputs: Option<u32>,
    cold_inputs: Option<Arc<[PendingJobInputStorePath]>>,
}

/// An opaque position in a scheduler's live Build queue for one project scope.
#[derive(Clone)]
pub struct BuildQueueCursor {
    core: ActorId,
    projects: Arc<HashSet<ProjectId>>,
    after: PendingJobSortKey,
}

impl std::fmt::Debug for BuildQueueCursor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BuildQueueCursor").finish_non_exhaustive()
    }
}

impl BuildQueueCursor {
    fn validate_scope(&self, projects: &HashSet<ProjectId>) -> anyhow::Result<()> {
        ensure!(
            self.projects.as_ref() == projects,
            "build queue cursor scope changed"
        );
        Ok(())
    }

    pub(crate) fn capture_next(
        &self,
        pending: &PendingJobs,
        core: ActorId,
    ) -> anyhow::Result<BuildQueuePage> {
        ensure!(
            self.core == core,
            "build queue cursor belongs to a different scheduler core"
        );
        Ok(BuildQueuePage::capture(
            pending,
            core,
            &self.projects,
            Some(&self.after),
        ))
    }
}

/// Standalone ordinary builds pending on one scheduler, in native dispatch order and
/// scoped by their driving project. Each page observes the live queue independently.
#[derive(Debug)]
pub struct BuildQueuePage {
    pub captured_at: NaiveDateTime,
    pub builds: Vec<QueuedBuild>,
    /// Matching builds skipped on this page because their metadata exceeded capture limits.
    pub omitted_builds: usize,
    /// More in-scope builds remained at capture time, including potentially omitted builds.
    /// Jobs inserted or moved before it can be missed; jobs moved after it can reappear.
    pub next: Option<BuildQueueCursor>,
}

#[derive(Debug)]
pub struct LiveBuildWorker {
    pub id: String,
    pub projects: Vec<ProjectId>,
    pub architectures: Vec<String>,
    pub system_features: Vec<String>,
    pub network: bool,
    pub free_slots: u32,
    pub metrics: WorkerMetricsView,
}

#[derive(Debug)]
pub struct BuildCapacitySnapshot {
    pub queue: BuildQueuePage,
    pub workers: Vec<LiveBuildWorker>,
    pub(crate) instance: InstanceContext,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColdStorageAdmission {
    Clear,
    SlotPenalty,
    BacklogVeto,
    Unavailable,
}

impl BuildCapacitySnapshot {
    /// Check the transfer rule for a queued build on a prospective worker with an empty store.
    /// Uses transfer conditions at the initial capture and the prospective worker's RAM ceiling.
    /// This is not a placement or fit check.
    pub fn cold_storage_admission(
        &self,
        build: &QueuedBuild,
        worker: WorkerMetricsView,
    ) -> ColdStorageAdmission {
        let Some(inputs) = &build.cold_inputs else {
            return ColdStorageAdmission::Unavailable;
        };
        let missing = score_missing_store_paths(None, inputs, &[]);
        let scored = ScoredJob::new_build(
            "",
            build.project,
            &build.requirement.architecture,
            build.prefer_local_build,
            build.is_fixed_output,
            None,
            build.closure_size,
            &build.estimate,
        );
        let job = JobContext {
            job: &scored,
            ready_at: build.ready_at,
            now: self.queue.captured_at,
            missing_count: missing.missing_count,
            missing_nar_size: missing.missing_nar_size,
            substitute_outputs: build.substitute_outputs,
            ..JobContext::default()
        };
        let worker = WorkerContext {
            metrics: Some(worker),
            ..WorkerContext::default()
        };
        let rule = TransferLimitRule::default();
        let estimate = CandidateEstimate::new(&job, &worker, &self.instance);
        if rule.veto(&job, &worker, &self.instance, &estimate) {
            ColdStorageAdmission::BacklogVeto
        } else if rule.score(&job, &worker, &self.instance) < 0.0 {
            ColdStorageAdmission::SlotPenalty
        } else {
            ColdStorageAdmission::Clear
        }
    }
}

impl LiveBuildWorker {
    pub(crate) fn capture(
        id: &str,
        worker: &gradient_pool::WorkerShared,
        projects: Vec<ProjectId>,
        free_slots: u32,
        metrics: WorkerMetricsView,
    ) -> anyhow::Result<Self> {
        ensure!(
            worker.architectures.len() <= MAX_FEATURES_PER_BUILD
                && worker.system_features.len() <= MAX_FEATURES_PER_BUILD,
            "worker has too many architectures or features to assess"
        );
        let bytes = worker
            .architectures
            .iter()
            .chain(&worker.system_features)
            .map(String::len)
            .fold(id.len(), usize::saturating_add);
        ensure!(
            bytes <= MAX_REQUIREMENT_BYTES,
            "worker capabilities are too large to assess"
        );
        Ok(Self {
            id: id.to_owned(),
            projects,
            architectures: worker.architectures.clone(),
            system_features: worker.system_features.clone(),
            network: worker.capabilities.network,
            free_slots,
            metrics,
        })
    }
}

impl BuildQueuePage {
    pub(crate) fn first(
        pending: &PendingJobs,
        core: ActorId,
        projects: &Arc<HashSet<ProjectId>>,
    ) -> Self {
        Self::capture(pending, core, projects, None)
    }

    fn capture(
        pending: &PendingJobs,
        core: ActorId,
        projects: &Arc<HashSet<ProjectId>>,
        after: Option<&PendingJobSortKey>,
    ) -> Self {
        let mut page = Self {
            captured_at: gradient_types::now(),
            builds: Vec::new(),
            omitted_builds: 0,
            next: None,
        };
        let mut keys = pending.project_build_keys_after(projects.iter(), after);
        let mut last = None;
        for key in keys.by_ref().take(MAX_VISITED_PER_PAGE) {
            last = Some(key);
            if let Some(job @ PendingJob::Build(build)) = pending.get(key.job_id())
                && build.job.build.kind == BuildSpecKind::Build
                && projects.contains(&build.project_id)
            {
                match QueuedBuild::capture(build, job.substitute_outputs()) {
                    Some(build) => {
                        page.builds.push(build);
                        if page.builds.len() == MAX_BUILDS_PER_PAGE {
                            break;
                        }
                    }
                    None => page.omitted_builds += 1,
                }
            }
        }
        if let Some(last) = last.filter(|_| keys.next().is_some()) {
            page.next = Some(BuildQueueCursor {
                core,
                projects: Arc::clone(projects),
                after: last.clone(),
            });
        }
        page
    }
}

impl QueuedBuild {
    fn capture(build: &PendingBuildJob, substitute_outputs: Option<u32>) -> Option<Self> {
        let requirement = &build.job.requirement;
        if requirement.required_features.len() > MAX_FEATURES_PER_BUILD {
            return None;
        }
        let requirement_bytes = requirement
            .required_features
            .iter()
            .map(String::len)
            .fold(requirement.architecture.len(), usize::saturating_add);
        let estimate = &build.estimate;
        if requirement_bytes > MAX_REQUIREMENT_BYTES
            || estimate.ram_floor.len() > MAX_RAM_FLOOR_POINTS
        {
            return None;
        }

        let inputs = &build.shared_direct_input_store_paths_with_probe_words_and_nar_sizes;
        Some(Self {
            id: build.derivation_build,
            project: build.project_id,
            ready_at: build.ready_at,
            requirement: requirement.clone(),
            is_fixed_output: build.job.build.is_fixed_output,
            prefer_local_build: build.prefer_local_build,
            closure_size: build.closure_size,
            substitute_outputs,
            cold_inputs: (inputs.len() <= MAX_COLD_INPUTS_PER_BUILD).then(|| Arc::clone(inputs)),
            estimate: BuildEstimate {
                ram: estimate.ram,
                build_time: estimate.build_time,
                build_time_prior: estimate.build_time_prior,
                output_nar_bytes: estimate.output_nar_bytes,
                output_nar_bytes_known: estimate.output_nar_bytes_known,
                own_upload_time: estimate.own_upload_time,
                own_samples: estimate.own_samples,
                ram_floor: estimate.ram_floor.clone(),
                max_cores: estimate.max_cores,
                similar_builds: Vec::new(),
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jobs::build_job_key;
    use crate::test_jobs::build_job;
    use gradient_types::ids::EvaluationId;

    const CORE: ActorId = ActorId::Local(0);

    fn add_build(
        pending: &mut PendingJobs,
        project: ProjectId,
        adjust: impl FnOnce(&mut PendingBuildJob),
    ) -> DerivationBuildId {
        let id = DerivationBuildId::now_v7();
        let mut build = build_job(EvaluationId::now_v7(), project, id);
        adjust(&mut build);
        pending.insert(build_job_key(id), PendingJob::Build(build));
        id
    }

    #[test]
    fn pages_preserve_dispatch_order() {
        let mut pending = PendingJobs::default();
        let project = ProjectId::now_v7();
        let second_project = ProjectId::now_v7();
        let outside = ProjectId::now_v7();
        let now = gradient_types::now();
        let mut ordinary: Vec<_> = (0..MAX_BUILDS_PER_PAGE)
            .map(|i| {
                let project = if i % 2 == 0 { project } else { second_project };
                add_build(&mut pending, project, |build| {
                    build.ready_at = now - chrono::Duration::seconds((i / 2).try_into().unwrap());
                })
            })
            .collect();
        ordinary.sort_by_key(|&id| {
            let key = build_job_key(id);
            (pending.get(&key).unwrap().ready_at(), key)
        });
        let priority = add_build(&mut pending, project, |build| {
            build.ready_at = now;
            build.prioritized = true;
        });
        add_build(&mut pending, outside, |build| {
            build.ready_at = now + chrono::Duration::seconds(1);
        });

        let scope = Arc::new(HashSet::from([project, second_project]));
        let page = BuildQueuePage::first(&pending, CORE, &scope);
        assert_eq!(page.builds.len(), MAX_BUILDS_PER_PAGE);
        let rest = page.next.unwrap().capture_next(&pending, CORE).unwrap();
        assert!(rest.next.is_none());
        let observed = page
            .builds
            .into_iter()
            .chain(rest.builds)
            .map(|build| build.id);
        assert!(observed.eq(std::iter::once(priority).chain(ordinary)));
    }

    #[test]
    fn unrelated_builds_and_transfer_jobs_do_not_affect_scoped_paging() {
        let mut pending = PendingJobs::default();
        let project = ProjectId::now_v7();
        let other = ProjectId::now_v7();
        let visible = add_build(&mut pending, project, |_| {});
        let scope = Arc::new(HashSet::from([project]));
        let first = BuildQueuePage::first(&pending, CORE, &scope);
        assert!(first.builds.iter().map(|build| build.id).eq([visible]));
        assert!(first.next.is_none());

        for i in 0..3 * MAX_VISITED_PER_PAGE {
            let (project, kind) = match i % 3 {
                0 => (other, BuildSpecKind::Build),
                1 => (project, BuildSpecKind::Substitute),
                _ => (project, BuildSpecKind::Download),
            };
            add_build(&mut pending, project, |build| {
                build.prioritized = true;
                build.job.build.kind = kind;
            });
        }
        let after = BuildQueuePage::first(&pending, CORE, &scope);
        assert!(after.builds.iter().map(|build| build.id).eq([visible]));
        assert_eq!(after.omitted_builds, 0);
        assert!(after.next.is_none());
        pending.remove(&build_job_key(visible)).unwrap();
        let exhausted = BuildQueuePage::first(&pending, CORE, &scope);
        assert!(exhausted.builds.is_empty());
        assert_eq!(exhausted.omitted_builds, 0);
        assert!(exhausted.next.is_none());

        let empty = BuildQueuePage::first(&pending, CORE, &Arc::default());
        assert!(empty.builds.is_empty());
        assert!(empty.next.is_none());
    }

    #[test]
    fn live_resume_uses_the_stored_position_after_deletion_and_reordering() {
        let mut pending = PendingJobs::default();
        let project = ProjectId::now_v7();
        let now = gradient_types::now();
        let mut add_at = |seconds| {
            add_build(&mut pending, project, |build| {
                build.ready_at = now + chrono::Duration::seconds(seconds);
            })
        };
        let moves_later = add_at(-1);
        for _ in 2..MAX_BUILDS_PER_PAGE {
            add_at(-1);
        }
        let boundary = add_at(0);
        let moves_earlier = add_at(1);
        let stays_later = add_at(2);
        let scope = Arc::new(HashSet::from([project]));
        let first = BuildQueuePage::first(&pending, CORE, &scope);
        assert_eq!(first.builds.last().unwrap().id, boundary);

        pending.remove(&build_job_key(boundary)).unwrap();
        for (id, seconds) in [(moves_later, 3), (moves_earlier, -2)] {
            pending.update_pending_job_by_id_and_resort_if_sort_key_changed(
                &build_job_key(id),
                |job| {
                    let PendingJob::Build(build) = job else {
                        unreachable!()
                    };
                    build.ready_at = now + chrono::Duration::seconds(seconds);
                },
            );
        }
        let next = first.next.unwrap().capture_next(&pending, CORE).unwrap();
        assert!(
            next.builds
                .iter()
                .map(|build| build.id)
                .eq([stays_later, moves_later])
        );
        assert!(next.next.is_none());
    }

    #[test]
    fn project_and_job_kind_changes_update_index_membership_without_reordering() {
        let mut pending = PendingJobs::default();
        let project = ProjectId::now_v7();
        let other = ProjectId::now_v7();
        let scope = Arc::new(HashSet::from([project]));
        let other_scope = Arc::new(HashSet::from([other]));
        let id = add_build(&mut pending, project, |_| {});
        let key = build_job_key(id);

        pending.update_all_pending_jobs_and_resort_jobs_with_changed_sort_key(|job| {
            let PendingJob::Build(build) = job else {
                unreachable!()
            };
            build.project_id = other;
        });
        assert!(
            pending
                .project_build_keys_after(scope.iter(), None)
                .next()
                .is_none()
        );
        let moved = BuildQueuePage::first(&pending, CORE, &other_scope);
        assert!(moved.builds.iter().map(|build| build.id).eq([id]));

        let PendingJob::Build(mut replacement) = pending.get(&key).unwrap().clone() else {
            unreachable!()
        };
        replacement.job.build.kind = BuildSpecKind::Download;
        pending.insert(key.clone(), PendingJob::Build(replacement));
        assert!(
            pending
                .project_build_keys_after(other_scope.iter(), None)
                .next()
                .is_none()
        );
        assert!(
            pending
                .iter_pending_jobs_for_kind_in_dispatch_order(&gradient_wire::types::JobKind::Build)
                .map(|(job_id, _)| job_id)
                .eq([&key])
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn continuation_requires_the_current_scope_core_and_capture_admission() {
        use crate::{actor::SchedulerMsg, cases::SchedulerCase};
        use gradient_fixtures::shape::shape;

        let evaluation = EvaluationId::now_v7();
        let case = SchedulerCase::start(shape().evaluation(evaluation)).await;
        let project = case.db.project_of(evaluation).await;
        let scope = HashSet::from([project]);
        for _ in 0..=MAX_BUILDS_PER_PAGE {
            let id = DerivationBuildId::now_v7();
            case.scheduler
                .call(|reply| SchedulerMsg::Enqueue {
                    job_id: build_job_key(id),
                    job: PendingJob::Build(build_job(evaluation, project, id)),
                    reply,
                })
                .await
                .unwrap();
        }
        let first = case
            .scheduler
            .build_capacity_snapshot(scope.clone())
            .await
            .unwrap();
        let cursor = first.queue.next.unwrap();
        let changed = case
            .scheduler
            .next_build_queue_page(&HashSet::new(), cursor.clone())
            .await;
        assert_eq!(
            changed.unwrap_err().to_string(),
            "build queue cursor scope changed"
        );

        let admission = case.scheduler.try_admit_build_capacity_capture().unwrap();
        let busy = case
            .scheduler
            .next_build_queue_page(&scope, cursor.clone())
            .await;
        assert_eq!(
            busy.unwrap_err().to_string(),
            "a build capacity capture is already in progress"
        );
        drop(admission);

        let last = case
            .scheduler
            .next_build_queue_page(&scope, cursor.clone())
            .await
            .unwrap();
        assert_eq!(last.builds.len(), 1);
        assert_eq!(last.builds[0].project, project);
        assert!(
            !first
                .queue
                .builds
                .iter()
                .any(|build| build.id == last.builds[0].id)
        );
        assert!(last.next.is_none());

        case.respawn_core().await;
        let stale = case.scheduler.next_build_queue_page(&scope, cursor).await;
        assert_eq!(
            stale.unwrap_err().to_string(),
            "build queue cursor belongs to a different scheduler core"
        );
        case.stop_actors_and_delete_test_database_without_final_checks()
            .await;
    }

    #[test]
    fn oversized_build_metadata_is_reported_without_blocking_later_builds() {
        let project = ProjectId::now_v7();
        let scope = Arc::new(HashSet::from([project]));
        let oversized: [fn(&mut PendingBuildJob); 3] = [
            |build| {
                build.job.requirement.required_features =
                    vec![String::new(); MAX_FEATURES_PER_BUILD + 1]
            },
            |build| {
                build.job.requirement.required_features = vec!["a".repeat(MAX_REQUIREMENT_BYTES)];
            },
            |build| build.estimate.ram_floor = vec![(1, 100); MAX_RAM_FLOOR_POINTS + 1],
        ];
        let mut pending = PendingJobs::default();
        let now = gradient_types::now();
        for i in 0..MAX_VISITED_PER_PAGE {
            add_build(&mut pending, project, |build| {
                build.ready_at = now;
                oversized[i % oversized.len()](build);
            });
        }
        let visible = add_build(&mut pending, project, |build| {
            build.ready_at = now + chrono::Duration::seconds(2);
        });
        let first = BuildQueuePage::first(&pending, CORE, &scope);
        assert_eq!(first.omitted_builds, MAX_VISITED_PER_PAGE);
        assert!(first.builds.is_empty());
        let next = first.next.unwrap().capture_next(&pending, CORE).unwrap();
        assert_eq!(next.omitted_builds, 0);
        assert!(next.builds.iter().map(|build| build.id).eq([visible]));
        assert!(next.next.is_none());
    }

    #[test]
    fn cold_storage_distinguishes_soft_slot_pressure_and_unavailable_inputs() {
        let project = ProjectId::now_v7();
        let mut pending = PendingJobs::default();
        let large_upload = add_build(&mut pending, project, |build| {
            build.estimate.output_nar_bytes = Some(10_000_000);
        });
        add_build(&mut pending, project, |build| {
            build.shared_direct_input_store_paths_with_probe_words_and_nar_sizes = vec![
                PendingJobInputStorePath {
                    store_path_bloom_filter_probe_words: None,
                    nar_size: 0,
                };
                MAX_COLD_INPUTS_PER_BUILD + 1
            ]
            .into();
        });
        let snapshot = BuildCapacitySnapshot {
            queue: BuildQueuePage::first(&pending, CORE, &Arc::new(HashSet::from([project]))),
            workers: Vec::new(),
            instance: InstanceContext {
                uploads_in_flight: 1,
                upload_slots: 1,
                ..InstanceContext::default()
            },
        };
        assert_eq!(snapshot.queue.builds.len(), 2);
        for build in &snapshot.queue.builds {
            assert_eq!(
                snapshot.cold_storage_admission(build, WorkerMetricsView::default()),
                if build.id == large_upload {
                    ColdStorageAdmission::SlotPenalty
                } else {
                    ColdStorageAdmission::Unavailable
                }
            );
        }
    }
}

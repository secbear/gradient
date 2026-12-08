/*
 * SPDX-FileCopyrightText: 2026 Wavelens GmbH <info@wavelens.io>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use std::cmp::Reverse;
use std::collections::{BTreeSet, BinaryHeap, HashMap, hash_map::Entry};
use std::ops::Bound::{Excluded, Unbounded};

use gradient_types::ids::ProjectId;
use gradient_wire::types::{BuildSpecKind, JobKind};

use crate::jobs::PendingJob;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct PendingJobSortKey(bool, chrono::NaiveDateTime, String);

impl PendingJobSortKey {
    pub(crate) fn job_id(&self) -> &str {
        &self.2
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct IndexPosition {
    kind: usize,
    build_project: Option<ProjectId>,
    not_prioritized: bool,
    ready_at: chrono::NaiveDateTime,
}

impl IndexPosition {
    fn of(job: &PendingJob) -> Self {
        let build_project = match job {
            PendingJob::Build(build) if build.job.build.kind == BuildSpecKind::Build => {
                Some(build.project_id)
            }
            _ => None,
        };
        Self {
            kind: job_kind_to_array_index(&job.job_kind()),
            build_project,
            not_prioritized: !job.prioritized(),
            ready_at: job.ready_at(),
        }
    }

    fn key(self, job_id: &str) -> PendingJobSortKey {
        PendingJobSortKey(self.not_prioritized, self.ready_at, job_id.to_owned())
    }
}

#[derive(Debug, Default)]
struct PendingJobIndexes {
    by_kind: [BTreeSet<PendingJobSortKey>; 3],
    builds_by_project: HashMap<ProjectId, BTreeSet<PendingJobSortKey>>,
}

impl PendingJobIndexes {
    fn insert(&mut self, job_id: &str, position: IndexPosition) {
        let key = position.key(job_id);
        if let Some(project) = position.build_project {
            self.builds_by_project
                .entry(project)
                .or_default()
                .insert(key.clone());
        }
        self.by_kind[position.kind].insert(key);
    }

    fn remove(&mut self, job_id: &str, position: IndexPosition) {
        let key = position.key(job_id);
        self.by_kind[position.kind].remove(&key);
        if let Some(project) = position.build_project
            && let Entry::Occupied(mut entry) = self.builds_by_project.entry(project)
        {
            entry.get_mut().remove(&key);
            if entry.get().is_empty() {
                entry.remove();
            }
        }
    }

    fn update(&mut self, job_id: &str, job: &mut PendingJob, update: impl FnOnce(&mut PendingJob)) {
        let before = IndexPosition::of(job);
        update(job);
        let after = IndexPosition::of(job);
        if before != after {
            self.remove(job_id, before);
            self.insert(job_id, after);
        }
    }
}

fn job_kind_to_array_index(kind: &JobKind) -> usize {
    match kind {
        JobKind::Flake => 0,
        JobKind::Build => 1,
        JobKind::Exec => 2,
    }
}

#[derive(Debug, Default)]
pub struct PendingJobs {
    jobs_by_id: HashMap<String, PendingJob>,
    indexes: PendingJobIndexes,
}

impl PendingJobs {
    pub fn insert(&mut self, job_id: String, job: PendingJob) {
        self.remove(&job_id);
        self.indexes.insert(&job_id, IndexPosition::of(&job));
        self.jobs_by_id.insert(job_id, job);
    }

    pub fn remove(&mut self, job_id: &str) -> Option<PendingJob> {
        let job = self.jobs_by_id.remove(job_id)?;
        self.indexes.remove(job_id, IndexPosition::of(&job));
        Some(job)
    }

    pub fn get(&self, job_id: &str) -> Option<&PendingJob> {
        self.jobs_by_id.get(job_id)
    }

    pub fn contains_key(&self, job_id: &str) -> bool {
        self.jobs_by_id.contains_key(job_id)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&String, &PendingJob)> {
        self.jobs_by_id.iter()
    }

    pub fn values(&self) -> impl Iterator<Item = &PendingJob> {
        self.jobs_by_id.values()
    }

    #[cfg(test)]
    pub fn keys(&self) -> impl Iterator<Item = &String> {
        self.jobs_by_id.keys()
    }

    pub fn len(&self) -> usize {
        self.jobs_by_id.len()
    }

    pub fn is_empty(&self) -> bool {
        self.jobs_by_id.is_empty()
    }

    pub fn iter_pending_jobs_for_kind_in_dispatch_order(
        &self,
        kind: &JobKind,
    ) -> impl Iterator<Item = (&String, &PendingJob)> {
        self.indexes.by_kind[job_kind_to_array_index(kind)]
            .iter()
            .filter_map(|PendingJobSortKey(_, _, job_id)| self.jobs_by_id.get_key_value(job_id))
    }

    pub(crate) fn project_build_keys_after<'a>(
        &'a self,
        projects: impl Iterator<Item = &'a ProjectId>,
        after: Option<&'a PendingJobSortKey>,
    ) -> impl Iterator<Item = &'a PendingJobSortKey> {
        let mut ranges: Vec<_> = projects
            .filter_map(|project| self.indexes.builds_by_project.get(project))
            .map(|keys| keys.range((after.map_or(Unbounded, Excluded), Unbounded)))
            .collect();
        let mut heads = BinaryHeap::from(
            ranges
                .iter_mut()
                .enumerate()
                .filter_map(|(index, range)| range.next().map(|key| Reverse((key, index))))
                .collect::<Vec<_>>(),
        );
        std::iter::from_fn(move || {
            let Reverse((key, index)) = heads.pop()?;
            if let Some(next) = ranges[index].next() {
                heads.push(Reverse((next, index)));
            }
            Some(key)
        })
    }

    pub fn update_all_pending_jobs_and_resort_jobs_with_changed_sort_key(
        &mut self,
        mut update: impl FnMut(&mut PendingJob),
    ) {
        for (job_id, job) in &mut self.jobs_by_id {
            self.indexes.update(job_id, job, &mut update);
        }
    }

    pub fn update_pending_job_by_id_and_resort_if_sort_key_changed(
        &mut self,
        job_id: &str,
        update: impl FnOnce(&mut PendingJob),
    ) {
        let Some(job) = self.jobs_by_id.get_mut(job_id) else {
            return;
        };
        self.indexes.update(job_id, job, update);
    }
}

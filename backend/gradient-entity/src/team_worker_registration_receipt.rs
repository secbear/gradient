/*
 * SPDX-FileCopyrightText: 2026 Wavelens GmbH <info@wavelens.io>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use chrono::NaiveDateTime;
use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::ids::{ApiId, TeamId, TeamWorkerId, UserId};

#[derive(Clone, Debug, Default, PartialEq, DeriveEntityModel, Deserialize, Serialize)]
#[sea_orm(table_name = "team_worker_registration_receipt")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub team: TeamId,
    // Historical identities have no foreign keys, so deletion cannot erase the request scope.
    #[sea_orm(primary_key, auto_increment = false)]
    pub api_key: ApiId,
    #[sea_orm(primary_key, auto_increment = false)]
    pub request_id: Uuid,
    pub created_by: UserId,
    pub worker: Option<TeamWorkerId>,
    pub worker_id: String,
    pub request_fingerprint: String,
    /// SHA-256 of the original worker verifier, never the verifier itself.
    pub credential_fingerprint: String,
    pub created_at: NaiveDateTime,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {
    #[sea_orm(
        belongs_to = "super::team::Entity",
        from = "Column::Team",
        to = "super::team::Column::Id",
        on_delete = "Cascade",
        on_update = "Cascade"
    )]
    Team,
    #[sea_orm(
        belongs_to = "super::team_worker::Entity",
        from = "Column::Worker",
        to = "super::team_worker::Column::Id",
        on_delete = "SetNull",
        on_update = "Cascade"
    )]
    Worker,
}

impl Related<super::team_worker::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::Worker.def()
    }
}

impl ActiveModelBehavior for ActiveModel {}

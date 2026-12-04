/*
 * SPDX-FileCopyrightText: 2026 Wavelens GmbH <info@wavelens.io>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use super::helpers::{EntityLookup, ErrorCollector};
use crate::config::StateApiKey;
use gradient_types::permissions::{CachePermission, Permission};
use std::collections::HashSet;

pub(super) fn validate(lookup: &EntityLookup, errors: &mut ErrorCollector) {
    let mut names = HashSet::new();
    for (label, api_key) in &lookup.config.api_keys {
        if !names.insert(&api_key.name) {
            errors.push(
                format!("api_keys.{label}.name"),
                format!("Duplicate API key name '{}'", api_key.name),
            );
        }
        if !lookup.user_exists(&api_key.owned_by) {
            errors.push(
                format!("api_keys.{}.owned_by", api_key.name),
                format!("User '{}' does not exist", api_key.owned_by),
            );
        }
        if api_key.permissions.is_empty() && api_key.cache_permissions.is_empty() {
            errors.push(
                format!("api_keys.{}.permissions", api_key.name),
                "Declare at least one entry in `permissions` or `cache_permissions`.",
            );
        }
        validate_api_key_cache_permissions(api_key, errors);
        if api_key.team.is_some() && api_key.project.is_some() {
            errors.push(
                format!("api_keys.{}.team", api_key.name),
                "A key cannot be pinned to both a team and a project.",
            );
        }
        if let Some(team) = &api_key.team
            && !lookup.team_exists(team)
        {
            errors.push(
                format!("api_keys.{}.team", api_key.name),
                format!("Team '{}' does not exist", team),
            );
        }
        for wire in &api_key.permissions {
            match Permission::from_wire_name(wire) {
                None => errors.push(
                    format!("api_keys.{}.permissions", api_key.name),
                    format!("Unknown permission '{}'", wire),
                ),
                Some(permission)
                    if permission.is_server_wide()
                        && (api_key.project.is_some() || api_key.team.is_some()) => {
                    errors.push(
                        format!("api_keys.{}.permissions", api_key.name),
                        format!(
                            "Permission '{}' can apply to the whole server. Remove the resource pin or the permission.",
                            wire
                        ),
                    )
                }
                Some(
                    Permission::ReadSuperuser
                    | Permission::WriteSuperuser,
                ) if lookup.user_exists(&api_key.owned_by)
                    && !lookup.user_is_superuser(&api_key.owned_by) =>
                {
                    errors.push(
                        format!("api_keys.{}.permissions", api_key.name),
                        format!(
                            "Permission '{}' can apply only to an owner with superuser rights. Make user '{}' a superuser or remove this permission.",
                            wire, api_key.owned_by
                        ),
                    )
                }
                Some(_) => {}
            }
        }
        if let Some(project) = &api_key.project
            && !lookup.project_exists(project)
        {
            errors.push(
                format!("api_keys.{}.project", api_key.name),
                format!("Project '{}' does not exist", project),
            );
        }
    }
}

fn validate_api_key_cache_permissions(api_key: &StateApiKey, errors: &mut ErrorCollector) {
    let field = format!("api_keys.{}.cache_permissions", api_key.name);
    for wire in &api_key.cache_permissions {
        if CachePermission::from_wire_name(wire).is_none() {
            errors.push(
                field.clone(),
                format!("Unknown cache permission '{}'", wire),
            );
        }
    }
    if api_key.project.is_some() && !api_key.cache_permissions.is_empty() {
        errors.push(
            field,
            "A key that has a project set can't have cache permissions. Clear the project field or remove the cache permissions.",
        );
    }
    if api_key.team.is_some() && !api_key.cache_permissions.is_empty() {
        errors.push(
            format!("api_keys.{}.cache_permissions", api_key.name),
            "A key pinned to a team cannot have cache permissions.",
        );
    }
}

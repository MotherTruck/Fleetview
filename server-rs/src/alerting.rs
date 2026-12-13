//! Alerting: outbound notification channels (webhooks) + the rules that
//! decide when to use them. Two triggering mechanisms:
//!
//!   - Level-triggered conditions (device_offline, resource_threshold,
//!     vulnerability_found) are evaluated on a timer by evaluate_loop,
//!     which notifies once when a (rule, device) pair starts matching and
//!     once when it stops (tracked via alert_firings), rather than every
//!     tick while the condition persists.
//!   - job_failed is a one-time event, fired directly from
//!     devices::complete_job the moment a job's status becomes "failed"
//!     (see notify_job_failed) -- there's no "still failed" state to
//!     track or resolve.
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{get, post, put};
use axum::{Json, Router};
use chrono::Utc;
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::{PgPool, Row};
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;

use crate::auth::{Admin, Viewer};
use crate::error::ApiError;
use crate::models::Device;
use crate::AppState;

const EVALUATE_INTERVAL_SECONDS: u64 = 60;

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route(
            "/api/v1/admin/notification-channels",
            get(list_channels).post(create_channel),
        )
        .route("/api/v1/admin/notification-channels/:id", put(update_channel).delete(delete_channel))
        .route("/api/v1/admin/notification-channels/:id/test", post(test_channel))
        .route("/api/v1/admin/alert-rules", get(list_rules).post(create_rule))
        .route("/api/v1/admin/alert-rules/:id", put(update_rule).delete(delete_rule))
        .route("/api/v1/admin/alert-firings", get(list_firings))
}

/// Level-triggered alerts that are firing right now (one row per rule and
/// device), for the dashboard's "Active alerts" panel. Viewer-readable:
/// it exposes rule names and devices, nothing about channels or scripts.
async fn list_firings(State(state): State<Arc<AppState>>, _viewer: Viewer) -> Result<Json<Vec<Value>>, ApiError> {
    let rows = sqlx::query(
        "SELECT f.rule_id, r.name, r.kind, r.metric, r.threshold_value, f.device_id, f.first_fired_at \
         FROM alert_firings f JOIN alert_rules r ON r.id = f.rule_id \
         WHERE r.enabled = true ORDER BY f.first_fired_at DESC",
    )
    .fetch_all(&state.db)
    .await?;
    Ok(Json(
        rows.iter()
            .map(|row| {
                json!({
                    "rule_id": row.get::<String, _>("rule_id"),
                    "rule_name": row.get::<String, _>("name"),
                    "kind": row.get::<String, _>("kind"),
                    "metric": row.get::<Option<String>, _>("metric"),
                    "threshold_value": row.get::<Option<f64>, _>("threshold_value"),
                    "device_id": row.get::<String, _>("device_id"),
                    "first_fired_at": row.get::<chrono::DateTime<Utc>, _>("first_fired_at"),
                })
            })
            .collect(),
    ))
}

// -- notification channels --

#[derive(Deserialize)]
struct ChannelPayload {
    name: String,
    url: String,
    #[serde(default = "default_format")]
    format: String,
    #[serde(default = "default_true")]
    enabled: bool,
}

fn default_format() -> String {
    "generic".to_string()
}
fn default_true() -> bool {
    true
}

fn validate_channel(name: &str, url: &str, format: &str) -> Result<(), ApiError> {
    if name.trim().is_empty() || name.len() > 255 {
        return Err(ApiError::bad_request("A channel name is required"));
    }
    if !url.starts_with("http://") && !url.starts_with("https://") {
        return Err(ApiError::bad_request("Webhook URL must be http(s)"));
    }
    if !matches!(format, "generic" | "slack") {
        return Err(ApiError::bad_request("format must be \"generic\" or \"slack\""));
    }
    Ok(())
}

async fn list_channels(State(state): State<Arc<AppState>>, _admin: Admin) -> Result<Json<Vec<Value>>, ApiError> {
    let rows = sqlx::query("SELECT id, name, url, format, enabled, created_at FROM notification_channels ORDER BY created_at DESC")
        .fetch_all(&state.db)
        .await?;
    Ok(Json(rows.iter().map(channel_view).collect()))
}

fn channel_view(row: &sqlx::postgres::PgRow) -> Value {
    json!({
        "id": row.get::<String, _>("id"),
        "name": row.get::<String, _>("name"),
        "url": row.get::<String, _>("url"),
        "format": row.get::<String, _>("format"),
        "enabled": row.get::<bool, _>("enabled"),
        "created_at": row.get::<chrono::DateTime<Utc>, _>("created_at"),
    })
}

async fn create_channel(
    State(state): State<Arc<AppState>>,
    _admin: Admin,
    Json(payload): Json<ChannelPayload>,
) -> Result<impl IntoResponse, ApiError> {
    validate_channel(&payload.name, &payload.url, &payload.format)?;
    let id = Uuid::new_v4().to_string();
    sqlx::query("INSERT INTO notification_channels (id, name, url, format, enabled) VALUES ($1, $2, $3, $4, $5)")
        .bind(&id)
        .bind(payload.name.trim())
        .bind(&payload.url)
        .bind(&payload.format)
        .bind(payload.enabled)
        .execute(&state.db)
        .await?;
    let row = sqlx::query("SELECT id, name, url, format, enabled, created_at FROM notification_channels WHERE id = $1")
        .bind(&id)
        .fetch_one(&state.db)
        .await?;
    Ok((StatusCode::CREATED, Json(channel_view(&row))))
}

async fn update_channel(
    State(state): State<Arc<AppState>>,
    _admin: Admin,
    Path(id): Path<String>,
    Json(payload): Json<ChannelPayload>,
) -> Result<Json<Value>, ApiError> {
    validate_channel(&payload.name, &payload.url, &payload.format)?;
    let result = sqlx::query("UPDATE notification_channels SET name=$1, url=$2, format=$3, enabled=$4 WHERE id=$5")
        .bind(payload.name.trim())
        .bind(&payload.url)
        .bind(&payload.format)
        .bind(payload.enabled)
        .bind(&id)
        .execute(&state.db)
        .await?;
    if result.rows_affected() == 0 {
        return Err(ApiError::not_found("Notification channel not found"));
    }
    let row = sqlx::query("SELECT id, name, url, format, enabled, created_at FROM notification_channels WHERE id = $1")
        .bind(&id)
        .fetch_one(&state.db)
        .await?;
    Ok(Json(channel_view(&row)))
}

async fn delete_channel(State(state): State<Arc<AppState>>, _admin: Admin, Path(id): Path<String>) -> Result<StatusCode, ApiError> {
    sqlx::query("DELETE FROM notification_channels WHERE id = $1").bind(&id).execute(&state.db).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn test_channel(State(state): State<Arc<AppState>>, _admin: Admin, Path(id): Path<String>) -> Result<Json<Value>, ApiError> {
    let row = sqlx::query("SELECT url, format FROM notification_channels WHERE id = $1")
        .bind(&id)
        .fetch_optional(&state.db)
        .await?;
    let Some(row) = row else { return Err(ApiError::not_found("Notification channel not found")) };
    let url: String = row.get("url");
    let format: String = row.get("format");
    match send_notification(&url, &format, "FleetView test notification", "This is a test notification from FleetView's Admin \u{2192} Alerting page.").await {
        Ok(()) => Ok(Json(json!({ "status": "sent" }))),
        Err(error) => Err(ApiError::new(StatusCode::BAD_GATEWAY, format!("Could not deliver test notification: {error}"))),
    }
}

async fn send_notification(url: &str, format: &str, title: &str, message: &str) -> Result<(), String> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .build()
        .map_err(|error| error.to_string())?;
    let body = if format == "slack" {
        json!({ "text": format!("*{title}*\n{message}") })
    } else {
        json!({ "title": title, "message": message, "source": "fleetview" })
    };
    let response = client.post(url).json(&body).send().await.map_err(|error| error.to_string())?;
    if !response.status().is_success() {
        return Err(format!("HTTP {}", response.status()));
    }
    Ok(())
}

async fn notify_all_channels(db: &PgPool, title: &str, message: &str) {
    let channels = sqlx::query("SELECT url, format FROM notification_channels WHERE enabled = true")
        .fetch_all(db)
        .await;
    let Ok(channels) = channels else { return };
    for row in channels {
        let url: String = row.get("url");
        let format: String = row.get("format");
        if let Err(error) = send_notification(&url, &format, title, message).await {
            tracing::warn!("notification delivery to {url} failed: {error}");
        }
    }
}

// -- alert rules --

#[derive(Deserialize)]
struct RulePayload {
    name: String,
    kind: String,
    #[serde(default)]
    metric: Option<String>,
    #[serde(default)]
    threshold_value: Option<f64>,
    #[serde(default)]
    tag_filter: Option<String>,
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default)]
    action_script_id: Option<String>,
}

const VALID_KINDS: &[&str] = &[
    "device_offline",
    "resource_threshold",
    "vulnerability_found",
    "security_updates",
    "cert_expiring",
    "container_down",
    "job_failed",
    "job_succeeded",
];

/// Event-driven kinds: notified from job completion, never evaluated by
/// the level-triggered loop (they have nothing to "resolve").
const EVENT_KINDS: &[&str] = &["job_failed", "job_succeeded"];

/// Job types a job_failed / job_succeeded rule can be narrowed to. Kept as
/// an allowlist so a typo can't create a rule that silently never fires.
const ALERTABLE_JOB_TYPES: &[&str] = &[
    "INSTALL_UPDATES",
    "INSTALL_APPROVED_UPDATES",
    "INSTALL_PACKAGE",
    "INSTALL_CUSTOM_PACKAGE",
    "UNINSTALL_PACKAGE",
    "RUN_COMMAND",
    "SCAN_DEVICE",
    "SCAN_VULNERABILITIES",
    "UPGRADE_AGENT",
    "UPDATE_CONTAINER",
    "DOCKER_CONTAINER_ACTION",
    "DOCKER_COMPOSE_UP",
    "DOCKER_VOLUME_REMOVE",
    "DOCKER_VOLUME_PRUNE",
    "DOCKER_NETWORK_REMOVE",
    "DOCKER_NETWORK_PRUNE",
    "NETWORK_DIAGNOSTIC",
    "WAKE_ON_LAN",
    "MIGRATE_SERVER",
];

fn validate_rule(payload: &RulePayload) -> Result<(), ApiError> {
    if payload.name.trim().is_empty() || payload.name.len() > 255 {
        return Err(ApiError::bad_request("A rule name is required"));
    }
    if !VALID_KINDS.contains(&payload.kind.as_str()) {
        return Err(ApiError::bad_request(format!("kind must be one of: {}", VALID_KINDS.join(", "))));
    }
    if payload.kind == "resource_threshold" {
        if !matches!(payload.metric.as_deref(), Some("cpu") | Some("memory") | Some("disk")) {
            return Err(ApiError::bad_request("resource_threshold rules need metric = cpu, memory, or disk"));
        }
        let Some(value) = payload.threshold_value else {
            return Err(ApiError::bad_request("resource_threshold rules need a threshold_value (percent)"));
        };
        if !(1.0..=100.0).contains(&value) {
            return Err(ApiError::bad_request("threshold_value must be between 1 and 100"));
        }
    }
    if payload.kind == "cert_expiring" {
        let Some(value) = payload.threshold_value else {
            return Err(ApiError::bad_request("cert_expiring rules need a threshold_value (days)"));
        };
        if !(1.0..=365.0).contains(&value) {
            return Err(ApiError::bad_request("threshold_value must be between 1 and 365 days"));
        }
    }
    if payload.kind == "security_updates" {
        if let Some(value) = payload.threshold_value {
            if !(1.0..=10000.0).contains(&value) {
                return Err(ApiError::bad_request("threshold_value must be at least 1 update"));
            }
        }
    }
    if payload.kind == "container_down" {
        if let Some(name) = payload.metric.as_deref() {
            let valid = !name.is_empty()
                && name.len() <= 255
                && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'));
            if !valid {
                return Err(ApiError::bad_request("Container name may only contain letters, digits, '_', '.' and '-'"));
            }
        }
    }
    if EVENT_KINDS.contains(&payload.kind.as_str()) {
        match payload.metric.as_deref() {
            Some(job_type) if !ALERTABLE_JOB_TYPES.contains(&job_type) => {
                return Err(ApiError::bad_request("Unknown task type"));
            }
            None if payload.kind == "job_succeeded" => {
                // Every scan is a job too; "any successful job" would
                // notify on every routine inventory pass.
                return Err(ApiError::bad_request("job_succeeded rules need a task type (metric)"));
            }
            _ => {}
        }
        // An action script runs as a RUN_COMMAND job itself; letting its
        // own success re-trigger the rule would loop forever.
        if payload.kind == "job_succeeded"
            && payload.metric.as_deref() == Some("RUN_COMMAND")
            && payload.action_script_id.is_some()
        {
            return Err(ApiError::bad_request("A 'script/command succeeded' rule can't also run a script (it would trigger itself)"));
        }
    }
    if payload.kind == "device_offline" {
        let Some(value) = payload.threshold_value else {
            return Err(ApiError::bad_request("device_offline rules need a threshold_value (minutes)"));
        };
        if !(1.0..=10080.0).contains(&value) {
            return Err(ApiError::bad_request("threshold_value must be between 1 minute and 7 days"));
        }
    }
    Ok(())
}

const RULE_COLUMNS: &str = "id, name, kind, metric, threshold_value, tag_filter, enabled, action_script_id, created_at";

async fn list_rules(State(state): State<Arc<AppState>>, _admin: Admin) -> Result<Json<Vec<Value>>, ApiError> {
    let rows = sqlx::query(&format!("SELECT {RULE_COLUMNS} FROM alert_rules ORDER BY created_at DESC"))
        .fetch_all(&state.db)
        .await?;
    Ok(Json(rows.iter().map(rule_view).collect()))
}

fn rule_view(row: &sqlx::postgres::PgRow) -> Value {
    json!({
        "id": row.get::<String, _>("id"),
        "name": row.get::<String, _>("name"),
        "kind": row.get::<String, _>("kind"),
        "metric": row.get::<Option<String>, _>("metric"),
        "threshold_value": row.get::<Option<f64>, _>("threshold_value"),
        "tag_filter": row.get::<Option<String>, _>("tag_filter"),
        "enabled": row.get::<bool, _>("enabled"),
        "action_script_id": row.get::<Option<String>, _>("action_script_id"),
        "created_at": row.get::<chrono::DateTime<Utc>, _>("created_at"),
    })
}

async fn validate_action_script(db: &sqlx::PgPool, script_id: &Option<String>) -> Result<(), ApiError> {
    let Some(script_id) = script_id else { return Ok(()) };
    let exists: Option<String> = sqlx::query_scalar("SELECT id FROM scripts WHERE id = $1")
        .bind(script_id)
        .fetch_optional(db)
        .await?;
    if exists.is_none() {
        return Err(ApiError::bad_request("action_script_id does not match a saved script"));
    }
    Ok(())
}

async fn create_rule(
    State(state): State<Arc<AppState>>,
    _admin: Admin,
    Json(payload): Json<RulePayload>,
) -> Result<impl IntoResponse, ApiError> {
    validate_rule(&payload)?;
    validate_action_script(&state.db, &payload.action_script_id).await?;
    let id = Uuid::new_v4().to_string();
    sqlx::query(
        "INSERT INTO alert_rules (id, name, kind, metric, threshold_value, tag_filter, enabled, action_script_id) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(&id)
    .bind(payload.name.trim())
    .bind(&payload.kind)
    .bind(&payload.metric)
    .bind(payload.threshold_value)
    .bind(payload.tag_filter.as_deref().map(str::trim).filter(|s| !s.is_empty()))
    .bind(payload.enabled)
    .bind(&payload.action_script_id)
    .execute(&state.db)
    .await?;
    let row = sqlx::query(&format!("SELECT {RULE_COLUMNS} FROM alert_rules WHERE id = $1"))
        .bind(&id)
        .fetch_one(&state.db)
        .await?;
    Ok((StatusCode::CREATED, Json(rule_view(&row))))
}

async fn update_rule(
    State(state): State<Arc<AppState>>,
    _admin: Admin,
    Path(id): Path<String>,
    Json(payload): Json<RulePayload>,
) -> Result<Json<Value>, ApiError> {
    validate_rule(&payload)?;
    validate_action_script(&state.db, &payload.action_script_id).await?;
    let result = sqlx::query(
        "UPDATE alert_rules SET name=$1, kind=$2, metric=$3, threshold_value=$4, tag_filter=$5, enabled=$6, action_script_id=$7 WHERE id=$8",
    )
    .bind(payload.name.trim())
    .bind(&payload.kind)
    .bind(&payload.metric)
    .bind(payload.threshold_value)
    .bind(payload.tag_filter.as_deref().map(str::trim).filter(|s| !s.is_empty()))
    .bind(payload.enabled)
    .bind(&payload.action_script_id)
    .bind(&id)
    .execute(&state.db)
    .await?;
    if result.rows_affected() == 0 {
        return Err(ApiError::not_found("Alert rule not found"));
    }
    let row = sqlx::query(&format!("SELECT {RULE_COLUMNS} FROM alert_rules WHERE id = $1"))
        .bind(&id)
        .fetch_one(&state.db)
        .await?;
    Ok(Json(rule_view(&row)))
}

async fn delete_rule(State(state): State<Arc<AppState>>, _admin: Admin, Path(id): Path<String>) -> Result<StatusCode, ApiError> {
    sqlx::query("DELETE FROM alert_rules WHERE id = $1").bind(&id).execute(&state.db).await?;
    Ok(StatusCode::NO_CONTENT)
}

// -- event-driven: job failures --

/// Called from devices::complete_job right after a job's status is
/// written as "failed". Fire-and-forget (the caller tokio::spawns this)
/// so a slow or unreachable webhook never adds latency to the agent's
/// job-completion request.
pub async fn notify_job_failed(db: &PgPool, device: &Device, job_type: &str, job_id: &str, error: Option<&str>) {
    let rules = matching_job_rules(db, "job_failed", device, job_type).await;
    if rules.is_empty() {
        return;
    }
    let name = device_label(device);
    let title = format!("Job failed on {name}");
    let message = format!(
        "{job_type} (job {job_id}) failed on {name}.{}",
        error.map(|e| format!(" Error: {e}")).unwrap_or_default()
    );
    notify_all_channels(db, &title, &message).await;
    for (rule_name, action_script_id) in rules {
        trigger_action(db, action_script_id, device, &rule_name).await;
    }
}

/// Called from devices::complete_job when a job reports "succeeded".
/// Only rules narrowed to this exact job type match (see validate_rule).
pub async fn notify_job_succeeded(db: &PgPool, device: &Device, job_type: &str, job_id: &str) {
    let rules = matching_job_rules(db, "job_succeeded", device, job_type).await;
    if rules.is_empty() {
        return;
    }
    let name = device_label(device);
    let title = format!("Job completed on {name}");
    let message = format!("{job_type} (job {job_id}) completed successfully on {name}.");
    notify_all_channels(db, &title, &message).await;
    for (rule_name, action_script_id) in rules {
        trigger_action(db, action_script_id, device, &rule_name).await;
    }
}

/// Enabled rules of `kind` that cover this device's tags and either name
/// this job type or (metric NULL) cover every job type.
async fn matching_job_rules(db: &PgPool, kind: &str, device: &Device, job_type: &str) -> Vec<(String, Option<String>)> {
    let rules = sqlx::query(
        "SELECT name, tag_filter, action_script_id FROM alert_rules \
         WHERE kind = $1 AND enabled = true AND (metric IS NULL OR metric = $2)",
    )
    .bind(kind)
    .bind(job_type)
    .fetch_all(db)
        .await;
    let Ok(rules) = rules else { return Vec::new() };
    rules
        .into_iter()
        .filter(|row| {
            let tag_filter: Option<String> = row.get("tag_filter");
            rule_matches_device_tag(tag_filter.as_deref(), device)
        })
        .map(|row| (row.get::<String, _>("name"), row.get::<Option<String>, _>("action_script_id")))
        .collect()
}

/// Runs a rule's action_script_id against the device that tripped it, if
/// one is configured -- this is the "monitor-triggered automation" half
/// of an alert rule, on top of (never instead of) notifying every
/// channel. Errors (agent too old, script already deleted) are logged,
/// not propagated: a broken action must never block the notification
/// that already went out, or stop the evaluation loop from moving on to
/// the next rule/device.
async fn trigger_action(db: &PgPool, action_script_id: Option<String>, device: &Device, rule_name: &str) {
    let Some(script_id) = action_script_id else { return };
    let actor = format!("alert: {rule_name}");
    if let Err(error) = crate::scripts::queue_script_run(db, &device.id, &script_id, &actor).await {
        tracing::warn!("alert rule {rule_name:?} action script failed to queue for {}: {}", device_label(device), error.message);
    }
}

fn rule_matches_device_tag(tag_filter: Option<&str>, device: &Device) -> bool {
    let Some(tag) = tag_filter else { return true };
    device
        .inventory
        .get("_tags")
        .and_then(Value::as_array)
        .map(|tags| tags.iter().any(|t| t.as_str() == Some(tag)))
        .unwrap_or(false)
}

fn device_label(device: &Device) -> String {
    device.display_name.clone().unwrap_or_else(|| device.hostname.clone())
}

// -- level-triggered evaluation loop --

pub async fn evaluate_loop(db: PgPool) {
    loop {
        if let Err(error) = evaluate_once(&db).await {
            tracing::error!("alert evaluation loop iteration failed: {error}");
        }
        tokio::time::sleep(Duration::from_secs(EVALUATE_INTERVAL_SECONDS)).await;
    }
}

async fn evaluate_once(db: &PgPool) -> Result<(), sqlx::Error> {
    let rules = sqlx::query(
        "SELECT id, name, kind, metric, threshold_value, tag_filter, action_script_id FROM alert_rules \
         WHERE enabled = true AND kind NOT IN ('job_failed', 'job_succeeded')",
    )
    .fetch_all(db)
    .await?;
    if rules.is_empty() {
        return Ok(());
    }
    let devices = sqlx::query_as::<_, Device>(
        "SELECT id, hostname, display_name, platform, os_name, os_version, architecture, \
         package_manager, agent_version, agent_token_hash, enrolled_at, last_seen, inventory, \
         installed_packages, available_updates, update_count, security_update_count, last_scan_at \
         FROM devices",
    )
    .fetch_all(db)
    .await?;

    for rule_row in &rules {
        let rule_id: String = rule_row.get("id");
        let rule_name: String = rule_row.get("name");
        let kind: String = rule_row.get("kind");
        let metric: Option<String> = rule_row.get("metric");
        let threshold: Option<f64> = rule_row.get("threshold_value");
        let tag_filter: Option<String> = rule_row.get("tag_filter");
        let action_script_id: Option<String> = rule_row.get("action_script_id");

        for device in &devices {
            if !rule_matches_device_tag(tag_filter.as_deref(), device) {
                continue;
            }
            let (firing, detail) = evaluate_condition(&kind, metric.as_deref(), threshold, device);
            let already_firing = sqlx::query_scalar::<_, i32>(
                "SELECT id FROM alert_firings WHERE rule_id = $1 AND device_id = $2",
            )
            .bind(&rule_id)
            .bind(&device.id)
            .fetch_optional(db)
            .await?
            .is_some();

            if firing && !already_firing {
                sqlx::query("INSERT INTO alert_firings (rule_id, device_id) VALUES ($1, $2) ON CONFLICT DO NOTHING")
                    .bind(&rule_id)
                    .bind(&device.id)
                    .execute(db)
                    .await?;
                let name = device_label(device);
                notify_all_channels(
                    db,
                    &format!("Alert: {rule_name} -- {name}"),
                    &detail.unwrap_or_else(|| format!("{rule_name} is firing for {name}.")),
                )
                .await;
                trigger_action(db, action_script_id.clone(), device, &rule_name).await;
            } else if !firing && already_firing {
                sqlx::query("DELETE FROM alert_firings WHERE rule_id = $1 AND device_id = $2")
                    .bind(&rule_id)
                    .bind(&device.id)
                    .execute(db)
                    .await?;
                let name = device_label(device);
                notify_all_channels(
                    db,
                    &format!("Resolved: {rule_name} -- {name}"),
                    &format!("{rule_name} is no longer firing for {name}."),
                )
                .await;
            }
        }
    }
    Ok(())
}

/// Returns (is_firing, optional human-readable detail for the notification).
fn evaluate_condition(kind: &str, metric: Option<&str>, threshold: Option<f64>, device: &Device) -> (bool, Option<String>) {
    match kind {
        "device_offline" => {
            let Some(minutes) = threshold else { return (false, None) };
            let offline_since = Utc::now() - device.last_seen;
            let firing = offline_since.num_seconds() as f64 > minutes * 60.0;
            (firing, Some(format!("{} has not checked in for over {} minutes (last seen {}).", device_label(device), minutes as i64, device.last_seen.to_rfc3339())))
        }
        "resource_threshold" => {
            let Some(threshold) = threshold else { return (false, None) };
            let current = device.inventory.get("_monitoring").and_then(|m| m.get("current"));
            let Some(current) = current else { return (false, None) };
            let percent = match metric {
                Some("cpu") => current.get("cpu_percent").and_then(Value::as_f64),
                Some("memory") => {
                    let used = current.get("memory_used_bytes").and_then(Value::as_f64);
                    let total = current.get("memory_total_bytes").and_then(Value::as_f64);
                    match (used, total) {
                        (Some(u), Some(t)) if t > 0.0 => Some(u / t * 100.0),
                        _ => None,
                    }
                }
                Some("disk") => {
                    let used = current.get("disk_used_bytes").and_then(Value::as_f64);
                    let total = current.get("disk_total_bytes").and_then(Value::as_f64);
                    match (used, total) {
                        (Some(u), Some(t)) if t > 0.0 => Some(u / t * 100.0),
                        _ => None,
                    }
                }
                _ => None,
            };
            let Some(percent) = percent else { return (false, None) };
            let firing = percent > threshold;
            (firing, Some(format!("{} {} usage is {:.1}% (threshold {:.0}%).", device_label(device), metric.unwrap_or("resource"), percent, threshold)))
        }
        "vulnerability_found" => {
            let vulnerabilities = device
                .inventory
                .get("_security")
                .and_then(|s| s.get("vulnerabilities"))
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let critical_or_high = vulnerabilities.iter().any(|v| {
                matches!(
                    v.get("severity").and_then(Value::as_str).map(str::to_uppercase).as_deref(),
                    Some("CRITICAL") | Some("HIGH")
                )
            });
            (critical_or_high, Some(format!("{} has a CRITICAL or HIGH severity vulnerability finding.", device_label(device))))
        }
        "security_updates" => {
            let minimum = threshold.unwrap_or(1.0).max(1.0);
            let count = device.security_update_count as f64;
            (
                count >= minimum,
                Some(format!("{} has {} pending security update(s).", device_label(device), device.security_update_count)),
            )
        }
        "cert_expiring" => {
            let Some(days) = threshold else { return (false, None) };
            let soon = expiring_certificates(device, days, Utc::now());
            if soon.is_empty() {
                return (false, None);
            }
            (true, Some(format!("{}: {}", device_label(device), soon.join("; "))))
        }
        "container_down" => {
            let down = down_containers(device, metric);
            if down.is_empty() {
                return (false, None);
            }
            (true, Some(format!("{}: {}", device_label(device), down.join("; "))))
        }
        _ => (false, None),
    }
}

/// Human-readable lines for every certificate on the device that expires
/// within `days` (already-expired ones included).
fn expiring_certificates(device: &Device, days: f64, now: chrono::DateTime<Utc>) -> Vec<String> {
    let Some(certs) = device.inventory.get("tls_certificates").and_then(Value::as_array) else {
        return Vec::new();
    };
    let window = chrono::Duration::seconds((days * 86400.0) as i64);
    certs
        .iter()
        .filter_map(|cert| {
            let not_after = cert.get("not_after").and_then(Value::as_str)?;
            let not_after = chrono::DateTime::parse_from_rfc3339(not_after).ok()?.with_timezone(&Utc);
            if not_after - now > window {
                return None;
            }
            let subject = cert.get("subject").and_then(Value::as_str).filter(|s| !s.is_empty()).unwrap_or("certificate");
            let remaining = (not_after - now).num_days();
            let when = if not_after <= now {
                format!("expired {}", not_after.format("%Y-%m-%d"))
            } else {
                format!("expires {} ({remaining} days)", not_after.format("%Y-%m-%d"))
            };
            let sources = cert
                .get("sources")
                .and_then(Value::as_array)
                .map(|s| s.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(", "))
                .unwrap_or_default();
            Some(if sources.is_empty() { format!("{subject} {when}") } else { format!("{subject} {when} [{sources}]") })
        })
        .collect()
}

/// Containers that need attention. With a container name, that container
/// counts as down whenever it isn't running (or is unhealthy). Without
/// one, only containers that look broken count -- restarting, dead,
/// unhealthy, or exited with a non-zero code -- so containers someone
/// stopped on purpose (exit 0) don't fire.
fn down_containers(device: &Device, name_filter: Option<&str>) -> Vec<String> {
    let Some(containers) = device.inventory.get("docker_containers").and_then(Value::as_array) else {
        return Vec::new();
    };
    containers
        .iter()
        .filter_map(|container| {
            let name = container.get("name").and_then(Value::as_str).unwrap_or("").trim_start_matches('/');
            let state = container.get("state").and_then(Value::as_str).unwrap_or("").to_lowercase();
            let status = container.get("status").and_then(Value::as_str).unwrap_or("");
            let unhealthy = status.contains("(unhealthy)");
            let down = match name_filter {
                Some(filter) => {
                    if name != filter {
                        return None;
                    }
                    state != "running" || unhealthy
                }
                None => {
                    unhealthy
                        || matches!(state.as_str(), "restarting" | "dead")
                        || (state == "exited" && !status.starts_with("Exited (0)"))
                }
            };
            down.then(|| format!("container {name} is {}", if status.is_empty() { state.as_str() } else { status }))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device(inventory: Value, security_updates: i32) -> Device {
        Device {
            id: "d1".into(),
            hostname: "host".into(),
            display_name: Some("nas".into()),
            platform: "linux".into(),
            os_name: None,
            os_version: None,
            architecture: None,
            package_manager: None,
            agent_version: Some("0.35.0".into()),
            agent_token_hash: String::new(),
            enrolled_at: Utc::now(),
            last_seen: Utc::now(),
            inventory,
            installed_packages: json!([]),
            available_updates: json!([]),
            update_count: 0,
            security_update_count: security_updates,
            last_scan_at: None,
        }
    }

    fn rule(kind: &str, metric: Option<&str>, threshold: Option<f64>, action: Option<&str>) -> RulePayload {
        RulePayload {
            name: "r".into(),
            kind: kind.into(),
            metric: metric.map(Into::into),
            threshold_value: threshold,
            tag_filter: None,
            enabled: true,
            action_script_id: action.map(Into::into),
        }
    }

    #[test]
    fn cert_expiring_fires_inside_window_only() {
        let now = Utc::now();
        let iso = |days: i64| (now + chrono::Duration::days(days)).to_rfc3339();
        let d = device(
            json!({"tls_certificates": [
                {"subject": "old.lab", "not_after": iso(-2), "sources": ["tcp/443"]},
                {"subject": "soon.lab", "not_after": iso(10), "sources": []},
                {"subject": "fine.lab", "not_after": iso(90)},
                {"subject": "garbage", "not_after": "not-a-date"}
            ]}),
            0,
        );
        let hits = expiring_certificates(&d, 14.0, now);
        assert_eq!(hits.len(), 2, "{hits:?}");
        assert!(hits[0].starts_with("old.lab expired") && hits[0].ends_with("[tcp/443]"));
        assert!(hits[1].starts_with("soon.lab expires"));
        assert!(evaluate_condition("cert_expiring", None, Some(14.0), &d).0);
        assert!(!evaluate_condition("cert_expiring", None, Some(1.0), &device(json!({"tls_certificates": [{"subject": "x", "not_after": iso(30)}]}), 0)).0);
        assert!(!evaluate_condition("cert_expiring", None, Some(30.0), &device(json!({}), 0)).0);
    }

    #[test]
    fn container_down_ignores_clean_stops_unless_named() {
        let d = device(
            json!({"docker_containers": [
                {"name": "web", "state": "running", "status": "Up 2 hours (healthy)"},
                {"name": "db", "state": "running", "status": "Up 2 hours (unhealthy)"},
                {"name": "job", "state": "exited", "status": "Exited (0) 1 hour ago"},
                {"name": "crash", "state": "exited", "status": "Exited (137) 5 minutes ago"},
                {"name": "loop", "state": "restarting", "status": "Restarting (1) 3 seconds ago"}
            ]}),
            0,
        );
        let any = down_containers(&d, None);
        assert_eq!(any.len(), 3, "{any:?}");
        assert!(any.iter().all(|line| !line.contains("container job ") && !line.contains("container web ")));
        assert_eq!(down_containers(&d, Some("job")).len(), 1, "named container stopped cleanly still counts");
        assert!(down_containers(&d, Some("web")).is_empty());
        assert!(down_containers(&d, Some("missing")).is_empty());
        assert!(!evaluate_condition("container_down", None, None, &device(json!({}), 0)).0);
    }

    #[test]
    fn security_updates_threshold() {
        assert!(!evaluate_condition("security_updates", None, None, &device(json!({}), 0)).0);
        assert!(evaluate_condition("security_updates", None, None, &device(json!({}), 1)).0);
        assert!(!evaluate_condition("security_updates", None, Some(5.0), &device(json!({}), 4)).0);
        assert!(evaluate_condition("security_updates", None, Some(5.0), &device(json!({}), 5)).0);
    }

    #[test]
    fn validates_new_rule_kinds() {
        assert!(validate_rule(&rule("cert_expiring", None, Some(30.0), None)).is_ok());
        assert!(validate_rule(&rule("cert_expiring", None, None, None)).is_err());
        assert!(validate_rule(&rule("cert_expiring", None, Some(400.0), None)).is_err());
        assert!(validate_rule(&rule("container_down", None, None, None)).is_ok());
        assert!(validate_rule(&rule("container_down", Some("my-app_1"), None, None)).is_ok());
        assert!(validate_rule(&rule("container_down", Some("bad name;"), None, None)).is_err());
        assert!(validate_rule(&rule("security_updates", None, None, None)).is_ok());
        assert!(validate_rule(&rule("job_failed", None, None, None)).is_ok());
        assert!(validate_rule(&rule("job_failed", Some("INSTALL_APPROVED_UPDATES"), None, None)).is_ok());
        assert!(validate_rule(&rule("job_failed", Some("NOPE"), None, None)).is_err());
        assert!(validate_rule(&rule("job_succeeded", None, None, None)).is_err());
        assert!(validate_rule(&rule("job_succeeded", Some("UPGRADE_AGENT"), None, Some("s1"))).is_ok());
        assert!(validate_rule(&rule("job_succeeded", Some("RUN_COMMAND"), None, Some("s1"))).is_err());
        assert!(validate_rule(&rule("job_succeeded", Some("RUN_COMMAND"), None, None)).is_ok());
    }
}

//! DocuSign OAuth UserInfo, Account, Brand, Folder, Custom Field, Connect, User, and Group DTOs.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Response returned by `GET /oauth/userinfo`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct UserInfo {
    /// DocuSign User ID (GUID).
    pub sub: String,
    /// User display name.
    #[serde(default)]
    pub name: Option<String>,
    /// User email address.
    #[serde(default)]
    pub email: Option<String>,
    /// Accessible DocuSign accounts and their API base URIs.
    #[serde(default)]
    pub accounts: Vec<UserInfoAccount>,
}

/// Account entry embedded in [`UserInfo`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserInfoAccount {
    /// DocuSign account ID (GUID).
    pub account_id: String,
    /// Whether this is the user's default account.
    #[serde(default)]
    pub is_default: bool,
    /// Account display name.
    #[serde(default)]
    pub account_name: Option<String>,
    /// Account regional API origin (e.g. `https://demo.docusign.net`).
    pub base_uri: String,
}

/// Account metadata returned by `GET /v2.1/accounts/{accountId}`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountInformation {
    /// Account display name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account_name: Option<String>,
    /// External account identifier.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account_id_guid: Option<String>,
    /// Current billing plan.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plan_name: Option<String>,
    /// Account status.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub billing_period_start_date: Option<String>,
    /// Forward-compatible unknown fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Account brand definition.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Brand {
    /// Brand ID (GUID).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub brand_id: Option<String>,
    /// Brand display name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub brand_name: Option<String>,
    /// Brand company name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub brand_company: Option<String>,
    /// Default sending brand flag.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_sending_default: Option<bool>,
    /// Default signing brand flag.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_signing_default: Option<bool>,
    /// Forward-compatible unknown fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Response listing account brands.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BrandsResponse {
    /// Account brands.
    #[serde(default)]
    pub brands: Vec<Brand>,
    /// Recipient default brand ID.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recipient_brand_id_default: Option<String>,
    /// Sender default brand ID.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sender_brand_id_default: Option<String>,
}

/// Envelope folder metadata.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Folder {
    /// Folder ID.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub folder_id: Option<String>,
    /// Folder display name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Folder type (`normal`, `inbox`, `sentitems`, `draft`, `recyclebin`).
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    pub folder_type: Option<String>,
    /// Item count.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub item_count: Option<String>,
    /// Child subfolders.
    #[serde(default)]
    pub folders: Vec<Folder>,
}

/// Response listing account folders.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FoldersResponse {
    /// Top-level folders.
    #[serde(default)]
    pub folders: Vec<Folder>,
}

/// Response listing items inside a folder.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FolderItemsResponse {
    /// Folder item entries.
    #[serde(default)]
    pub folder_items: Vec<Value>,
    /// Total count.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_set_size: Option<String>,
    /// Returned count.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result_set_size: Option<String>,
}

/// Request body moving envelopes to a target folder.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MoveEnvelopesRequest {
    /// Envelope IDs to move.
    pub envelope_ids: Vec<String>,
    /// Optional source folder ID.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from_folder_id: Option<String>,
}

/// Account-level Connect webhook configuration.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectConfiguration {
    /// Configuration ID.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connect_id: Option<String>,
    /// Human-readable configuration name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// HTTPS destination URL.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url_to_publish_to: Option<String>,
    /// Enabled flag (`"true"` / `"false"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allow_envelope_publish: Option<String>,
    /// Include HMAC signature header (`"true"` / `"false"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub include_hmac: Option<String>,
    /// Require 2xx acknowledgment (`"true"` / `"false"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requires_acknowledgement: Option<String>,
    /// Subscribed envelope events.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub envelope_events: Vec<String>,
    /// Subscribed recipient events.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recipient_events: Vec<String>,
    /// Event data delivery config (REST v2.1 JSON SIM).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub event_data: Option<Value>,
    /// Forward-compatible unknown fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Response listing account Connect configurations.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectConfigurationsResponse {
    /// Connect configurations.
    #[serde(default)]
    pub configurations: Vec<ConnectConfiguration>,
    /// Total count.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_records: Option<String>,
}

/// Response listing Connect delivery logs or failures.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectLogsResponse {
    /// Delivery log entries.
    #[serde(default)]
    pub logs: Vec<Value>,
    /// Failure entries.
    #[serde(default)]
    pub failures: Vec<Value>,
}

/// Request body for retrying failed Connect deliveries for specific envelopes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectFailureFilter {
    /// Envelope IDs to retry.
    pub envelope_ids: Vec<String>,
}

/// User group definition.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Group {
    /// Group ID.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group_id: Option<String>,
    /// Group name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group_name: Option<String>,
    /// Group type.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group_type: Option<String>,
    /// Permission profile ID.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub permission_profile_id: Option<String>,
    /// Forward-compatible unknown fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Wrapper listing or mutating groups.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GroupInformation {
    /// Group entries.
    #[serde(default)]
    pub groups: Vec<Group>,
}

/// Signing group definition.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SigningGroup {
    /// Signing group ID.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signing_group_id: Option<String>,
    /// Group display name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group_name: Option<String>,
    /// Group email address.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group_email: Option<String>,
    /// Group type.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group_type: Option<String>,
    /// Members.
    #[serde(default)]
    pub users: Vec<Value>,
}

/// Wrapper listing or mutating signing groups.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SigningGroupsInformation {
    /// Signing group entries.
    #[serde(default)]
    pub groups: Vec<SigningGroup>,
}

/// Response listing DocuSign account users.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UserInformationList {
    /// User entries.
    #[serde(default)]
    pub users: Vec<Value>,
    /// Result count.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result_set_size: Option<String>,
    /// Total count.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_set_size: Option<String>,
}

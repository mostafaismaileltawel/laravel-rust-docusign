//! Additional DocuSign eSignature REST API v2.1 resource clients:
//! Accounts, Brands, Folders, Custom Fields, Connect, Users, and Groups.

use serde_json::Value;

use crate::client::DocuSignClient;
use crate::error::Result;
use crate::models::account::{
    AccountInformation, Brand, BrandsResponse, ConnectConfiguration, ConnectConfigurationsResponse,
    ConnectFailureFilter, ConnectLogsResponse, FolderItemsResponse, FoldersResponse,
    GroupInformation, MoveEnvelopesRequest, SigningGroupsInformation, UserInformationList,
};
use crate::models::envelope::CustomFields;

/// Client facade for account-level metadata, settings, signature providers, and disclosures.
#[derive(Debug)]
pub struct AccountsApi<'a> {
    client: &'a DocuSignClient,
}

impl<'a> AccountsApi<'a> {
    pub(crate) fn new(client: &'a DocuSignClient) -> Self {
        Self { client }
    }

    /// Get account information (`GET /v2.1/accounts/{accountId}`).
    pub async fn get_information(&self) -> Result<AccountInformation> {
        self.client.get_json("", "accounts.get_information").await
    }

    /// Get account settings (`GET .../settings`).
    pub async fn get_settings(&self) -> Result<Value> {
        self.client
            .get_json("/settings", "accounts.get_settings")
            .await
    }

    /// Update account settings (`PUT .../settings`).
    pub async fn update_settings(&self, settings: &Value) -> Result<Value> {
        self.client
            .put_json(
                "/settings",
                None::<&()>,
                settings,
                "accounts.update_settings",
            )
            .await
    }

    /// List configured signature providers (`GET .../signature_providers`).
    pub async fn list_signature_providers(&self) -> Result<Value> {
        self.client
            .get_json("/signature_providers", "accounts.signature_providers")
            .await
    }

    /// Get consumer disclosure text for the given language (`GET .../consumer_disclosure/{lang}`).
    pub async fn get_consumer_disclosure(&self, lang_code: &str) -> Result<Value> {
        let path = format!(
            "/consumer_disclosure/{}",
            DocuSignClient::encode_segment(lang_code)
        );
        self.client
            .get_json(&path, "accounts.consumer_disclosure")
            .await
    }
}

/// Client facade for `/v2.1/accounts/{accountId}/brands` endpoints.
#[derive(Debug)]
pub struct BrandsApi<'a> {
    client: &'a DocuSignClient,
}

impl<'a> BrandsApi<'a> {
    pub(crate) fn new(client: &'a DocuSignClient) -> Self {
        Self { client }
    }

    /// List all account brands.
    pub async fn list(&self) -> Result<BrandsResponse> {
        self.client.get_json("/brands", "brands.list").await
    }

    /// Get a single brand by ID.
    pub async fn get(&self, brand_id: &str) -> Result<Brand> {
        let path = format!("/brands/{}", DocuSignClient::encode_segment(brand_id));
        self.client.get_json(&path, "brands.get").await
    }

    /// Create a brand.
    pub async fn create(&self, brand: &Brand) -> Result<BrandsResponse> {
        self.client
            .post_json("/brands", brand, "brands.create")
            .await
    }

    /// Update a brand.
    pub async fn update(&self, brand_id: &str, brand: &Brand) -> Result<Brand> {
        let path = format!("/brands/{}", DocuSignClient::encode_segment(brand_id));
        self.client
            .put_json(&path, None::<&()>, brand, "brands.update")
            .await
    }

    /// Delete a brand.
    pub async fn delete(&self, brand_id: &str) -> Result<()> {
        let path = format!("/brands/{}", DocuSignClient::encode_segment(brand_id));
        self.client.delete_empty(&path, "brands.delete").await
    }

    /// Upload a brand logo (`logo_type` is `"primary"`, `"secondary"`, or `"email"`).
    pub async fn update_logo(
        &self,
        brand_id: &str,
        logo_type: &str,
        bytes: Vec<u8>,
        content_type: &str,
    ) -> Result<Value> {
        let path = format!(
            "/brands/{}/logos/{}",
            DocuSignClient::encode_segment(brand_id),
            DocuSignClient::encode_segment(logo_type)
        );
        self.client
            .put_bytes(&path, bytes, content_type, "brands.update_logo")
            .await
    }

    /// Delete a brand logo.
    pub async fn delete_logo(&self, brand_id: &str, logo_type: &str) -> Result<()> {
        let path = format!(
            "/brands/{}/logos/{}",
            DocuSignClient::encode_segment(brand_id),
            DocuSignClient::encode_segment(logo_type)
        );
        self.client.delete_empty(&path, "brands.delete_logo").await
    }
}

/// Client facade for `/v2.1/accounts/{accountId}/folders` endpoints.
#[derive(Debug)]
pub struct FoldersApi<'a> {
    client: &'a DocuSignClient,
}

impl<'a> FoldersApi<'a> {
    pub(crate) fn new(client: &'a DocuSignClient) -> Self {
        Self { client }
    }

    /// List account folders.
    pub async fn list(&self) -> Result<FoldersResponse> {
        self.client.get_json("/folders", "folders.list").await
    }

    /// List items inside a folder.
    pub async fn list_items(
        &self,
        folder_id: &str,
        start_position: Option<usize>,
        count: Option<usize>,
    ) -> Result<FolderItemsResponse> {
        let path = format!("/folders/{}", DocuSignClient::encode_segment(folder_id));
        let mut query = Vec::new();
        if let Some(sp) = start_position {
            query.push(("start_position", sp.to_string()));
        }
        if let Some(c) = count {
            query.push(("count", c.to_string()));
        }
        if query.is_empty() {
            self.client.get_json(&path, "folders.list_items").await
        } else {
            self.client
                .get_json_query(&path, &query, "folders.list_items")
                .await
        }
    }

    /// Move envelopes into a destination folder.
    pub async fn move_envelopes(
        &self,
        folder_id: &str,
        request: &MoveEnvelopesRequest,
    ) -> Result<Value> {
        let path = format!("/folders/{}", DocuSignClient::encode_segment(folder_id));
        self.client
            .put_json(&path, None::<&()>, request, "folders.move_envelopes")
            .await
    }

    /// Search envelopes inside a folder (`search_folder_id` e.g. `"all"`, `"inbox"`, `"sentitems"`).
    pub async fn search(
        &self,
        search_folder_id: &str,
        query: &[(&str, &str)],
    ) -> Result<FolderItemsResponse> {
        let path = format!(
            "/search_folders/{}",
            DocuSignClient::encode_segment(search_folder_id)
        );
        self.client
            .get_json_query(&path, &query, "folders.search")
            .await
    }
}

/// Client facade for envelope and account custom fields.
#[derive(Debug)]
pub struct CustomFieldsApi<'a> {
    client: &'a DocuSignClient,
}

impl<'a> CustomFieldsApi<'a> {
    pub(crate) fn new(client: &'a DocuSignClient) -> Self {
        Self { client }
    }

    /// List envelope custom fields.
    pub async fn list_envelope(&self, envelope_id: &str) -> Result<CustomFields> {
        let path = format!(
            "/envelopes/{}/custom_fields",
            DocuSignClient::encode_segment(envelope_id)
        );
        self.client
            .get_json(&path, "custom_fields.list_envelope")
            .await
    }

    /// Create envelope custom fields.
    pub async fn create_envelope(
        &self,
        envelope_id: &str,
        fields: &CustomFields,
    ) -> Result<CustomFields> {
        let path = format!(
            "/envelopes/{}/custom_fields",
            DocuSignClient::encode_segment(envelope_id)
        );
        self.client
            .post_json(&path, fields, "custom_fields.create_envelope")
            .await
    }

    /// Update envelope custom fields.
    pub async fn update_envelope(
        &self,
        envelope_id: &str,
        fields: &CustomFields,
    ) -> Result<CustomFields> {
        let path = format!(
            "/envelopes/{}/custom_fields",
            DocuSignClient::encode_segment(envelope_id)
        );
        self.client
            .put_json(&path, None::<&()>, fields, "custom_fields.update_envelope")
            .await
    }

    /// Delete envelope custom fields.
    pub async fn delete_envelope(
        &self,
        envelope_id: &str,
        fields: &CustomFields,
    ) -> Result<CustomFields> {
        let path = format!(
            "/envelopes/{}/custom_fields",
            DocuSignClient::encode_segment(envelope_id)
        );
        self.client
            .delete_json(&path, Some(fields), "custom_fields.delete_envelope")
            .await
    }

    /// List account-level custom field definitions.
    pub async fn list_account(&self) -> Result<CustomFields> {
        self.client
            .get_json("/custom_fields", "custom_fields.list_account")
            .await
    }

    /// Create account-level custom fields.
    pub async fn create_account(&self, fields: &CustomFields) -> Result<CustomFields> {
        self.client
            .post_json("/custom_fields", fields, "custom_fields.create_account")
            .await
    }

    /// Update account-level custom fields.
    pub async fn update_account(&self, fields: &CustomFields) -> Result<CustomFields> {
        self.client
            .put_json(
                "/custom_fields",
                None::<&()>,
                fields,
                "custom_fields.update_account",
            )
            .await
    }

    /// Delete account-level custom fields.
    pub async fn delete_account(&self, fields: &CustomFields) -> Result<CustomFields> {
        self.client
            .delete_json(
                "/custom_fields",
                Some(fields),
                "custom_fields.delete_account",
            )
            .await
    }
}

/// Client facade for account-level DocuSign Connect webhook management.
#[derive(Debug)]
pub struct ConnectApi<'a> {
    client: &'a DocuSignClient,
}

impl<'a> ConnectApi<'a> {
    pub(crate) fn new(client: &'a DocuSignClient) -> Self {
        Self { client }
    }

    /// List Connect configurations.
    pub async fn list_configurations(&self) -> Result<ConnectConfigurationsResponse> {
        self.client
            .get_json("/connect", "connect.list_configurations")
            .await
    }

    /// Get a Connect configuration by ID.
    pub async fn get_configuration(&self, connect_id: &str) -> Result<ConnectConfiguration> {
        let path = format!("/connect/{}", DocuSignClient::encode_segment(connect_id));
        self.client
            .get_json(&path, "connect.get_configuration")
            .await
    }

    /// Create a Connect configuration.
    pub async fn create_configuration(
        &self,
        config: &ConnectConfiguration,
    ) -> Result<ConnectConfiguration> {
        self.client
            .post_json("/connect", config, "connect.create_configuration")
            .await
    }

    /// Update a Connect configuration.
    pub async fn update_configuration(
        &self,
        config: &ConnectConfiguration,
    ) -> Result<ConnectConfiguration> {
        self.client
            .put_json(
                "/connect",
                None::<&()>,
                config,
                "connect.update_configuration",
            )
            .await
    }

    /// Delete a Connect configuration.
    pub async fn delete_configuration(&self, connect_id: &str) -> Result<()> {
        let path = format!("/connect/{}", DocuSignClient::encode_segment(connect_id));
        self.client
            .delete_empty(&path, "connect.delete_configuration")
            .await
    }

    /// List Connect delivery logs.
    pub async fn list_logs(&self) -> Result<ConnectLogsResponse> {
        self.client
            .get_json("/connect/logs", "connect.list_logs")
            .await
    }

    /// List Connect delivery failures.
    pub async fn list_failures(&self) -> Result<ConnectLogsResponse> {
        self.client
            .get_json("/connect/failures", "connect.list_failures")
            .await
    }

    /// Delete all Connect delivery logs.
    pub async fn delete_logs(&self) -> Result<()> {
        self.client
            .delete_empty("/connect/logs", "connect.delete_logs")
            .await
    }

    /// Retry Connect publication for failed envelopes.
    pub async fn retry_failures(&self, filter: &ConnectFailureFilter) -> Result<Value> {
        self.client
            .put_json(
                "/connect/envelopes/publish/retry",
                None::<&()>,
                filter,
                "connect.retry_failures",
            )
            .await
    }
}

/// Client facade for account users (`/v2.1/accounts/{accountId}/users`).
#[derive(Debug)]
pub struct UsersApi<'a> {
    client: &'a DocuSignClient,
}

impl<'a> UsersApi<'a> {
    pub(crate) fn new(client: &'a DocuSignClient) -> Self {
        Self { client }
    }

    /// List account users.
    pub async fn list(
        &self,
        email: Option<&str>,
        count: Option<usize>,
    ) -> Result<UserInformationList> {
        let mut query = Vec::new();
        if let Some(e) = email {
            query.push(("email", e.to_owned()));
        }
        if let Some(c) = count {
            query.push(("count", c.to_string()));
        }
        if query.is_empty() {
            self.client.get_json("/users", "users.list").await
        } else {
            self.client
                .get_json_query("/users", &query, "users.list")
                .await
        }
    }

    /// Get a single user by GUID.
    pub async fn get(&self, user_id: &str) -> Result<Value> {
        let path = format!("/users/{}", DocuSignClient::encode_segment(user_id));
        self.client.get_json(&path, "users.get").await
    }

    /// Create users on the account.
    pub async fn create(&self, new_users: &Value) -> Result<Value> {
        self.client
            .post_json("/users", new_users, "users.create")
            .await
    }

    /// Close/delete users.
    pub async fn delete(&self, users: &Value) -> Result<Value> {
        self.client
            .delete_json("/users", Some(users), "users.delete")
            .await
    }

    /// Get a user's profile.
    pub async fn get_profile(&self, user_id: &str) -> Result<Value> {
        let path = format!("/users/{}/profile", DocuSignClient::encode_segment(user_id));
        self.client.get_json(&path, "users.get_profile").await
    }

    /// Update a user's profile.
    pub async fn update_profile(&self, user_id: &str, profile: &Value) -> Result<Value> {
        let path = format!("/users/{}/profile", DocuSignClient::encode_segment(user_id));
        self.client
            .put_json(&path, None::<&()>, profile, "users.update_profile")
            .await
    }

    /// Get a user's settings.
    pub async fn get_settings(&self, user_id: &str) -> Result<Value> {
        let path = format!(
            "/users/{}/settings",
            DocuSignClient::encode_segment(user_id)
        );
        self.client.get_json(&path, "users.get_settings").await
    }

    /// Update a user's settings.
    pub async fn update_settings(&self, user_id: &str, settings: &Value) -> Result<Value> {
        let path = format!(
            "/users/{}/settings",
            DocuSignClient::encode_segment(user_id)
        );
        self.client
            .put_json(&path, None::<&()>, settings, "users.update_settings")
            .await
    }
}

/// Client facade for user groups, signing groups, and permission profiles.
#[derive(Debug)]
pub struct GroupsApi<'a> {
    client: &'a DocuSignClient,
}

impl<'a> GroupsApi<'a> {
    pub(crate) fn new(client: &'a DocuSignClient) -> Self {
        Self { client }
    }

    /// List account user groups.
    pub async fn list(&self) -> Result<GroupInformation> {
        self.client.get_json("/groups", "groups.list").await
    }

    /// Create user groups.
    pub async fn create(&self, groups: &GroupInformation) -> Result<GroupInformation> {
        self.client
            .post_json("/groups", groups, "groups.create")
            .await
    }

    /// Update user groups.
    pub async fn update(&self, groups: &GroupInformation) -> Result<GroupInformation> {
        self.client
            .put_json("/groups", None::<&()>, groups, "groups.update")
            .await
    }

    /// Delete user groups.
    pub async fn delete(&self, groups: &GroupInformation) -> Result<GroupInformation> {
        self.client
            .delete_json("/groups", Some(groups), "groups.delete")
            .await
    }

    /// List signing groups.
    pub async fn list_signing_groups(&self) -> Result<SigningGroupsInformation> {
        self.client
            .get_json("/signing_groups", "groups.list_signing_groups")
            .await
    }

    /// Create signing groups.
    pub async fn create_signing_groups(
        &self,
        groups: &SigningGroupsInformation,
    ) -> Result<SigningGroupsInformation> {
        self.client
            .post_json("/signing_groups", groups, "groups.create_signing_groups")
            .await
    }

    /// Update signing groups.
    pub async fn update_signing_groups(
        &self,
        groups: &SigningGroupsInformation,
    ) -> Result<SigningGroupsInformation> {
        self.client
            .put_json(
                "/signing_groups",
                None::<&()>,
                groups,
                "groups.update_signing_groups",
            )
            .await
    }

    /// Delete signing groups.
    pub async fn delete_signing_groups(
        &self,
        groups: &SigningGroupsInformation,
    ) -> Result<SigningGroupsInformation> {
        self.client
            .delete_json(
                "/signing_groups",
                Some(groups),
                "groups.delete_signing_groups",
            )
            .await
    }

    /// List account permission profiles.
    pub async fn list_permission_profiles(&self) -> Result<Value> {
        self.client
            .get_json("/permission_profiles", "groups.list_permission_profiles")
            .await
    }

    /// Get a single permission profile by ID.
    pub async fn get_permission_profile(&self, profile_id: &str) -> Result<Value> {
        let path = format!(
            "/permission_profiles/{}",
            DocuSignClient::encode_segment(profile_id)
        );
        self.client
            .get_json(&path, "groups.get_permission_profile")
            .await
    }
}

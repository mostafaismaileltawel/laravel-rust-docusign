//! DocuSign eSignature REST API v2.1 PowerForms endpoints.

use crate::client::DocuSignClient;
use crate::error::Result;
use crate::models::powerform::{
    ListPowerFormsParams, PowerForm, PowerFormFormDataResponse, PowerFormSendersResponse,
    PowerFormsResponse,
};

/// Client facade for `/v2.1/accounts/{accountId}/powerforms` endpoints.
#[derive(Debug)]
pub struct PowerFormsApi<'a> {
    client: &'a DocuSignClient,
}

impl<'a> PowerFormsApi<'a> {
    pub(crate) fn new(client: &'a DocuSignClient) -> Self {
        Self { client }
    }

    /// List PowerForms matching optional query filters.
    pub async fn list(&self, params: &ListPowerFormsParams) -> Result<PowerFormsResponse> {
        self.client
            .get_json_query("/powerforms", params, "powerforms.list")
            .await
    }

    /// Get a single PowerForm by ID.
    pub async fn get(&self, power_form_id: &str) -> Result<PowerForm> {
        let path = format!(
            "/powerforms/{}",
            DocuSignClient::encode_segment(power_form_id)
        );
        self.client.get_json(&path, "powerforms.get").await
    }

    /// Create a new PowerForm.
    pub async fn create(&self, power_form: &PowerForm) -> Result<PowerForm> {
        self.client
            .post_json("/powerforms", power_form, "powerforms.create")
            .await
    }

    /// Update an existing PowerForm.
    pub async fn update(&self, power_form_id: &str, power_form: &PowerForm) -> Result<PowerForm> {
        let path = format!(
            "/powerforms/{}",
            DocuSignClient::encode_segment(power_form_id)
        );
        self.client
            .put_json(&path, None::<&()>, power_form, "powerforms.update")
            .await
    }

    /// Delete a PowerForm.
    pub async fn delete(&self, power_form_id: &str) -> Result<()> {
        let path = format!(
            "/powerforms/{}",
            DocuSignClient::encode_segment(power_form_id)
        );
        self.client.delete_empty(&path, "powerforms.delete").await
    }

    /// List PowerForm senders.
    pub async fn list_senders(&self) -> Result<PowerFormSendersResponse> {
        self.client
            .get_json("/powerforms/senders", "powerforms.list_senders")
            .await
    }

    /// Retrieve submitted form data for a PowerForm.
    pub async fn get_form_data(&self, power_form_id: &str) -> Result<PowerFormFormDataResponse> {
        let path = format!(
            "/powerforms/{}/form_data",
            DocuSignClient::encode_segment(power_form_id)
        );
        self.client
            .get_json(&path, "powerforms.get_form_data")
            .await
    }
}

//! DocuSign eSignature REST API v2.1 Bulk Send v2 endpoints.

use serde_json::Value;

use crate::client::DocuSignClient;
use crate::error::Result;
use crate::models::bulk_send::{
    BulkSendBatchStatus, BulkSendBatchSummaries, BulkSendRequest, BulkSendResponse,
    BulkSendTestResponse, BulkSendingList, BulkSendingListSummaries,
};
use crate::models::envelope::EnvelopesInformation;

/// Client facade for `/v2.1/accounts/{accountId}/bulk_send_*` endpoints.
#[derive(Debug)]
pub struct BulkSendApi<'a> {
    client: &'a DocuSignClient,
}

impl<'a> BulkSendApi<'a> {
    pub(crate) fn new(client: &'a DocuSignClient) -> Self {
        Self { client }
    }

    /// List bulk sending lists.
    pub async fn list_sending_lists(&self) -> Result<BulkSendingListSummaries> {
        self.client
            .get_json("/bulk_send_lists", "bulk_send.list_lists")
            .await
    }

    /// Retrieve a single bulk sending list by ID.
    pub async fn get_sending_list(&self, list_id: &str) -> Result<BulkSendingList> {
        let path = format!(
            "/bulk_send_lists/{}",
            DocuSignClient::encode_segment(list_id)
        );
        self.client.get_json(&path, "bulk_send.get_list").await
    }

    /// Create a new bulk sending list.
    pub async fn create_sending_list(&self, list: &BulkSendingList) -> Result<BulkSendingList> {
        self.client
            .post_json("/bulk_send_lists", list, "bulk_send.create_list")
            .await
    }

    /// Update an existing bulk sending list.
    pub async fn update_sending_list(
        &self,
        list_id: &str,
        list: &BulkSendingList,
    ) -> Result<BulkSendingList> {
        let path = format!(
            "/bulk_send_lists/{}",
            DocuSignClient::encode_segment(list_id)
        );
        self.client
            .put_json(&path, None::<&()>, list, "bulk_send.update_list")
            .await
    }

    /// Delete a bulk sending list.
    pub async fn delete_sending_list(&self, list_id: &str) -> Result<()> {
        let path = format!(
            "/bulk_send_lists/{}",
            DocuSignClient::encode_segment(list_id)
        );
        self.client
            .delete_empty(&path, "bulk_send.delete_list")
            .await
    }

    /// Validate a bulk sending list against a draft envelope or template without sending.
    pub async fn test_send(
        &self,
        list_id: &str,
        request: &BulkSendRequest,
    ) -> Result<BulkSendTestResponse> {
        let path = format!(
            "/bulk_send_lists/{}/test",
            DocuSignClient::encode_segment(list_id)
        );
        self.client
            .post_json(&path, request, "bulk_send.test_send")
            .await
    }

    /// Launch a bulk send batch (**never auto-retried**).
    pub async fn send(&self, list_id: &str, request: &BulkSendRequest) -> Result<BulkSendResponse> {
        let path = format!(
            "/bulk_send_lists/{}/send",
            DocuSignClient::encode_segment(list_id)
        );
        self.client
            .post_json(&path, request, "bulk_send.send")
            .await
    }

    /// List bulk-send batches.
    pub async fn list_batches(&self) -> Result<BulkSendBatchSummaries> {
        self.client
            .get_json("/bulk_send_batch", "bulk_send.list_batches")
            .await
    }

    /// Get status for a single bulk-send batch.
    pub async fn get_batch_status(&self, batch_id: &str) -> Result<BulkSendBatchStatus> {
        let path = format!(
            "/bulk_send_batch/{}",
            DocuSignClient::encode_segment(batch_id)
        );
        self.client
            .get_json(&path, "bulk_send.get_batch_status")
            .await
    }

    /// List envelopes created as part of a bulk-send batch.
    pub async fn get_batch_envelopes(&self, batch_id: &str) -> Result<EnvelopesInformation> {
        let path = format!(
            "/bulk_send_batch/{}/envelopes",
            DocuSignClient::encode_segment(batch_id)
        );
        self.client
            .get_json(&path, "bulk_send.get_batch_envelopes")
            .await
    }

    /// Trigger a batch action (`resend`, `void`, `pause`, or `resume`).
    pub async fn batch_action(
        &self,
        batch_id: &str,
        action: &str,
        payload: Option<&Value>,
    ) -> Result<Value> {
        let path = format!(
            "/bulk_send_batch/{}/{}",
            DocuSignClient::encode_segment(batch_id),
            DocuSignClient::encode_segment(action)
        );
        let empty = Value::Object(serde_json::Map::new());
        self.client
            .put_json(
                &path,
                None::<&()>,
                payload.unwrap_or(&empty),
                "bulk_send.batch_action",
            )
            .await
    }
}

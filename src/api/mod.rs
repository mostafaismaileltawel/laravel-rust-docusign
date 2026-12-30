//! DocuSign eSignature REST API v2.1 resource clients.

pub mod bulk_send;
pub mod documents;
pub mod envelopes;
pub mod powerforms;
pub mod recipients;
pub mod resources;
pub mod templates;
pub mod views;

pub use bulk_send::BulkSendApi;
pub use documents::DocumentsApi;
pub use envelopes::EnvelopesApi;
pub use powerforms::PowerFormsApi;
pub use recipients::{RecipientsApi, TabsApi};
pub use resources::{
    AccountsApi, BrandsApi, ConnectApi, CustomFieldsApi, FoldersApi, GroupsApi, UsersApi,
};
pub use templates::TemplatesApi;
pub use views::ViewsApi;

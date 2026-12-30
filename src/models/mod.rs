//! Typed DocuSign eSignature REST API v2.1 models and generic lifecycle state machines.

pub mod account;
pub mod bulk_send;
pub mod document;
pub mod envelope;
pub mod lifecycle;
pub mod powerform;
pub mod recipient;
pub mod tabs;
pub mod template;

pub use account::*;
pub use bulk_send::*;
pub use document::*;
pub use envelope::*;
pub use lifecycle::*;
pub use powerform::*;
pub use recipient::*;
pub use tabs::*;
pub use template::*;

/// Deserializes an optional JSON string or number into `Option<String>`.
///
/// DocuSign eSignature REST v2.1 documents several pagination/counter fields as strings,
/// but live endpoints (such as `GET /powerforms`) return JSON numbers.
pub(crate) fn opt_string_or_number<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::Deserialize;

    #[derive(Deserialize)]
    #[serde(untagged)]
    enum StringOrNumber {
        Str(String),
        Num(serde_json::Number),
    }

    Option::<StringOrNumber>::deserialize(deserializer).map(|opt| {
        opt.map(|val| match val {
            StringOrNumber::Str(s) => s,
            StringOrNumber::Num(n) => n.to_string(),
        })
    })
}

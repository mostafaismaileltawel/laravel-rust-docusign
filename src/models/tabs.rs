//! DocuSign eSignature REST API v2.1 tab definitions.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Container holding all tab collections assigned to a recipient or template role.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Tabs {
    /// Signature tabs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sign_here_tabs: Vec<SignHereTab>,
    /// Initial tabs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub initial_here_tabs: Vec<InitialHereTab>,
    /// Date-signed tabs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub date_signed_tabs: Vec<BasicTab>,
    /// Free-text input tabs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub text_tabs: Vec<TextTab>,
    /// Numeric input tabs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub number_tabs: Vec<TextTab>,
    /// Numerical tabs (v2.1 locale-aware formatting).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub numerical_tabs: Vec<TextTab>,
    /// Checkbox tabs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub checkbox_tabs: Vec<CheckboxTab>,
    /// Radio group tabs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub radio_group_tabs: Vec<RadioGroupTab>,
    /// Dropdown list tabs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub list_tabs: Vec<ListTab>,
    /// Full-name auto-populated tabs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub full_name_tabs: Vec<BasicTab>,
    /// First-name auto-populated tabs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub first_name_tabs: Vec<BasicTab>,
    /// Last-name auto-populated tabs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub last_name_tabs: Vec<BasicTab>,
    /// Email auto-populated tabs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub email_tabs: Vec<BasicTab>,
    /// Recipient email address input tabs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub email_address_tabs: Vec<BasicTab>,
    /// Title tabs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub title_tabs: Vec<TextTab>,
    /// Company tabs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub company_tabs: Vec<TextTab>,
    /// Approve action tabs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub approve_tabs: Vec<ButtonTab>,
    /// Decline action tabs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub decline_tabs: Vec<ButtonTab>,
    /// Read-only note tabs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub note_tabs: Vec<TextTab>,
    /// Calculated formula tabs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub formula_tabs: Vec<FormulaTab>,
    /// Signer file attachment tabs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signer_attachment_tabs: Vec<BasicTab>,
    /// View / supplemental document acknowledgement tabs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub view_tabs: Vec<ButtonTab>,
    /// Freehand draw tabs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub draw_tabs: Vec<BasicTab>,
    /// Date input tabs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub date_tabs: Vec<TextTab>,
    /// ZIP/postal code tabs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub zip_tabs: Vec<TextTab>,
    /// SSN tabs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ssn_tabs: Vec<TextTab>,
    /// Notarize tabs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notarize_tabs: Vec<BasicTab>,
    /// Pre-fill tabs container.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prefill_tabs: Option<Value>,
    /// Forward-compatible unknown fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Positioning fields shared by anchor-based and coordinate-based tabs.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TabPosition {
    /// Target document ID (e.g. `"1"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub document_id: Option<String>,
    /// 1-indexed page number.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub page_number: Option<String>,
    /// Recipient ID owning this tab.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recipient_id: Option<String>,
    /// Unique tab ID.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tab_id: Option<String>,
    /// Label identifying the tab in form data.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tab_label: Option<String>,
    /// X coordinate on the page.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub x_position: Option<String>,
    /// Y coordinate on the page.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub y_position: Option<String>,
    /// Anchor text string used for auto-placement.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub anchor_string: Option<String>,
    /// Anchor units (`pixels`, `mms`, `cms`, `inches`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub anchor_units: Option<String>,
    /// Horizontal offset from the anchor string.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub anchor_x_offset: Option<String>,
    /// Vertical offset from the anchor string.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub anchor_y_offset: Option<String>,
    /// Ignore missing anchor strings rather than failing envelope creation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub anchor_ignore_if_not_present: Option<String>,
    /// Match anchor text case-sensitively.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub anchor_case_sensitive: Option<String>,
    /// Conditional parent label controlling tab visibility.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub conditional_parent_label: Option<String>,
    /// Conditional parent value activating this tab.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub conditional_parent_value: Option<String>,
}

/// Signature placement tab.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignHereTab {
    /// Positioning and identity metadata.
    #[serde(flatten)]
    pub position: TabPosition,
    /// Optional signature tab flag (`"true"` / `"false"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub optional: Option<String>,
    /// Scale percentage for the signature image.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scale_value: Option<String>,
    /// Stamp type (`signature`, `stamp`, etc.).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stamp_type: Option<String>,
    /// Additional DocuSign fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl SignHereTab {
    /// Construct a `SignHereTab` placed using an anchor string.
    #[must_use]
    pub fn anchor(anchor_string: impl Into<String>) -> Self {
        Self {
            position: TabPosition {
                anchor_string: Some(anchor_string.into()),
                anchor_units: Some("pixels".into()),
                anchor_ignore_if_not_present: Some("true".into()),
                ..TabPosition::default()
            },
            ..Self::default()
        }
    }

    /// Construct a `SignHereTab` placed at explicit page coordinates.
    #[must_use]
    pub fn at(
        document_id: impl Into<String>,
        page_number: impl Into<String>,
        x_position: impl Into<String>,
        y_position: impl Into<String>,
    ) -> Self {
        Self {
            position: TabPosition {
                document_id: Some(document_id.into()),
                page_number: Some(page_number.into()),
                x_position: Some(x_position.into()),
                y_position: Some(y_position.into()),
                ..TabPosition::default()
            },
            ..Self::default()
        }
    }
}

/// Initial-here tab.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InitialHereTab {
    /// Positioning and identity metadata.
    #[serde(flatten)]
    pub position: TabPosition,
    /// Optional flag (`"true"` / `"false"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub optional: Option<String>,
    /// Scale percentage.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scale_value: Option<String>,
    /// Additional DocuSign fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// General tab struct used for date-signed, full-name, email, SSN, ZIP, draw, and attachment tabs.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BasicTab {
    /// Positioning and identity metadata.
    #[serde(flatten)]
    pub position: TabPosition,
    /// Value returned by DocuSign (when completed or pre-filled).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    /// Required flag (`"true"` / `"false"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub required: Option<String>,
    /// Read-only flag (`"true"` / `"false"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub locked: Option<String>,
    /// Additional DocuSign fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Editable text, number, title, company, note, or date tab.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TextTab {
    /// Positioning and identity metadata.
    #[serde(flatten)]
    pub position: TabPosition,
    /// Current or initial tab value.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    /// Required flag (`"true"` / `"false"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub required: Option<String>,
    /// Read-only flag (`"true"` / `"false"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub locked: Option<String>,
    /// Width in pixels.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub width: Option<String>,
    /// Height in pixels.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub height: Option<String>,
    /// Maximum allowed character length.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_length: Option<String>,
    /// Regex validation pattern.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub validation_pattern: Option<String>,
    /// Message displayed when validation fails.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub validation_message: Option<String>,
    /// Font name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub font: Option<String>,
    /// Font size (e.g. `"size10"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub font_size: Option<String>,
    /// Tooltip text.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tooltip: Option<String>,
    /// Additional DocuSign fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Checkbox tab.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckboxTab {
    /// Positioning and identity metadata.
    #[serde(flatten)]
    pub position: TabPosition,
    /// Selected flag (`"true"` / `"false"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selected: Option<String>,
    /// Locked flag (`"true"` / `"false"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub locked: Option<String>,
    /// Tab group name for checkbox validation rules.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tab_group_labels: Option<Vec<String>>,
    /// Additional DocuSign fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Radio button group tab.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RadioGroupTab {
    /// Target document ID.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub document_id: Option<String>,
    /// Recipient ID.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recipient_id: Option<String>,
    /// Group name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group_name: Option<String>,
    /// Individual radio button items.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub radios: Vec<RadioTab>,
    /// Additional DocuSign fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Single option inside a [`RadioGroupTab`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RadioTab {
    /// 1-indexed page number.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub page_number: Option<String>,
    /// X coordinate.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub x_position: Option<String>,
    /// Y coordinate.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub y_position: Option<String>,
    /// Radio value returned in form data.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    /// Selected flag (`"true"` / `"false"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selected: Option<String>,
    /// Required flag (`"true"` / `"false"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub required: Option<String>,
    /// Locked flag (`"true"` / `"false"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub locked: Option<String>,
}

/// Dropdown list tab.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListTab {
    /// Positioning and identity metadata.
    #[serde(flatten)]
    pub position: TabPosition,
    /// Selectable list options.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub list_items: Vec<ListItem>,
    /// Currently selected value.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    /// Required flag (`"true"` / `"false"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub required: Option<String>,
    /// Locked flag (`"true"` / `"false"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub locked: Option<String>,
    /// Additional DocuSign fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Option item inside a [`ListTab`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListItem {
    /// Display text.
    pub text: String,
    /// Stored value.
    pub value: String,
    /// Pre-selected flag (`"true"` / `"false"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selected: Option<String>,
}

/// Action button tab (Approve, Decline, or View).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ButtonTab {
    /// Positioning and identity metadata.
    #[serde(flatten)]
    pub position: TabPosition,
    /// Text displayed on the button.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub button_text: Option<String>,
    /// Width in pixels.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub width: Option<String>,
    /// Height in pixels.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub height: Option<String>,
    /// Additional DocuSign fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Calculated formula tab.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FormulaTab {
    /// Positioning and identity metadata.
    #[serde(flatten)]
    pub position: TabPosition,
    /// Formula expression referencing other `tabLabel` values.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub formula: Option<String>,
    /// Decimal rounding places.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub round_decimal_places: Option<String>,
    /// Calculated value returned by DocuSign.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    /// Additional DocuSign fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

//! Public custom HOTP selectors; the source value stays in the native vault.

use rs_pass_model::{CustomField, CustomFieldId, Item};
use rs_pass_vault::CustomHotpField;
use serde::{Deserialize, Serialize};
use specta::Type;

use crate::error::{CommandResult, ErrorCode};

#[derive(Debug, Deserialize, Serialize, Type)]
#[serde(rename_all = "snake_case")]
pub enum CustomHotpSource {
    Id(String),
    Label(String),
}

impl CustomHotpSource {
    pub(crate) fn parse(&self) -> CommandResult<CustomHotpField<'_>> {
        match self {
            Self::Id(id) => id
                .parse::<CustomFieldId>()
                .map(CustomHotpField::Id)
                .map_err(|_| ErrorCode::InvalidInput.into()),
            Self::Label(label) if !label.is_empty() => Ok(CustomHotpField::Label(label)),
            Self::Label(_) => Err(ErrorCode::InvalidInput.into()),
        }
    }
}

pub(crate) fn custom_source(item: &Item, field: &CustomField) -> Option<CustomHotpSource> {
    Some(match CustomHotpField::for_field(item, field)? {
        CustomHotpField::Id(id) => CustomHotpSource::Id(id.to_string()),
        CustomHotpField::Label(label) => CustomHotpSource::Label(label.to_owned()),
    })
}

//! Cards: `credit-card` credential. Expiry is `YYYY-MM` in CXF, `MM/YYYY` in the model.

use credential_exchange_format::{
    Credential, CreditCardCredential, EditableFieldConcealedString, EditableFieldString,
    EditableFieldYearMonth,
};
use rs_pass_model::{Card, CustomField, CustomKind};

use super::fields::{field, parsed, value};
use crate::WarningKind;
use crate::draft::{Warnings, custom, secret_opt, text_opt};

/// Card plus `validFrom` as a custom field.
pub(super) fn from_cxf(c: &CreditCardCredential) -> (Card, Vec<CustomField>) {
    let expiry = value(c.expiry_date.as_ref()).map(|ym| match ym.split_once('-') {
        Some((year, month)) => format!("{month}/{year}"),
        None => ym,
    });
    let card = Card {
        holder: text_opt(value(c.full_name.as_ref()).as_deref()),
        number: secret_opt(value(c.number.as_ref()).as_deref()),
        brand: text_opt(value(c.card_type.as_ref()).as_deref()),
        expiry,
        cvv: secret_opt(value(c.verification_number.as_ref()).as_deref()),
        pin: secret_opt(value(c.pin.as_ref()).as_deref()),
        billing_address: None,
        dismissed: Vec::new(),
    };
    let extra = value(c.valid_from.as_ref())
        .map(|v| custom("Valid from", CustomKind::Text, &v))
        .into_iter()
        .collect();
    (card, extra)
}

pub(super) fn to_cxf(c: &Card, title: &str, warnings: &mut Warnings) -> Credential {
    let expiry = c.expiry.as_deref().and_then(|e| {
        let ym = e
            .split_once('/')
            .map(|(month, year)| format!("{year}-{month:0>2}"));
        let field = parsed::<EditableFieldYearMonth>("year-month", ym.as_deref());
        if field.is_none() {
            warnings.push(title, WarningKind::CardExpiryNotExported);
        }
        field
    });
    if c.billing_address.is_some() {
        warnings.push(title, WarningKind::BillingAddressNotExported);
    }
    let secret = |s: &Option<rs_pass_model::SecretText>| {
        field::<EditableFieldConcealedString>(s.as_ref().map(rs_pass_model::SecretText::expose))
    };
    Credential::CreditCard(Box::new(CreditCardCredential {
        number: secret(&c.number),
        full_name: field::<EditableFieldString>(c.holder.as_deref()),
        card_type: field::<EditableFieldString>(c.brand.as_deref()),
        verification_number: secret(&c.cvv),
        pin: secret(&c.pin),
        expiry_date: expiry,
        valid_from: None,
    }))
}

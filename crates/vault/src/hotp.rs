//! HOTP counter consumption: commit the next counter before releasing a code.

mod authority;

use rs_pass_model::{
    CustomField, CustomFieldId, CustomKind, IndexTier, Item, ItemId, ItemKind, SecretText,
};
use rs_pass_otp::HotpCode;
use rs_pass_sync_proto::hotp::CounterSource;

use crate::{Error, Result, Vault};

struct HotpUri<'a> {
    value: &'a mut SecretText,
    source: CounterSource,
}

impl<'a> HotpUri<'a> {
    fn builtin(value: &'a mut SecretText) -> Self {
        Self {
            value,
            source: CounterSource::Builtin,
        }
    }
}

fn custom_source(field: &CustomField) -> CounterSource {
    field
        .id
        .map_or(CounterSource::LegacyCustom, CounterSource::Custom)
}

/// Exact custom-field selection, checked against the latest item inside consumption's
/// write transaction. Duplicate matches across all custom fields are refused.
#[derive(Debug, Clone, Copy)]
pub enum CustomHotpField<'a> {
    Id(CustomFieldId),
    /// Nonempty, case-sensitive label without trimming; also works for legacy fields.
    Label(&'a str),
}

/// An explicit native picker selection. A later change between a site-bound login and
/// an unscoped item invalidates it even if a custom field retains its identifier.
#[derive(Debug, Clone, Copy)]
pub enum SelectedHotpField<'a> {
    Standalone,
    LoginCustom(CustomHotpField<'a>),
    OtherCustom(CustomHotpField<'a>),
}

impl<'a> CustomHotpField<'a> {
    /// An unambiguous selector for a valid HOTP field. UUIDs survive renames, while older
    /// items can select a nonempty exact label that occurs only once on the item.
    #[must_use]
    pub fn for_field(item: &Item, field: &'a CustomField) -> Option<Self> {
        if field.kind != CustomKind::Totp || !rs_pass_otp::is_hotp(&field.value).unwrap_or(false) {
            return None;
        }
        let selector = field.id.map_or(Self::Label(&field.label), Self::Id);
        let mut matches = item.custom.iter().filter(|other| selector.matches(other));
        (matches.next().is_some() && matches.next().is_none()).then_some(selector)
    }

    fn matches(self, field: &CustomField) -> bool {
        match self {
            Self::Id(id) => field.id == Some(id),
            Self::Label(label) => !label.is_empty() && field.label == label,
        }
    }
}

impl Vault {
    /// Consume the next HOTP code of an active standalone OTP item or login. The next
    /// counter is committed as an ordinary signed item revision before the code is returned.
    /// Only the current authority device can consume. A caller that loses the returned
    /// code still consumed it.
    ///
    /// # Errors
    /// [`Error::ReadOnly`], [`Error::NotMember`], [`Error::NotFound`] for missing or trashed
    /// items, [`Error::NoHotp`], [`Error::Otp`] for malformed or exhausted HOTP, and storage
    /// or crypto errors. Missing, unverified or restored authority returns no code,
    /// as does a failed commit. Cannot run inside a batch.
    pub fn consume_hotp(&mut self, id: ItemId) -> Result<HotpCode> {
        self.consume_hotp_with(id, "builtin", |item| {
            hotp_uri(&mut item.kind).ok_or(Error::NoHotp)
        })
    }

    /// Consume a built-in login HOTP field, checking the latest item kind inside the same
    /// transaction that commits its next counter. Standalone OTP items are refused.
    ///
    /// # Errors
    /// As [`Self::consume_hotp`], with [`Error::NoHotp`] for non-login items.
    pub fn consume_login_hotp(&mut self, id: ItemId) -> Result<HotpCode> {
        self.consume_hotp_with(id, "login", |item| {
            login_hotp_uri(&mut item.kind).ok_or(Error::NoHotp)
        })
    }

    /// Consume a login's built-in HOTP only while its latest URL rules match `url`.
    /// Matching and counter consumption share the same write transaction, including when
    /// another local session changed the login after suggestions were shown.
    ///
    /// # Errors
    /// As [`Self::consume_login_hotp`], plus [`Error::UrlMismatch`] when the latest login
    /// does not match the destination. A mismatch never consumes a counter.
    pub fn consume_login_hotp_for_url(&mut self, id: ItemId, url: &str) -> Result<HotpCode> {
        self.consume_hotp_with(id, "url", |item| {
            let tier = item.index_tier();
            if rs_pass_autofill::rank(url, std::slice::from_ref(&tier)).is_empty() {
                return Err(Error::UrlMismatch);
            }
            login_hotp_uri(&mut item.kind).ok_or(Error::NoHotp)
        })
    }

    /// Consume a login's built-in HOTP only while its latest URL rules match the exact
    /// Android app `package`. Matching and consumption share the same write transaction.
    ///
    /// # Errors
    /// As [`Self::consume_login_hotp`], plus [`Error::UrlMismatch`] when the latest login
    /// does not match the app. A mismatch never consumes a counter.
    pub fn consume_login_hotp_for_app(&mut self, id: ItemId, package: &str) -> Result<HotpCode> {
        self.consume_hotp_with(id, "app", |item| {
            let tier = item.index_tier();
            if rs_pass_autofill::rank_app(package, std::slice::from_ref(&tier)).is_empty() {
                return Err(Error::UrlMismatch);
            }
            login_hotp_uri(&mut item.kind).ok_or(Error::NoHotp)
        })
    }

    /// Consume one custom HOTP field on any active item, preserving all other fields.
    /// Selection and counter commit use the same transaction as [`Self::consume_hotp`].
    /// No fallback to a built-in field; only [`CustomKind::Totp`] can be consumed.
    ///
    /// # Errors
    /// As [`Self::consume_hotp`], with [`Error::NoHotp`] for missing, ambiguous or non-OTP
    /// custom fields, or an empty label. Invalid or exhausted URIs return [`Error::Otp`].
    pub fn consume_custom_hotp(
        &mut self,
        id: ItemId,
        field: CustomHotpField<'_>,
    ) -> Result<HotpCode> {
        self.consume_hotp_with(id, "custom", |item| {
            custom_hotp_uri(item, field).ok_or(Error::NoHotp)
        })
    }

    /// Consume a manually selected standalone or custom HOTP after native confirmation.
    /// A login's custom field still requires its latest URL rules to authorize the page.
    /// With no custom selector, only a standalone OTP item can be consumed.
    ///
    /// # Errors
    /// As [`Self::consume_custom_hotp`], plus [`Error::UrlMismatch`] if the login moved.
    pub fn consume_selected_hotp_for_url(
        &mut self,
        id: ItemId,
        field: SelectedHotpField<'_>,
        url: &str,
    ) -> Result<HotpCode> {
        self.consume_selected_hotp(id, field, |tier| {
            !rs_pass_autofill::rank(url, std::slice::from_ref(tier)).is_empty()
        })
    }

    /// As [`Self::consume_selected_hotp_for_url`] for an Android package.
    ///
    /// # Errors
    /// As [`Self::consume_selected_hotp_for_url`].
    pub fn consume_selected_hotp_for_app(
        &mut self,
        id: ItemId,
        field: SelectedHotpField<'_>,
        package: &str,
    ) -> Result<HotpCode> {
        self.consume_selected_hotp(id, field, |tier| {
            !rs_pass_autofill::rank_app(package, std::slice::from_ref(tier)).is_empty()
        })
    }

    fn consume_selected_hotp(
        &mut self,
        id: ItemId,
        field: SelectedHotpField<'_>,
        matches: impl FnOnce(&IndexTier) -> bool,
    ) -> Result<HotpCode> {
        self.consume_chosen_hotp(id, Some(field), |item| {
            !matches!(field, SelectedHotpField::LoginCustom(_)) || matches(&item.index_tier())
        })
    }

    /// Confirm the displayed identity and destination on the same live item
    /// whose counter is about to advance. `None` selects the built-in login HOTP.
    ///
    /// # Errors
    /// As for [`Self::consume_hotp`]. A refused choice returns [`Error::UrlMismatch`].
    pub fn consume_chosen_hotp(
        &mut self,
        id: ItemId,
        field: Option<SelectedHotpField<'_>>,
        accept: impl FnOnce(&Item) -> bool,
    ) -> Result<HotpCode> {
        let selection = if matches!(field, None | Some(SelectedHotpField::Standalone)) {
            "builtin"
        } else {
            "custom"
        };
        self.consume_hotp_with(id, selection, |item| {
            if !accept(item) {
                return Err(Error::UrlMismatch);
            }
            chosen_hotp_uri(item, field)
        })
    }

    fn consume_hotp_with(
        &mut self,
        id: ItemId,
        selection: &'static str,
        source: impl FnOnce(&mut Item) -> Result<HotpUri<'_>>,
    ) -> Result<HotpCode> {
        tracing::debug!(selection, "HOTP consumption started");
        let result = self.edit_active_state(id, |vault, state| {
            vault.check_hotp_authority(state)?;
            let mut hotp = state.hotp().cloned().unwrap_or_default();
            let uri = source(&mut state.item)?;
            let (code, next_uri, seed) =
                rs_pass_otp::hotp_next_with_floor(uri.value, |seed| hotp.floor(uri.source, seed))?;
            *uri.value = next_uri;
            hotp.advance(uri.source, &seed, code.counter + 1);
            state.set_hotp(Some(hotp));
            Ok(code)
        });
        match &result {
            Ok(_) => tracing::debug!(selection, "HOTP consumption succeeded"),
            Err(error) => tracing::warn!(
                selection,
                cause = crate::members::operation_log::cause(error),
                "HOTP consumption failed"
            ),
        }
        result
    }
}

fn chosen_hotp_uri<'a>(
    item: &'a mut Item,
    field: Option<SelectedHotpField<'_>>,
) -> Result<HotpUri<'a>> {
    let Some(field) = field else {
        return login_hotp_uri(&mut item.kind).ok_or(Error::NoHotp);
    };
    let source = match field {
        SelectedHotpField::Standalone => {
            return match &mut item.kind {
                ItemKind::Totp(otp) => Ok(HotpUri::builtin(&mut otp.uri)),
                _ => Err(Error::NoHotp),
            };
        }
        SelectedHotpField::LoginCustom(source) => {
            if !matches!(item.kind, ItemKind::Login(_)) {
                return Err(Error::UrlMismatch);
            }
            source
        }
        SelectedHotpField::OtherCustom(source) if !matches!(item.kind, ItemKind::Login(_)) => {
            source
        }
        SelectedHotpField::OtherCustom(_) => return Err(Error::NoHotp),
    };
    custom_hotp_uri(item, source).ok_or(Error::NoHotp)
}

fn custom_hotp_uri<'a>(item: &'a mut Item, source: CustomHotpField<'_>) -> Option<HotpUri<'a>> {
    let mut matches = item.custom.iter_mut().filter(|field| source.matches(field));
    match (matches.next(), matches.next()) {
        (Some(field), None) if field.kind == CustomKind::Totp => Some(HotpUri {
            source: custom_source(field),
            value: &mut field.value,
        }),
        _ => None,
    }
}

fn hotp_uri(kind: &mut ItemKind) -> Option<HotpUri<'_>> {
    match kind {
        ItemKind::Totp(otp) => Some(HotpUri::builtin(&mut otp.uri)),
        ItemKind::Login(login) => login.totp.as_mut().map(HotpUri::builtin),
        _ => None,
    }
}

fn login_hotp_uri(kind: &mut ItemKind) -> Option<HotpUri<'_>> {
    match kind {
        ItemKind::Login(login) => login.totp.as_mut().map(HotpUri::builtin),
        _ => None,
    }
}

#[cfg(test)]
mod tests;

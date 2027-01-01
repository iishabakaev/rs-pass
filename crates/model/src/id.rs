use minicbor::{CborLen, Decode, Encode};
use uuid::Uuid;

macro_rules! id {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Encode, Decode, CborLen)]
        #[cbor(transparent)]
        pub struct $name(#[cbor(n(0), with = "minicbor::bytes")] [u8; 16]);

        impl $name {
            /// Random v4 UUID.
            #[must_use]
            pub fn new_random() -> Self {
                Self(Uuid::new_v4().into_bytes())
            }

            #[must_use]
            pub const fn from_bytes(bytes: [u8; 16]) -> Self {
                Self(bytes)
            }

            #[must_use]
            pub const fn as_bytes(&self) -> &[u8; 16] {
                &self.0
            }
        }

        impl core::fmt::Display for $name {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                Uuid::from_bytes(self.0).fmt(f)
            }
        }

        impl core::str::FromStr for $name {
            type Err = uuid::Error;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Uuid::parse_str(s).map(|u| Self(u.into_bytes()))
            }
        }
    };
}

id!(
    /// Item identity, stable across edits and devices.
    ItemId
);
id!(
    /// Vault identity.
    VaultId
);
id!(
    /// Device identity; HLC tiebreak and record author.
    DeviceId
);
id!(
    /// Custom field identity within an item, stable across edits and reorders.
    CustomFieldId
);
id!(
    /// Server snapshot share identity.
    ShareId
);

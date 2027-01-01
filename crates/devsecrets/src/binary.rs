//! Whole-file mode for formats without structure: one value at path `[]`.
//!
//! ```text
//! rs-pass-file: 1
//! meta: <base64url>
//! data: ENC[rsp1,…]
//! ```

use crate::document::Document;
use crate::leaf::Scalar;
use crate::path::{Path, Segment};
use crate::{Error, Format, Result};

const MAGIC: &str = "rs-pass-file: 1";

pub(crate) struct BinaryDoc {
    meta: Option<String>,
    data: Scalar,
}

impl BinaryDoc {
    /// An encrypted container if it starts with the magic line, else plaintext bytes.
    pub(crate) fn parse(bytes: &[u8]) -> Self {
        let text = core::str::from_utf8(bytes)
            .ok()
            .filter(|t| t.starts_with(MAGIC));
        let field = |name: &str| {
            text?
                .lines()
                .find_map(|l| l.strip_prefix(name))
                .map(|v| v.trim().to_owned())
        };
        match (field("meta:"), field("data:")) {
            (Some(meta), Some(data)) => Self {
                meta: Some(meta),
                data: Scalar::Str(data),
            },
            _ => Self {
                meta: None,
                data: Scalar::Bytes(bytes.to_vec()),
            },
        }
    }
}

impl Document for BinaryDoc {
    fn leaves(&self) -> Vec<(Path, Scalar)> {
        vec![(Vec::new(), self.data.clone())]
    }

    fn set(&mut self, path: &[Segment], value: Scalar) -> Result<()> {
        if !path.is_empty() {
            return Err(Error::Unsupported(crate::path::show(path)));
        }
        self.data = value;
        Ok(())
    }

    fn meta(&self) -> Option<String> {
        self.meta.clone()
    }

    fn set_meta(&mut self, meta: Option<String>) {
        self.meta = meta;
    }

    fn to_bytes(&self) -> Result<Vec<u8>> {
        match (&self.meta, &self.data) {
            (None, Scalar::Bytes(b)) => Ok(b.clone()),
            (Some(meta), Scalar::Str(token)) => {
                Ok(format!("{MAGIC}\nmeta: {meta}\ndata: {token}\n").into_bytes())
            }
            _ => Err(Error::Parse {
                format: Format::Binary,
                reason: "inconsistent container".to_owned(),
            }),
        }
    }
}

//! CBOR bodies and error responses (`{0: code, 1?: head}`); messages never echo request bytes.

use axum::body::{Body, Bytes};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use rs_pass_diagnostics::Code;
use rs_pass_sync_proto::server::{self as wire, ErrorBody, ErrorCode, Head};

pub(crate) const ERROR_CODE_HEADER: &str = "x-rs-pass-error-code";

/// Failed request: wire error code, plus the current head for [`ErrorCode::Diverged`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ApiError {
    pub(crate) code: ErrorCode,
    head: Option<Head>,
}

pub(crate) type ApiResult<T> = Result<T, ApiError>;

impl ApiError {
    pub(crate) const fn new(code: ErrorCode) -> Self {
        Self { code, head: None }
    }

    pub(crate) const fn diverged(head: Head) -> Self {
        Self {
            code: ErrorCode::Diverged,
            head: Some(head),
        }
    }
}

impl From<ErrorCode> for ApiError {
    fn from(code: ErrorCode) -> Self {
        Self::new(code)
    }
}

/// Driver errors can contain user data. The request boundary logs only the stable code.
impl From<anyhow::Error> for ApiError {
    fn from(_error: anyhow::Error) -> Self {
        Self::new(ErrorCode::Internal)
    }
}

pub(crate) const fn status(code: ErrorCode) -> StatusCode {
    match code {
        ErrorCode::Invalid => StatusCode::BAD_REQUEST,
        ErrorCode::NotFound => StatusCode::NOT_FOUND,
        // Clients log in again on 401, so only session problems use it.
        ErrorCode::Unauthorized => StatusCode::UNAUTHORIZED,
        ErrorCode::Forbidden | ErrorCode::Revoked | ErrorCode::RegistrationRequired => {
            StatusCode::FORBIDDEN
        }
        ErrorCode::Diverged | ErrorCode::JoinConflict => StatusCode::CONFLICT,
        ErrorCode::Quota => StatusCode::INSUFFICIENT_STORAGE,
        ErrorCode::TooLarge => StatusCode::PAYLOAD_TOO_LARGE,
        ErrorCode::RateLimited => StatusCode::TOO_MANY_REQUESTS,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = ErrorBody {
            code: self.code,
            head: self.head,
        };
        let bytes = wire::encode(&body).unwrap_or_default();
        let diagnostic: Code = crate::diagnostics::code::api(self.code);
        let value = HeaderValue::try_from(diagnostic.to_string())
            .expect("server diagnostic codes are fixed ASCII tokens");
        let mut response = (status(self.code), cbor_type(), bytes).into_response();
        response.headers_mut().insert(ERROR_CODE_HEADER, value);
        response.extensions_mut().insert(diagnostic);
        response
    }
}

/// Extractor and method-routing failures must not echo malformed path or request bytes.
pub(crate) fn normalize_failure(response: Response) -> Response {
    let status = response.status();
    if (!status.is_client_error() && !status.is_server_error())
        || response.extensions().get::<Code>().is_some()
    {
        return response;
    }
    let code = match status {
        StatusCode::BAD_REQUEST
        | StatusCode::METHOD_NOT_ALLOWED
        | StatusCode::UNSUPPORTED_MEDIA_TYPE
        | StatusCode::UNPROCESSABLE_ENTITY => ErrorCode::Invalid,
        StatusCode::UNAUTHORIZED => ErrorCode::Unauthorized,
        StatusCode::FORBIDDEN => ErrorCode::Forbidden,
        StatusCode::NOT_FOUND => ErrorCode::NotFound,
        StatusCode::CONFLICT => ErrorCode::JoinConflict,
        StatusCode::PAYLOAD_TOO_LARGE => ErrorCode::TooLarge,
        StatusCode::TOO_MANY_REQUESTS => ErrorCode::RateLimited,
        StatusCode::INSUFFICIENT_STORAGE => ErrorCode::Quota,
        _ => ErrorCode::Internal,
    };
    let mut safe = ApiError::new(code).into_response();
    *safe.status_mut() = status;
    if let Some(allow) = response.headers().get(header::ALLOW) {
        safe.headers_mut().insert(header::ALLOW, allow.clone());
    }
    safe
}

fn cbor_type() -> [(header::HeaderName, HeaderValue); 1] {
    [(
        header::CONTENT_TYPE,
        HeaderValue::from_static(wire::CONTENT_TYPE),
    )]
}

/// CBOR response body with `200`.
#[derive(Debug)]
pub(crate) struct Cbor<T>(pub(crate) T);

impl<T: minicbor::Encode<()>> IntoResponse for Cbor<T> {
    fn into_response(self) -> Response {
        match wire::encode(&self.0) {
            Ok(bytes) => (cbor_type(), bytes).into_response(),
            Err(_) => ApiError::new(ErrorCode::Internal).into_response(),
        }
    }
}

/// Raw CBOR bytes (stored join file) with `status`.
pub(crate) fn cbor_bytes(status: StatusCode, bytes: Vec<u8>) -> Response {
    (status, cbor_type(), bytes).into_response()
}

/// Whole request body, at most `limit` bytes.
pub(crate) async fn read_body(body: Body, limit: usize) -> ApiResult<Bytes> {
    // Over the limit, or the client went away mid-body (it never sees the answer then).
    axum::body::to_bytes(body, limit)
        .await
        .map_err(|_| ApiError::new(ErrorCode::TooLarge))
}

pub(crate) fn decode<'b, T: minicbor::Decode<'b, ()>>(bytes: &'b [u8]) -> ApiResult<T> {
    wire::decode(bytes).map_err(|_| ApiError::new(ErrorCode::Invalid))
}

//! Classifies a failed source pull into a short, stable reason that a person can act on.
//!
//! The connector card only stores an error code, so the reason travels as the code itself.
//! A reason is derived from typed signals only (an HTTP status, a provider error code, the kind
//! of transport failure). It never carries a response body, a credential, a token or a key ID,
//! so the code is safe to store and show. Anything that cannot be classified keeps the
//! caller's existing generic code.
use std::fmt;

/// Why a source could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Reason {
    /// The provider did not accept the configured identity (wrong, expired or deleted secret,
    /// or a key ID and secret that do not belong together).
    CredentialsRejected,
    /// The identity was accepted but lacks a permission for this read.
    PermissionDenied,
    /// A configured resource (project, log group, workspace, flow log) does not exist.
    ResourceNotFound,
    /// The provider throttled the reads.
    RateLimited,
    /// The provider could not be reached (DNS, connection or timeout).
    Unreachable,
}

impl Reason {
    /// The stable error code stored as the connector's last error.
    pub(crate) const fn code(self) -> &'static str {
        match self {
            Self::CredentialsRejected => "source_credentials_rejected",
            Self::PermissionDenied => "source_permission_denied",
            Self::ResourceNotFound => "source_resource_not_found",
            Self::RateLimited => "source_rate_limited",
            Self::Unreachable => "source_unreachable",
        }
    }

    /// A reason from an HTTP status alone. 403 is read as a permission failure; providers that
    /// also use 403 for rejected signatures are refined by [`Reason::from_aws_code`].
    pub(crate) fn from_status(status: reqwest::StatusCode) -> Option<Self> {
        match status.as_u16() {
            401 => Some(Self::CredentialsRejected),
            403 => Some(Self::PermissionDenied),
            404 => Some(Self::ResourceNotFound),
            429 => Some(Self::RateLimited),
            _ => None,
        }
    }

    /// A reason from an AWS error code (`x-amzn-ErrorType`, an XML `<Code>`, or an SDK error).
    /// AWS returns 403 both for a rejected signature and for a denied action, so the code decides.
    pub(crate) fn from_aws_code(code: &str) -> Option<Self> {
        // `x-amzn-ErrorType` may carry a `:<uri>` suffix, and some services prefix a namespace.
        let code = code.split(':').next().unwrap_or(code);
        let code = code.rsplit('#').next().unwrap_or(code);
        match code {
            "SignatureDoesNotMatch"
            | "InvalidSignatureException"
            | "IncompleteSignature"
            | "InvalidClientTokenId"
            | "UnrecognizedClientException"
            | "InvalidAccessKeyId"
            | "MissingAuthenticationToken"
            | "ExpiredToken"
            | "ExpiredTokenException"
            | "NotAuthorized"
            | "AuthFailure" => Some(Self::CredentialsRejected),
            "AccessDenied"
            | "AccessDeniedException"
            | "UnauthorizedOperation"
            | "AuthorizationError"
            | "OptInRequired" => Some(Self::PermissionDenied),
            "ResourceNotFoundException"
            | "NoSuchEntity"
            | "NotFoundException"
            | "NoSuchBucket"
            | "NoSuchKey" => Some(Self::ResourceNotFound),
            "ThrottlingException"
            | "Throttling"
            | "TooManyRequestsException"
            | "SlowDown"
            | "RequestLimitExceeded" => Some(Self::RateLimited),
            _ => None,
        }
    }
}

/// A pull failure with a known reason. Its message is written by Tally, never by the provider.
#[derive(Debug)]
pub(crate) struct Classified {
    reason: Reason,
    message: String,
}

impl fmt::Display for Classified {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{} ({})", self.message, self.reason.code())
    }
}

impl std::error::Error for Classified {}

/// Builds an error that carries `reason`, or a plain error when there is none.
pub(crate) fn error(reason: Option<Reason>, message: impl Into<String>) -> anyhow::Error {
    let message = message.into();
    match reason {
        Some(reason) => anyhow::Error::new(Classified { reason, message }),
        None => anyhow::Error::msg(message),
    }
}

/// The failure of a sent request: a connection or timeout failure is `Unreachable`.
pub(crate) fn transport(error: &reqwest::Error, message: impl Into<String>) -> anyhow::Error {
    self::error(transport_reason(error), message)
}

fn transport_reason(error: &reqwest::Error) -> Option<Reason> {
    if let Some(status) = error.status() {
        return Reason::from_status(status);
    }
    (error.is_connect() || error.is_timeout()).then_some(Reason::Unreachable)
}

/// A non-success AWS response: the `x-amzn-ErrorType` header decides, else the status.
pub(crate) fn aws_response(
    status: reqwest::StatusCode,
    headers: &reqwest::header::HeaderMap,
    message: impl Into<String>,
) -> anyhow::Error {
    let reason = headers
        .get("x-amzn-errortype")
        .and_then(|value| value.to_str().ok())
        .and_then(Reason::from_aws_code)
        .or_else(|| Reason::from_status(status));
    error(reason, message)
}

/// The `<Code>` of an AWS query-protocol (XML) error body, read only to classify it.
pub(crate) fn aws_xml_code(body: &[u8]) -> Option<Reason> {
    let body = std::str::from_utf8(body).ok()?;
    let start = body.find("<Code>")? + "<Code>".len();
    let end = start + body[start..].find("</Code>")?;
    Reason::from_aws_code(body[start..end].trim())
}

/// A failed AWS SDK call: the service error code decides; dispatch and timeout failures are
/// `Unreachable`.
pub(crate) fn aws_sdk<E, R>(
    error: &aws_sdk_sts::error::SdkError<E, R>,
    message: impl Into<String>,
) -> anyhow::Error
where
    E: aws_sdk_sts::error::ProvideErrorMetadata,
{
    use aws_sdk_sts::error::SdkError;
    let reason = match error {
        SdkError::DispatchFailure(_) | SdkError::TimeoutError(_) => Some(Reason::Unreachable),
        SdkError::ServiceError(service) => service.err().code().and_then(Reason::from_aws_code),
        _ => None,
    };
    self::error(reason, message)
}

/// A failed Azure token request. An answer from Microsoft Entra ID (for example AADSTS7000215,
/// an invalid client secret) means the identity was rejected; an I/O failure means Entra ID
/// could not be reached.
pub(crate) fn azure_token(error: &azure_core::Error, message: impl Into<String>) -> anyhow::Error {
    use azure_core::error::ErrorKind;
    let inner = error.downcast_ref::<azure_core::Error>().unwrap_or(error);
    let reason = match (error.kind(), inner.kind()) {
        (
            _,
            ErrorKind::HttpResponse {
                status: azure_core::http::StatusCode::TooManyRequests,
                ..
            },
        ) => Some(Reason::RateLimited),
        (_, ErrorKind::HttpResponse { status, .. }) if status.is_server_error() => None,
        (_, ErrorKind::HttpResponse { .. }) => Some(Reason::CredentialsRejected),
        (ErrorKind::Io, _) | (_, ErrorKind::Io) => Some(Reason::Unreachable),
        _ => None,
    };
    self::error(reason, message)
}

/// A failed Google service-account token request. `gcp_auth` reports an answer from the token
/// endpoint (for example `invalid_grant`, "Invalid JWT Signature" for a deleted key) as a plain
/// string, and a transport failure as `Other`.
pub(crate) fn gcp_token(error: &gcp_auth::Error, message: impl Into<String>) -> anyhow::Error {
    let reason = match error {
        gcp_auth::Error::Str("token request failed") => Some(Reason::CredentialsRejected),
        gcp_auth::Error::Other("HTTP request failed", _) | gcp_auth::Error::Http(..) => {
            Some(Reason::Unreachable)
        }
        _ => None,
    };
    self::error(reason, message)
}

/// The reason anywhere in an error chain, including a `reqwest` status or transport error.
pub(crate) fn reason(error: &anyhow::Error) -> Option<Reason> {
    error.chain().find_map(|cause| {
        cause
            .downcast_ref::<Classified>()
            .map(|classified| classified.reason)
            .or_else(|| {
                cause
                    .downcast_ref::<reqwest::Error>()
                    .and_then(transport_reason)
            })
    })
}

/// The code to store for a failed pull: the classified reason, else `fallback`.
pub(crate) fn code(error: &anyhow::Error, fallback: &'static str) -> &'static str {
    reason(error).map_or(fallback, Reason::code)
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqwest::StatusCode;
    use reqwest::header::{HeaderMap, HeaderValue};

    #[test]
    fn aws_signature_and_key_failures_are_rejected_credentials_not_permissions() {
        for code in [
            "SignatureDoesNotMatch",
            "InvalidClientTokenId",
            "UnrecognizedClientException",
            "InvalidSignatureException",
            "ExpiredTokenException",
            "UnrecognizedClientException:http://internal.amazon.com/coral/com.amazon.coral.service/",
        ] {
            assert_eq!(
                Reason::from_aws_code(code),
                Some(Reason::CredentialsRejected),
                "{code}"
            );
        }
        assert_eq!(
            Reason::from_aws_code("AccessDeniedException"),
            Some(Reason::PermissionDenied)
        );
        assert_eq!(
            Reason::from_aws_code("ResourceNotFoundException"),
            Some(Reason::ResourceNotFound)
        );
        assert_eq!(
            Reason::from_aws_code("ThrottlingException"),
            Some(Reason::RateLimited)
        );
        assert_eq!(Reason::from_aws_code("ValidationException"), None);
    }

    #[test]
    fn aws_403_is_decided_by_the_error_type_header() {
        let mut headers = HeaderMap::new();
        let denied = aws_response(StatusCode::FORBIDDEN, &headers, "AWS read failed");
        assert_eq!(code(&denied, "fallback"), "source_permission_denied");
        headers.insert(
            "x-amzn-errortype",
            HeaderValue::from_static("UnrecognizedClientException:"),
        );
        let rejected = aws_response(StatusCode::FORBIDDEN, &headers, "AWS read failed");
        assert_eq!(code(&rejected, "fallback"), "source_credentials_rejected");
    }

    #[test]
    fn aws_query_protocol_error_body_is_classified_by_its_code_only() {
        let body = br"<ErrorResponse><Error><Type>Sender</Type><Code>SignatureDoesNotMatch</Code><Message>The request signature we calculated does not match</Message></Error></ErrorResponse>";
        assert_eq!(aws_xml_code(body), Some(Reason::CredentialsRejected));
        assert_eq!(aws_xml_code(b"<html>not xml</html>"), None);
    }

    #[test]
    fn statuses_map_to_reasons_and_others_stay_generic() {
        assert_eq!(
            Reason::from_status(StatusCode::UNAUTHORIZED),
            Some(Reason::CredentialsRejected)
        );
        assert_eq!(
            Reason::from_status(StatusCode::NOT_FOUND),
            Some(Reason::ResourceNotFound)
        );
        assert_eq!(
            Reason::from_status(StatusCode::TOO_MANY_REQUESTS),
            Some(Reason::RateLimited)
        );
        assert_eq!(Reason::from_status(StatusCode::BAD_GATEWAY), None);
        let plain = anyhow::anyhow!("AWS VPC flow-log event had no message");
        assert_eq!(
            code(&plain, "cloud_network_pull_failed"),
            "cloud_network_pull_failed"
        );
    }

    #[test]
    fn reason_survives_added_context() {
        let error = error(
            Some(Reason::ResourceNotFound),
            "AWS flow-log group lookup failed",
        )
        .context("cloud network pull");
        assert_eq!(code(&error, "fallback"), "source_resource_not_found");
    }

    #[test]
    fn stored_code_never_carries_the_message_or_a_secret() {
        let secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
        let key_id = "AKIAIOSFODNN7EXAMPLE";
        let error = error(
            Some(Reason::CredentialsRejected),
            format!("AWS caller-identity request failed for {key_id} {secret}"),
        );
        let stored = code(&error, "cloud_network_pull_failed");
        assert_eq!(stored, "source_credentials_rejected");
        assert!(!stored.contains(secret) && !stored.contains(key_id));
        for reason in [
            Reason::CredentialsRejected,
            Reason::PermissionDenied,
            Reason::ResourceNotFound,
            Reason::RateLimited,
            Reason::Unreachable,
        ] {
            assert!(
                reason
                    .code()
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte == b'_')
            );
        }
    }

    #[test]
    fn google_token_endpoint_answer_is_rejected_credentials() {
        let rejected = gcp_token(
            &gcp_auth::Error::Str("token request failed"),
            "Google Cloud service-account authentication failed",
        );
        assert_eq!(code(&rejected, "fallback"), "source_credentials_rejected");
        let other = gcp_token(
            &gcp_auth::Error::Str("unexpected token shape"),
            "Google Cloud service-account authentication failed",
        );
        assert_eq!(code(&other, "fallback"), "fallback");
    }

    #[test]
    fn azure_entra_answer_is_rejected_credentials() {
        use azure_core::error::{Error, ErrorKind};
        use azure_core::http::StatusCode as AzureStatus;
        let inner = Error::with_message(
            ErrorKind::HttpResponse {
                status: AzureStatus::BadRequest,
                error_code: Some("7000215".into()),
                raw_response: None,
            },
            "AADSTS7000215: Invalid client secret.",
        );
        let outer = Error::new(ErrorKind::Credential, inner);
        let rejected = azure_token(&outer, "Azure service-principal authentication failed");
        assert_eq!(code(&rejected, "fallback"), "source_credentials_rejected");
        let unreachable = azure_token(
            &Error::with_message(ErrorKind::Io, "connection refused"),
            "Azure service-principal authentication failed",
        );
        assert_eq!(code(&unreachable, "fallback"), "source_unreachable");
    }
}

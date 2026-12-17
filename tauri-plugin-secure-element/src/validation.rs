use crate::Error;

/// Maximum allowed length for a key name (in bytes, not characters)
pub const MAX_KEY_NAME_LENGTH: usize = 64;

/// Maximum allowed size for data to be signed (in bytes)
/// Set to 1MB (1024 * 1024 bytes) - adjust as needed for your use case
pub const MAX_SIGN_DATA_SIZE: usize = 1024 * 1024;

/// Maximum allowed length for a public key filter (in characters)
pub const MAX_PUBLIC_KEY_FILTER_LENGTH: usize = 256;

/// Minimum allowed length for a public key filter (in characters)
pub const MIN_PUBLIC_KEY_FILTER_LENGTH: usize = 20;

/// Whether this platform can generate the requested key. Android supports every curve
/// and `require_hardware`. The others support only default P-256 and reject the rest
/// rather than ignore it: Swift, for one, decodes only keyName and authMode and would
/// silently make a P-256 key.
#[cfg(any(desktop, mobile))]
pub fn validate_generate_request(request: &crate::GenerateSecureKeyRequest) -> Result<(), Error> {
    use crate::{EcCurve, ErrorCode};
    if cfg!(target_os = "android") {
        return Ok(());
    }
    if request.curve != EcCurve::P256 {
        return Err(Error::platform(
            ErrorCode::Unsupported,
            "This platform supports P-256 only",
        ));
    }
    if request.require_hardware {
        return Err(Error::platform(
            ErrorCode::Unsupported,
            "requireHardware is only available on Android",
        ));
    }
    Ok(())
}

/// Rules:
/// - Must be between 1 and 64 bytes (UTF-8 encoded)
/// - Must contain only alphanumeric characters, hyphens, and underscores
/// - Must not be empty
pub fn validate_key_name(key_name: &str) -> Result<(), Error> {
    // Check minimum length
    if key_name.is_empty() {
        return Err(Error::Validation("Key name cannot be empty".to_string()));
    }

    // Check maximum length (in bytes, not characters)
    let byte_len = key_name.len();
    if byte_len > MAX_KEY_NAME_LENGTH {
        return Err(Error::Validation(format!(
            "Key name exceeds maximum length of {} bytes (got {} bytes)",
            MAX_KEY_NAME_LENGTH, byte_len
        )));
    }

    // Check character set: only alphanumeric, hyphens, and underscores
    // This prevents injection attacks and encoding issues
    if !key_name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(Error::Validation(
            "Key name must contain only alphanumeric characters, hyphens, and underscores"
                .to_string(),
        ));
    }

    Ok(())
}

/// Rules:
/// - Must not be empty
/// - Must not exceed MAX_SIGN_DATA_SIZE bytes
pub fn validate_sign_data_size(data: &[u8]) -> Result<(), Error> {
    // Check maximum size (in bytes)
    let data_len = data.len();
    if data_len > MAX_SIGN_DATA_SIZE {
        return Err(Error::Validation(format!(
            "Data to sign exceeds maximum size of {} bytes (got {} bytes)",
            MAX_SIGN_DATA_SIZE, data_len
        )));
    }
    if data_len == 0 {
        return Err(Error::Validation(
            "Data to sign cannot be empty".to_string(),
        ));
    }

    Ok(())
}

/// Longest accepted authentication-prompt reason, in characters.
///
/// Generous enough for a sentence explaining what is being approved, short
/// enough that it cannot be used to push the rest of a prompt off-screen or to
/// smuggle a wall of text past the user.
pub const MAX_SIGN_REASON_LENGTH: usize = 200;

/// Validates the caller-supplied authentication-prompt reason.
///
/// This string is rendered in an OS-owned security dialog, so it gets more
/// scrutiny than an ordinary argument. Rules:
/// - Must not be blank when supplied (a blank prompt is worse than the default,
///   which at least says something)
/// - Must not exceed [`MAX_SIGN_REASON_LENGTH`] characters
/// - Must not contain control characters, which can be used to blank out or
///   visually restructure the prompt text around it
///
/// Returns the trimmed string, so trailing whitespace never shifts the layout
/// of the dialog.
pub fn validate_sign_reason(reason: &str) -> Result<String, Error> {
    let trimmed = reason.trim();

    if trimmed.is_empty() {
        return Err(Error::Validation(
            "Authentication reason cannot be blank; omit it to use the default prompt".to_string(),
        ));
    }

    let length = trimmed.chars().count();
    if length > MAX_SIGN_REASON_LENGTH {
        return Err(Error::Validation(format!(
            "Authentication reason exceeds maximum length of {} characters (got {})",
            MAX_SIGN_REASON_LENGTH, length
        )));
    }

    if trimmed.chars().any(|c| c.is_control()) {
        return Err(Error::Validation(
            "Authentication reason must not contain control characters".to_string(),
        ));
    }

    Ok(trimmed.to_string())
}

/// Validates and normalizes a public key filter string.
/// Trims whitespace and checks length bounds.
/// The filter is only used for exact `==` comparison against known-good base64 strings,
/// so detailed base64 format validation is unnecessary.
pub fn validate_public_key_filter(public_key: &str) -> Result<String, Error> {
    let trimmed = public_key.trim();

    if trimmed.is_empty() {
        return Err(Error::Validation(
            "Public key filter cannot be empty".to_string(),
        ));
    }

    // Reject control characters (including NUL). A NUL byte would be silently
    // converted to a null pointer on the macOS FFI path, which Swift interprets
    // as "no filter" — returning all keys instead of none.
    if trimmed.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err(Error::Validation(
            "Public key filter contains invalid control characters".to_string(),
        ));
    }

    // len() counts bytes, not Unicode scalar values. For the intended input
    // (base64 ASCII), bytes and characters are equivalent, so this is correct.
    // Non-ASCII characters will also be rejected by any eventual exact-match
    // comparison against plugin-generated base64, but are not rejected here —
    // see the comment on validate_public_key_filter for why strict format
    // validation is intentionally omitted.
    if trimmed.len() < MIN_PUBLIC_KEY_FILTER_LENGTH {
        return Err(Error::Validation(format!(
            "Public key filter is too short (minimum {} characters, got {})",
            MIN_PUBLIC_KEY_FILTER_LENGTH,
            trimmed.len()
        )));
    }

    if trimmed.len() > MAX_PUBLIC_KEY_FILTER_LENGTH {
        return Err(Error::Validation(format!(
            "Public key filter exceeds maximum length of {} characters (got {})",
            MAX_PUBLIC_KEY_FILTER_LENGTH,
            trimmed.len()
        )));
    }

    Ok(trimmed.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(all(any(desktop, mobile), not(target_os = "android")))]
    #[test]
    fn non_android_backends_accept_only_default_p256() {
        use crate::{EcCurve, ErrorCode, GenerateSecureKeyRequest};
        let request = |curve, require_hardware| GenerateSecureKeyRequest {
            key_name: "key".into(),
            curve,
            require_hardware,
            ..Default::default()
        };
        assert!(validate_generate_request(&request(EcCurve::P256, false)).is_ok());
        for (curve, require_hardware) in [
            (EcCurve::P384, false),
            (EcCurve::P521, false),
            (EcCurve::P256, true),
        ] {
            let err = validate_generate_request(&request(curve, require_hardware)).unwrap_err();
            assert_eq!(err.code(), ErrorCode::Unsupported);
        }
    }

    #[test]
    fn test_valid_key_names() {
        assert!(validate_key_name("my-key").is_ok());
        assert!(validate_key_name("my_key").is_ok());
        assert!(validate_key_name("key123").is_ok());
        assert!(validate_key_name("a").is_ok());
        assert!(validate_key_name(&"a".repeat(64)).is_ok());
    }

    #[test]
    fn test_invalid_key_names() {
        // Empty
        assert!(validate_key_name("").is_err());

        // Too long
        assert!(validate_key_name(&"a".repeat(65)).is_err());

        // Invalid characters
        assert!(validate_key_name("key with spaces").is_err());
        assert!(validate_key_name("key@name").is_err());
        assert!(validate_key_name("key.name").is_err());
        assert!(validate_key_name("key/name").is_err());
        assert!(validate_key_name("key\\name").is_err());
        assert!(validate_key_name("key name").is_err());

        // Unicode characters (even if they look safe)
        assert!(validate_key_name("key-ñame").is_err());
        assert!(validate_key_name("key-名字").is_err());
    }

    #[test]
    fn test_key_name_length_in_bytes() {
        // Test that length is measured in bytes, not characters
        // "ñ" is 2 bytes in UTF-8, but we should reject it anyway due to character validation
        assert!(validate_key_name("ñ").is_err());

        // Test maximum length with ASCII (1 byte per char)
        let max_ascii = "a".repeat(64);
        assert!(validate_key_name(&max_ascii).is_ok());

        // Test that 65 ASCII characters fails
        let too_long = "a".repeat(65);
        assert!(validate_key_name(&too_long).is_err());
    }

    #[test]
    fn sign_reason_accepts_a_normal_explanation() {
        assert_eq!(
            validate_sign_reason("Approve transfer of 5 XCH to alice").unwrap(),
            "Approve transfer of 5 XCH to alice"
        );
    }

    #[test]
    fn sign_reason_is_trimmed_so_prompts_render_consistently() {
        assert_eq!(
            validate_sign_reason("  Approve login  ").unwrap(),
            "Approve login"
        );
    }

    #[test]
    fn sign_reason_rejects_blank_input() {
        // A blank prompt is worse than the default, which at least says something.
        assert!(validate_sign_reason("").is_err());
        assert!(validate_sign_reason("   ").is_err());
    }

    #[test]
    fn sign_reason_rejects_overlong_input() {
        let at_limit = "a".repeat(MAX_SIGN_REASON_LENGTH);
        assert!(validate_sign_reason(&at_limit).is_ok());

        let too_long = "a".repeat(MAX_SIGN_REASON_LENGTH + 1);
        assert!(validate_sign_reason(&too_long).is_err());
    }

    /// The reason is rendered inside an OS-owned security dialog, so newlines
    /// and other control characters — which could push the real prompt text out
    /// of view or visually restructure it — are refused rather than stripped.
    #[test]
    fn sign_reason_rejects_control_characters() {
        assert!(validate_sign_reason("Approve\nSomething else entirely").is_err());
        assert!(validate_sign_reason("Approve\u{0}login").is_err());
        assert!(validate_sign_reason("Approve\rlogin").is_err());
    }

    /// Character count, not byte count: a reason of 200 accented letters is 200
    /// glyphs in the dialog regardless of its UTF-8 length.
    #[test]
    fn sign_reason_limit_counts_characters_not_bytes() {
        let multibyte = "é".repeat(MAX_SIGN_REASON_LENGTH);
        assert!(multibyte.len() > MAX_SIGN_REASON_LENGTH);
        assert!(validate_sign_reason(&multibyte).is_ok());
    }

    #[test]
    fn test_valid_sign_data_sizes() {
        // Small data
        assert!(validate_sign_data_size(&[0u8; 1]).is_ok());
        assert!(validate_sign_data_size(&[0u8; 100]).is_ok());

        // Maximum size
        let max_data = vec![0u8; MAX_SIGN_DATA_SIZE];
        assert!(validate_sign_data_size(&max_data).is_ok());
    }

    #[test]
    fn test_invalid_sign_data_sizes() {
        // Empty data is not allowed
        assert!(validate_sign_data_size(&[]).is_err());

        // Data exceeding maximum size
        let too_large = vec![0u8; MAX_SIGN_DATA_SIZE + 1];
        assert!(validate_sign_data_size(&too_large).is_err());

        // Very large data
        let very_large = vec![0u8; 10 * 1024 * 1024]; // 10MB
        assert!(validate_sign_data_size(&very_large).is_err());
    }

    #[test]
    fn test_valid_public_key_filters() {
        assert!(validate_public_key_filter("dGVzdGtleTEyMzQ1Njc4OQ==").is_ok());
        assert!(validate_public_key_filter("dGVzdGtleTEyMzQ1Njc=").is_ok());
        // Non-base64-conformant strings (e.g. wrong padding, invalid length) are
        // intentionally accepted here. The filter is only used for exact equality
        // comparison against plugin-generated base64 output, so format validation
        // adds no security value — an invalid filter simply never matches.
        assert!(validate_public_key_filter(&"A".repeat(256)).is_ok());

        // Whitespace is trimmed and the cleaned string is returned
        assert_eq!(
            validate_public_key_filter("  dGVzdGtleTEyMzQ1Njc4OQ==  ").unwrap(),
            "dGVzdGtleTEyMzQ1Njc4OQ=="
        );
    }

    #[test]
    fn test_invalid_public_key_filters() {
        assert!(validate_public_key_filter("").is_err());
        assert!(validate_public_key_filter("   ").is_err());
        assert!(validate_public_key_filter("short").is_err());
        assert!(validate_public_key_filter(&"A".repeat(257)).is_err());

        // Control characters (including NUL) must be rejected — a NUL byte would
        // silently become "no filter" on the macOS FFI path.
        assert!(validate_public_key_filter("dGVzdA==\x00extra").is_err());
        assert!(validate_public_key_filter("dGVzdA==\x01extra").is_err());
        assert!(validate_public_key_filter("dGVzdA==\x1Fextra").is_err());
        assert!(validate_public_key_filter("dGVzdA==\x7Fextra").is_err());
    }
}

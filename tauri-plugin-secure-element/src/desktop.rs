use serde::de::DeserializeOwned;
use tauri::{plugin::PluginApi, AppHandle, Runtime};

use crate::models::*;

// macOS FFI bindings - using extern "C" for direct linking
#[cfg(target_os = "macos")]
extern "C" {
    fn secure_element_list_keys(
        key_name: *const std::ffi::c_char,
        public_key: *const std::ffi::c_char,
    ) -> *mut std::ffi::c_char;
    fn secure_element_check_support() -> *mut std::ffi::c_char;
    fn secure_element_generate_secure_key(
        key_name: *const std::ffi::c_char,
        auth_mode: *const std::ffi::c_char,
    ) -> *mut std::ffi::c_char;
    fn secure_element_sign_with_key(
        key_name: *const std::ffi::c_char,
        data_base64: *const std::ffi::c_char,
        reason: *const std::ffi::c_char,
    ) -> *mut std::ffi::c_char;
    fn secure_element_delete_key(
        key_name: *const std::ffi::c_char,
        public_key: *const std::ffi::c_char,
        auth_reason: *const std::ffi::c_char,
    ) -> *mut std::ffi::c_char;
}

/// Helper module for macOS FFI operations
#[cfg(target_os = "macos")]
mod ffi_helpers {
    use std::ffi::CStr;

    /// RAII guard for malloc'd pointers that automatically calls libc::free on drop.
    /// Ensures memory is freed even if a panic occurs during string conversion.
    pub struct MallocGuard(*mut std::ffi::c_char);

    impl MallocGuard {
        /// Creates a new guard that will free the pointer on drop.
        /// Returns None if the pointer is null.
        pub fn new(ptr: *mut std::ffi::c_char) -> Option<Self> {
            if ptr.is_null() {
                None
            } else {
                Some(Self(ptr))
            }
        }

        /// Returns the raw pointer for use with CStr functions.
        pub fn as_ptr(&self) -> *const std::ffi::c_char {
            self.0
        }
    }

    impl Drop for MallocGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    libc::free(self.0 as *mut libc::c_void);
                }
            }
        }
    }

    /// Converts an FFI C string pointer to a Rust String and frees the memory.
    /// The pointer must have been allocated by Swift using malloc/strdup.
    ///
    /// # Safety
    /// - `ptr` must be a valid, non-null pointer to a null-terminated C string
    /// - `ptr` must have been allocated by malloc (will be freed with libc::free)
    pub unsafe fn ffi_string_to_owned(ptr: *mut std::ffi::c_char) -> crate::Result<String> {
        let guard = MallocGuard::new(ptr)
            .ok_or_else(|| crate::Error::Io(std::io::Error::other("FFI call returned null")))?;

        // Convert to owned String - guard ensures ptr is freed even if this panics
        let s = CStr::from_ptr(guard.as_ptr())
            .to_str()
            .map_err(|_| {
                crate::Error::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "Invalid UTF-8 in FFI result",
                ))
            })?
            .to_string();

        if s.is_empty() {
            return Err(crate::Error::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "FFI call returned empty string",
            )));
        }

        Ok(s)
    }

    /// Maximum size of a JSON response from FFI (1MB).
    /// Prevents memory exhaustion from unexpectedly large responses.
    const MAX_FFI_RESPONSE_SIZE: usize = 1024 * 1024;

    /// Extracts an error from a parsed FFI response, if it carries one.
    ///
    /// The Swift layer emits `{"error": "...", "code": "..."}` (see `errorJson`
    /// in `swift/secure_element_ffi.swift`). The code is the part callers branch
    /// on; the message is generic in release builds. A response missing `code`
    /// still yields an error — an older Swift binary paired with this Rust core
    /// should degrade to `Internal`, not be mistaken for a success.
    pub fn ffi_error(value: &serde_json::Value) -> Option<crate::Error> {
        let message = value.get("error").and_then(|v| v.as_str())?;
        let code = value
            .get("code")
            .and_then(|v| v.as_str())
            .map(crate::ErrorCode::parse)
            .unwrap_or(crate::ErrorCode::Internal);
        Some(crate::Error::platform(code, message))
    }

    /// Parses a JSON response from FFI, checking for error field first.
    /// Returns the parsed response or an error if the JSON contains an "error" field.
    pub fn parse_ffi_response<T: serde::de::DeserializeOwned>(json: &str) -> crate::Result<T> {
        if json.len() > MAX_FFI_RESPONSE_SIZE {
            return Err(crate::Error::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "FFI response exceeds maximum allowed size",
            )));
        }

        // First check if response contains an error
        let value: serde_json::Value = serde_json::from_str(json).map_err(|e| {
            crate::Error::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("Failed to parse JSON: {}", e),
            ))
        })?;

        if let Some(error) = ffi_error(&value) {
            return Err(error);
        }

        // Now deserialize to the expected type
        serde_json::from_str(json).map_err(|e| {
            crate::Error::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("Failed to deserialize response: {}", e),
            ))
        })
    }

    /// Converts an optional String to a CString, returning the pointer and keeping the CString alive.
    /// Returns (null pointer, None) if the input is None or contains null bytes.
    pub fn optional_to_cstring(
        s: Option<&String>,
    ) -> (*const std::ffi::c_char, Option<std::ffi::CString>) {
        match s {
            Some(s) => match std::ffi::CString::new(s.as_str()) {
                Ok(cstr) => {
                    let ptr = cstr.as_ptr();
                    (ptr, Some(cstr))
                }
                Err(_) => (std::ptr::null(), None),
            },
            None => (std::ptr::null(), None),
        }
    }

    /// These marshal raw FFI results into Rust values — no Secure Enclave call
    /// involved, so they run for real rather than as a link check.
    #[cfg(test)]
    mod tests {
        use super::*;
        use serde::Deserialize;

        /// Allocates a malloc'd, null-terminated C string the way Swift's FFI layer
        /// does, so `ffi_string_to_owned`'s `libc::free` on drop is exercised
        /// realistically instead of freeing Rust-allocator memory.
        fn malloc_cstring(s: &str) -> *mut std::ffi::c_char {
            let bytes = s.as_bytes();
            unsafe {
                let ptr = libc::malloc(bytes.len() + 1) as *mut std::ffi::c_char;
                assert!(!ptr.is_null());
                std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr as *mut u8, bytes.len());
                *ptr.add(bytes.len()) = 0;
                ptr
            }
        }

        #[test]
        fn malloc_guard_is_none_for_null_pointer() {
            assert!(MallocGuard::new(std::ptr::null_mut()).is_none());
        }

        #[test]
        fn malloc_guard_wraps_non_null_pointer() {
            let ptr = malloc_cstring("hello");
            let guard = MallocGuard::new(ptr).unwrap();
            assert_eq!(guard.as_ptr(), ptr);
            // Dropping frees the pointer via libc::free; nothing to assert beyond
            // "it doesn't crash" (the point of the guard).
        }

        #[test]
        fn ffi_string_to_owned_converts_and_frees() {
            let ptr = malloc_cstring("hello world");
            let result = unsafe { ffi_string_to_owned(ptr) };
            assert_eq!(result.unwrap(), "hello world");
        }

        #[test]
        fn ffi_string_to_owned_rejects_null() {
            let result = unsafe { ffi_string_to_owned(std::ptr::null_mut()) };
            assert!(result.is_err());
        }

        #[test]
        fn ffi_string_to_owned_rejects_empty_string() {
            let ptr = malloc_cstring("");
            let result = unsafe { ffi_string_to_owned(ptr) };
            assert!(result.is_err());
        }

        #[derive(Deserialize, PartialEq, Debug)]
        struct Sample {
            value: String,
        }

        #[test]
        fn parse_ffi_response_deserializes_valid_json() {
            let parsed: Sample = parse_ffi_response(r#"{"value":"hi"}"#).unwrap();
            assert_eq!(
                parsed,
                Sample {
                    value: "hi".to_string()
                }
            );
        }

        #[test]
        fn parse_ffi_response_surfaces_error_field() {
            let result: crate::Result<Sample> = parse_ffi_response(r#"{"error":"boom"}"#);
            assert!(result.is_err());
        }

        #[test]
        fn parse_ffi_response_carries_the_swift_error_code() {
            let result: crate::Result<Sample> = parse_ffi_response(
                r#"{"error":"Authentication was cancelled","code":"userCancelled"}"#,
            );
            let err = result.unwrap_err();
            assert_eq!(err.code(), crate::ErrorCode::UserCancelled);
            assert_eq!(err.message(), "Authentication was cancelled");
        }

        /// An older Swift binary that predates codes must still fail — silently
        /// deserializing an error payload as a success would be far worse than
        /// reporting it as `Internal`.
        #[test]
        fn ffi_error_without_a_code_falls_back_to_internal() {
            let value: serde_json::Value = serde_json::from_str(r#"{"error":"boom"}"#).unwrap();
            let err = ffi_error(&value).unwrap();
            assert_eq!(err.code(), crate::ErrorCode::Internal);
        }

        #[test]
        fn ffi_error_is_none_for_a_success_payload() {
            let value: serde_json::Value = serde_json::from_str(r#"{"value":"hi"}"#).unwrap();
            assert!(ffi_error(&value).is_none());
        }

        #[test]
        fn ffi_error_maps_an_unknown_code_to_internal() {
            let value: serde_json::Value =
                serde_json::from_str(r#"{"error":"boom","code":"fromTheFuture"}"#).unwrap();
            assert_eq!(
                ffi_error(&value).unwrap().code(),
                crate::ErrorCode::Internal
            );
        }

        #[test]
        fn parse_ffi_response_rejects_malformed_json() {
            let result: crate::Result<Sample> = parse_ffi_response("not json");
            assert!(result.is_err());
        }

        #[test]
        fn parse_ffi_response_rejects_oversized_payload() {
            let huge = format!(r#"{{"value":"{}"}}"#, "a".repeat(MAX_FFI_RESPONSE_SIZE));
            let result: crate::Result<Sample> = parse_ffi_response(&huge);
            assert!(result.is_err());
        }

        #[test]
        fn optional_to_cstring_returns_null_for_none() {
            let (ptr, cstr) = optional_to_cstring(None);
            assert!(ptr.is_null());
            assert!(cstr.is_none());
        }

        #[test]
        fn optional_to_cstring_returns_pointer_for_some() {
            let s = "hello".to_string();
            let (ptr, cstr) = optional_to_cstring(Some(&s));
            assert!(!ptr.is_null());
            assert_eq!(cstr.unwrap().to_str().unwrap(), "hello");
        }

        #[test]
        fn optional_to_cstring_returns_null_for_interior_nul_byte() {
            let s = "bad\0value".to_string();
            let (ptr, cstr) = optional_to_cstring(Some(&s));
            assert!(ptr.is_null());
            assert!(cstr.is_none());
        }
    }
}

/// Fallback message for the deletion authentication prompt.
///
/// Hardcoded English, like the equivalent signing fallback — which is why
/// callers should supply their own already-localized `reason`.
#[cfg(any(target_os = "macos", target_os = "windows"))]
const DEFAULT_DELETE_PROMPT: &str = "Authenticate to delete a secure key";

/// Picks the message to show in the deletion prompt.
#[cfg(any(target_os = "macos", target_os = "windows"))]
fn resolve_delete_prompt(reason: Option<&str>) -> String {
    reason.unwrap_or(DEFAULT_DELETE_PROMPT).to_string()
}

/// Builds the C string that tells the Swift side to authenticate before deleting.
///
/// `Ok(None)` means "do not authenticate" (a NULL pointer on the Swift side),
/// so it is returned only when `require_auth` is false. A prompt that cannot be
/// encoded must never degrade to that: it fails closed instead.
#[cfg(target_os = "macos")]
fn delete_auth_reason(
    require_auth: bool,
    reason: Option<&str>,
) -> crate::Result<Option<std::ffi::CString>> {
    if !require_auth {
        return Ok(None);
    }
    std::ffi::CString::new(resolve_delete_prompt(reason))
        .map(Some)
        .map_err(|_| crate::Error::Validation("Authentication reason contains a NUL byte".into()))
}

#[cfg(target_os = "macos")]
#[derive(serde::Deserialize)]
struct SignFfiResponse {
    signature: String,
}

#[cfg(target_os = "macos")]
#[derive(serde::Deserialize)]
struct DeleteFfiResponse {
    success: bool,
}

#[cfg(target_os = "windows")]
use crate::windows;

pub fn init<R: Runtime, C: DeserializeOwned>(
    app: &AppHandle<R>,
    _api: PluginApi<R, C>,
) -> crate::Result<SecureElement<R>> {
    Ok(SecureElement(app.clone()))
}

/// Access to the secure-element APIs.
pub struct SecureElement<R: Runtime>(AppHandle<R>);

impl<R: Runtime> SecureElement<R> {
    /// Gets the application identifier for key scoping
    #[cfg(target_os = "windows")]
    fn get_app_id(&self) -> String {
        self.0.config().identifier.clone()
    }
}

impl<R: Runtime> SecureElement<R> {
    pub fn ping(&self, payload: PingRequest) -> crate::Result<PingResponse> {
        Ok(PingResponse {
            value: payload.value,
        })
    }

    /// Gets the HWND to parent the Windows Hello prompt to.
    ///
    /// Prefers the currently focused window (the one the user is interacting
    /// with), then a window conventionally labeled `"main"`, then any window.
    /// `webview_windows()` returns a `HashMap`, so iteration order is otherwise
    /// nondeterministic and the modal could attach to the wrong window in
    /// multi-window apps.
    #[cfg(target_os = "windows")]
    fn get_main_window_hwnd(&self) -> Option<isize> {
        use raw_window_handle::HasWindowHandle;
        use tauri::Manager;

        let webview_windows = self.0.webview_windows();
        let window = webview_windows
            .values()
            .find(|w| w.is_focused().unwrap_or(false))
            .or_else(|| webview_windows.get("main"))
            .or_else(|| webview_windows.values().next())?;
        let handle = window.window_handle().ok()?;
        windows::hwnd_from_raw(handle.as_raw())
    }

    pub fn generate_secure_key(
        &self,
        payload: GenerateSecureKeyRequest,
    ) -> crate::Result<GenerateSecureKeyResponse> {
        crate::validation::validate_generate_request(&payload)?;
        self.create_platform_key(payload)
    }

    fn create_platform_key(
        &self,
        payload: GenerateSecureKeyRequest,
    ) -> crate::Result<GenerateSecureKeyResponse> {
        #[cfg(target_os = "macos")]
        {
            use std::ffi::CString;

            let key_name_cstr = CString::new(payload.key_name.as_str()).map_err(|e| {
                crate::Error::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("Invalid key_name: {}", e),
                ))
            })?;

            let auth_mode_str = match payload.auth_mode {
                crate::models::AuthenticationMode::None => "none",
                crate::models::AuthenticationMode::PinOrBiometric => "pinOrBiometric",
                crate::models::AuthenticationMode::BiometricOnly => "biometricOnly",
            };
            let auth_mode_cstr = CString::new(auth_mode_str).map_err(|e| {
                crate::Error::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("Invalid auth_mode: {}", e),
                ))
            })?;

            let result_ptr = unsafe {
                secure_element_generate_secure_key(key_name_cstr.as_ptr(), auth_mode_cstr.as_ptr())
            };

            let json = unsafe { ffi_helpers::ffi_string_to_owned(result_ptr)? };
            ffi_helpers::parse_ffi_response(&json)
        }
        #[cfg(target_os = "windows")]
        {
            use base64::Engine;

            let app_id = self.get_app_id();

            // Create the key with the appropriate provider based on auth mode
            let key = windows::create_key(&app_id, &payload.key_name, &payload.auth_mode)?;

            // Export the public key
            let public_key_bytes = windows::export_public_key(&key)?;
            let public_key = base64::engine::general_purpose::STANDARD.encode(&public_key_bytes);

            // Reflect the actual TPM backing tier (discrete, integrated, or firmware)
            let backing = windows::get_secure_element_capabilities().strongest;

            Ok(GenerateSecureKeyResponse {
                key_name: payload.key_name,
                public_key,
                backing,
            })
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        {
            let _ = payload;
            Err(crate::Error::Io(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "Secure element not available on this platform",
            )))
        }
    }

    pub fn list_keys(&self, payload: ListKeysRequest) -> crate::Result<ListKeysResponse> {
        #[cfg(target_os = "macos")]
        {
            let (key_name_ptr, _key_name_cstr_guard) =
                ffi_helpers::optional_to_cstring(payload.key_name.as_ref());
            let (public_key_ptr, _public_key_cstr_guard) =
                ffi_helpers::optional_to_cstring(payload.public_key.as_ref());

            let result_ptr = unsafe { secure_element_list_keys(key_name_ptr, public_key_ptr) };

            let json = unsafe { ffi_helpers::ffi_string_to_owned(result_ptr)? };
            ffi_helpers::parse_ffi_response(&json)
        }
        #[cfg(target_os = "windows")]
        {
            let app_id = self.get_app_id();

            // List keys from both providers
            let keys = windows::list_keys(
                &app_id,
                payload.key_name.as_deref(),
                payload.public_key.as_deref(),
            )?;

            Ok(ListKeysResponse { keys })
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        {
            let _ = payload;
            Err(crate::Error::Io(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "Secure element not available on this platform",
            )))
        }
    }

    pub fn sign_with_key(&self, payload: SignWithKeyRequest) -> crate::Result<SignWithKeyResponse> {
        #[cfg(target_os = "macos")]
        {
            use base64::Engine;
            use std::ffi::CString;

            let key_name_cstr = CString::new(payload.key_name.as_str()).map_err(|e| {
                crate::Error::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("Invalid key_name: {}", e),
                ))
            })?;

            let data_base64 = base64::engine::general_purpose::STANDARD.encode(&payload.data);
            let data_base64_cstr = CString::new(data_base64.as_str()).map_err(|e| {
                crate::Error::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("Invalid data: {}", e),
                ))
            })?;

            // A null reason tells the Swift side to use its default prompt.
            let (reason_ptr, _reason_cstr_guard) =
                ffi_helpers::optional_to_cstring(payload.reason.as_ref());

            let result_ptr = unsafe {
                secure_element_sign_with_key(
                    key_name_cstr.as_ptr(),
                    data_base64_cstr.as_ptr(),
                    reason_ptr,
                )
            };

            let json = unsafe { ffi_helpers::ffi_string_to_owned(result_ptr)? };

            let response: SignFfiResponse = ffi_helpers::parse_ffi_response(&json)?;

            let signature = base64::engine::general_purpose::STANDARD
                .decode(&response.signature)
                .map_err(|e| {
                    crate::Error::Io(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!("Failed to decode signature: {}", e),
                    ))
                })?;

            Ok(SignWithKeyResponse { signature })
        }
        #[cfg(target_os = "windows")]
        {
            let app_id = self.get_app_id();

            // Open the key and detect which provider it's from
            let (key, provider_type) = windows::open_key_auto(&app_id, &payload.key_name)?;

            // Hash the data first (NCrypt expects pre-hashed data for ECDSA)
            let hash = windows::sha256_hash(&payload.data)?;

            // Sign the hash - use Windows Hello for NGC keys
            let signature = match provider_type {
                windows::KeyProviderType::Ngc => {
                    // Get HWND for Windows Hello dialog parenting
                    let hwnd = self.get_main_window_hwnd();
                    windows::sign_hash_with_window(&key, &hash, hwnd, payload.reason.as_deref())?
                }
                windows::KeyProviderType::Tpm => {
                    // Silent signing for TPM keys
                    windows::sign_hash(&key, &hash)?
                }
            };

            Ok(SignWithKeyResponse { signature })
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        {
            let _ = payload;
            Err(crate::Error::Io(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "Secure element not available on this platform",
            )))
        }
    }

    pub fn delete_key(&self, payload: DeleteKeyRequest) -> crate::Result<DeleteKeyResponse> {
        #[cfg(target_os = "macos")]
        {
            let (key_name_ptr, _key_name_cstr_guard) =
                ffi_helpers::optional_to_cstring(payload.key_name.as_ref());
            let (public_key_ptr, _public_key_cstr_guard) =
                ffi_helpers::optional_to_cstring(payload.public_key.as_ref());

            // A non-null reason is what tells the Swift side to authenticate
            // first; null means "delete without prompting", the default.
            let auth_reason = delete_auth_reason(payload.require_auth, payload.reason.as_deref())?;
            let auth_reason_ptr = auth_reason
                .as_ref()
                .map_or(std::ptr::null(), |c| c.as_ptr());

            let result_ptr =
                unsafe { secure_element_delete_key(key_name_ptr, public_key_ptr, auth_reason_ptr) };

            let json = unsafe { ffi_helpers::ffi_string_to_owned(result_ptr)? };

            let DeleteFfiResponse { success } = ffi_helpers::parse_ffi_response(&json)?;

            Ok(DeleteKeyResponse { success })
        }
        #[cfg(target_os = "windows")]
        {
            let app_id = self.get_app_id();

            // Authenticate before the key is even looked up. Doing it after
            // would make the prompt an existence oracle: a caller with delete
            // rights but no listing rights could probe for key names by
            // watching whether a prompt appears.
            if payload.require_auth {
                let prompt = resolve_delete_prompt(payload.reason.as_deref());
                let hwnd = self.get_main_window_hwnd().ok_or_else(|| {
                    crate::Error::platform(
                        crate::ErrorCode::Internal,
                        "No application window available to host the authentication prompt",
                    )
                })?;

                let result =
                    crate::windows_hello::request_user_consent(hwnd, &prompt).map_err(|e| {
                        crate::Error::platform(
                            crate::ErrorCode::Internal,
                            crate::error_sanitize::sanitize_error(
                                &format!("Windows Hello verification failed: {}", e),
                                "Authentication failed",
                            ),
                        )
                    })?;

                if let Some((code, message)) = crate::windows_hello::consent_result_error(result) {
                    return Err(crate::Error::platform(code, message));
                }
            }

            // If key_name is provided, delete by name
            // If public_key is provided, find the key with that public key first
            // If neither, return error
            //
            // Deletion is idempotent: a key that genuinely does not exist is success.
            // But only a genuine "not found" may be reported that way — any other
            // failure (access denied, provider fault, corrupted key) must propagate,
            // or the caller is told the key was destroyed when it may still exist.
            let key = if let Some(name) = &payload.key_name {
                match windows::try_open_key_auto(&app_id, name)? {
                    Some((key, _provider_type)) => key,
                    None => return Ok(DeleteKeyResponse { success: true }),
                }
            } else if let Some(public_key) = &payload.public_key {
                // Open the key that actually matched, in the provider it was
                // found in. Going back through name resolution here would risk
                // deleting a different key: names are unique within a provider
                // but not across the two, and name resolution always tries NGC
                // first.
                let found = windows::find_keys(&app_id, None, Some(public_key))?;
                match found.first() {
                    Some(found_key) => windows::open_found_key(found_key)?,
                    None => return Ok(DeleteKeyResponse { success: true }),
                }
            } else {
                return Err(crate::Error::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "Either key_name or public_key must be provided",
                )));
            };

            let success = windows::delete_key(key)?;

            Ok(DeleteKeyResponse { success })
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        {
            let _ = payload;
            Err(crate::Error::Io(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "Secure element not available on this platform",
            )))
        }
    }

    pub fn check_secure_element_support(&self) -> crate::Result<CheckSecureElementSupportResponse> {
        #[cfg(target_os = "macos")]
        {
            let result_ptr = unsafe { secure_element_check_support() };
            let json = unsafe { ffi_helpers::ffi_string_to_owned(result_ptr)? };
            ffi_helpers::parse_ffi_response(&json)
        }
        #[cfg(target_os = "windows")]
        {
            Ok(windows::get_secure_element_capabilities())
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        {
            // On unsupported desktop platforms, return that secure element is not supported
            Ok(CheckSecureElementSupportResponse {
                discrete: false,
                integrated: false,
                firmware: false,
                emulated: false,
                strongest: crate::models::SecureElementBacking::None,
                can_enforce_biometric_only: false,
            })
        }
    }
}

/// Forces the linker to resolve every Swift FFI symbol.
///
/// `cargo check` does not link, and a plain `cargo test` links a binary that never
/// references these symbols — so a name mismatch between an `extern "C"` declaration
/// here and the `@_cdecl` attribute in `swift/secure_element_ffi.swift` compiles and
/// tests clean, and only surfaces when an application links the plugin. Taking each
/// symbol's address emits a relocation the linker has to satisfy from the static
/// archive `build.rs` builds, which turns that into a CI failure.
#[cfg(all(test, target_os = "macos"))]
mod ffi_link_tests {
    #[test]
    fn every_ffi_symbol_resolves() {
        let symbols: [*const (); 5] = [
            super::secure_element_list_keys as *const (),
            super::secure_element_check_support as *const (),
            super::secure_element_generate_secure_key as *const (),
            super::secure_element_sign_with_key as *const (),
            super::secure_element_delete_key as *const (),
        ];

        // The addresses are never called: the Secure Enclave needs entitlements CI does
        // not have. Linking them is the whole point of the test.
        for symbol in symbols {
            assert!(!symbol.is_null());
        }
    }

    /// An empty authentication reason is rejected by the Swift FFI before any Keychain
    /// access, so this exercises the real exported symbol without needing entitlements.
    #[test]
    fn delete_key_ffi_rejects_empty_auth_reason_without_touching_keychain() {
        let raw = unsafe {
            super::secure_element_delete_key(c"x".as_ptr(), std::ptr::null(), c"".as_ptr())
        };
        let json =
            unsafe { super::ffi_helpers::ffi_string_to_owned(raw) }.expect("FFI returned a string");
        let value: serde_json::Value = serde_json::from_str(&json).expect("FFI returned JSON");

        assert_eq!(value["code"], "validation");
        assert!(value["error"].is_string());
    }
}

#[cfg(all(test, target_os = "macos"))]
mod delete_auth_reason_tests {
    use super::*;

    #[test]
    fn delete_auth_reason_is_none_when_auth_not_required() {
        assert!(delete_auth_reason(false, Some("x")).unwrap().is_none());
    }

    #[test]
    fn delete_auth_reason_uses_default_prompt() {
        assert_eq!(
            delete_auth_reason(true, None)
                .unwrap()
                .unwrap()
                .to_str()
                .unwrap(),
            DEFAULT_DELETE_PROMPT
        );
    }

    #[test]
    fn delete_auth_reason_fails_closed_on_nul() {
        assert!(matches!(
            delete_auth_reason(true, Some("a\0b")),
            Err(crate::Error::Validation(_))
        ));
    }
}

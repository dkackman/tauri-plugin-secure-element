use tauri::{
    plugin::{Builder, TauriPlugin},
    Manager, Runtime,
};

pub use models::*;

#[cfg(desktop)]
mod desktop;
#[cfg(mobile)]
mod mobile;
#[cfg(target_os = "windows")]
mod windows;
#[cfg(target_os = "windows")]
mod windows_hello;
#[cfg(target_os = "windows")]
mod windows_raii;

mod commands;
mod der;
mod error;
mod error_sanitize;
mod key_probe;
mod models;
mod validation;
mod windows_names;

pub use error::{Error, ErrorCode, Result};

#[cfg(desktop)]
use desktop::SecureElement;
#[cfg(mobile)]
use mobile::SecureElement;

// Provide a stub SecureElement for when neither desktop nor mobile is configured
// This allows the code to compile during cargo package
#[cfg(not(any(desktop, mobile)))]
mod stub {
    use crate::models::*;
    use crate::Result;
    use tauri::{AppHandle, Runtime};

    pub struct SecureElement<R: Runtime>(AppHandle<R>);

    impl<R: Runtime> SecureElement<R> {
        pub fn new(_app: AppHandle<R>) -> Self {
            Self(_app)
        }

        pub fn ping(&self, payload: PingRequest) -> Result<PingResponse> {
            Ok(PingResponse {
                value: payload.value,
            })
        }

        pub fn generate_secure_key(
            &self,
            _payload: GenerateSecureKeyRequest,
        ) -> Result<GenerateSecureKeyResponse> {
            Err(crate::Error::Io(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "Secure element not available - compilation stub",
            )))
        }

        pub fn list_keys(&self, _payload: ListKeysRequest) -> Result<ListKeysResponse> {
            Err(crate::Error::Io(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "Secure element not available - compilation stub",
            )))
        }

        pub fn sign_with_key(&self, _payload: SignWithKeyRequest) -> Result<SignWithKeyResponse> {
            Err(crate::Error::Io(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "Secure element not available - compilation stub",
            )))
        }

        pub fn delete_key(&self, _payload: DeleteKeyRequest) -> Result<DeleteKeyResponse> {
            Err(crate::Error::Io(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "Secure element not available - compilation stub",
            )))
        }

        pub fn check_secure_element_support(&self) -> Result<CheckSecureElementSupportResponse> {
            Err(crate::Error::Io(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "Secure element not available - compilation stub",
            )))
        }
    }
}

#[cfg(not(any(desktop, mobile)))]
use stub::SecureElement;

impl<R: Runtime> SecureElement<R> {
    /// Generate a key with explicit constraints. Never substitute another curve.
    pub fn generate_secure_key_with_options(
        &self,
        request: GenerateSecureKeyRequest,
        options: GenerateKeyOptions,
    ) -> Result<GenerateSecureKeyResponse> {
        validation::validate_key_name(&request.key_name)?;
        #[cfg(target_os = "android")]
        {
            self.generate_android_key(GenerateKeyPayload { request, options })
        }
        #[cfg(not(target_os = "android"))]
        {
            if options.curve != EcCurve::P256 {
                return Err(Error::platform(
                    ErrorCode::Unsupported,
                    "This platform supports P-256 only",
                ));
            }
            if options.require_hardware {
                return Err(Error::platform(
                    ErrorCode::Unsupported,
                    "requireHardware is only available on Android",
                ));
            }
            self.generate_secure_key(request)
        }
    }
}

/// Extensions to [`tauri::App`], [`tauri::AppHandle`] and [`tauri::Window`] to access the secure-element APIs.
pub trait SecureElementExt<R: Runtime> {
    fn secure_element(&self) -> &SecureElement<R>;
}

#[cfg(any(desktop, mobile))]
impl<R: Runtime, T: Manager<R>> crate::SecureElementExt<R> for T {
    fn secure_element(&self) -> &SecureElement<R> {
        self.state::<SecureElement<R>>().inner()
    }
}

#[cfg(not(any(desktop, mobile)))]
impl<R: Runtime, T: Manager<R>> crate::SecureElementExt<R> for T {
    fn secure_element(&self) -> &SecureElement<R> {
        // This should never be called during actual use, only for compilation
        panic!("SecureElement is not available - this is a compilation stub")
    }
}

/// Initializes the plugin.
pub fn init<R: Runtime>() -> TauriPlugin<R> {
    Builder::new("secure-element")
        .invoke_handler(tauri::generate_handler![
            commands::ping,
            commands::generate_secure_key,
            commands::list_keys,
            commands::sign_with_key,
            commands::delete_key,
            commands::check_secure_element_support
        ])
        .setup(|app, api| {
            #[cfg(mobile)]
            {
                let secure_element = mobile::init(app, api)?;
                app.manage(secure_element);
            }
            #[cfg(desktop)]
            {
                let secure_element = desktop::init(app, api)?;
                app.manage(secure_element);
            }
            #[cfg(not(any(desktop, mobile)))]
            {
                // Stub for compilation during cargo package
                let _ = api;
                let secure_element = SecureElement::new(app.clone());
                app.manage(secure_element);
            }
            Ok(())
        })
        .build()
}

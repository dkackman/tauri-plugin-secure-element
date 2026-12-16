package net.kackman.secureelement

import android.app.Activity
import android.app.KeyguardManager
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.util.Base64
import android.util.Log
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import app.tauri.annotation.Command
import app.tauri.annotation.InvokeArg
import app.tauri.annotation.TauriPlugin
import app.tauri.plugin.Invoke
import app.tauri.plugin.JSObject
import app.tauri.plugin.Plugin
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.util.UUID
import java.util.concurrent.Executor
import java.util.concurrent.atomic.AtomicReference

@InvokeArg
class PingArgs {
    var value: String? = null
}

@InvokeArg
class GenerateSecureKeyArgs {
    var keyName: String = ""
    var curve: String = "P-256"
    var requireHardware: Boolean = false
    var authMode: String? = null // "none", "pinOrBiometric", or "biometricOnly"
}

@InvokeArg
class ListKeysArgs {
    var keyName: String? = null
    var publicKey: String? = null
}

@InvokeArg
class SignWithKeyArgs {
    var keyName: String = ""
    var data: ByteArray = byteArrayOf()

    /**
     * Shown in the BiometricPrompt so the user knows what they are approving.
     * Null falls back to a generic "Sign with key: <name>" subtitle.
     */
    var reason: String? = null
}

@InvokeArg
class DeleteKeyArgs {
    var keyName: String? = null
    var publicKey: String? = null

    /**
     * Require device-owner authentication before the key is destroyed.
     * `KeyStore.deleteEntry` does not enforce this itself, even for keys created
     * with `setUserAuthenticationRequired(true)`.
     */
    var requireAuth: Boolean = false

    /** Message shown in that prompt; ignored unless [requireAuth] is set. */
    var reason: String? = null
    // Note: At least one of keyName or publicKey must be provided.
}

@TauriPlugin
class SecureKeysPlugin(
    private val activity: Activity,
) : Plugin(activity) {
    companion object {
        private const val TAG = "SecureKeysPlugin"

        // Deletion always accepts either a strong biometric or the device credential.
        private const val ANY_AUTHENTICATOR =
            BiometricManager.Authenticators.BIOMETRIC_STRONG or
                BiometricManager.Authenticators.DEVICE_CREDENTIAL

        /**
         * Wire values for `SecureElementBacking`. These strings cross the JS bridge
         * verbatim and must match the Rust `SecureElementBacking` serde representation
         * and the TypeScript `SecureElementBacking` union.
         */
        private const val BACKING_SOFTWARE = "software"
        private const val BACKING_INTEGRATED = "integrated"
        private const val BACKING_DISCRETE = "discrete"

        /**
         * Prefix applied to every AndroidKeyStore alias so the plugin only ever
         * enumerates, signs with, and deletes keys it created. The user-facing key
         * name is the alias with this prefix removed; aliases created by other code
         * in the same app (without this prefix) are invisible to the plugin.
         *
         * Internal visibility so the round-trip can be tested without an Android device.
         */
        internal const val KEY_ALIAS_PREFIX = "net.kackman.secureelement."

        /** Maps a user-facing key name to its namespaced keystore alias. */
        internal fun aliasFor(keyName: String): String = KEY_ALIAS_PREFIX + keyName

        /**
         * Recovers the user-facing key name from a keystore alias, or null if the
         * alias is not in this plugin's namespace.
         */
        internal fun keyNameFromAlias(alias: String): String? =
            if (alias.startsWith(KEY_ALIAS_PREFIX)) alias.removePrefix(KEY_ALIAS_PREFIX) else null

        /**
         * Returns the detailed message when `isDebug`, the generic message otherwise.
         *
         * Internal visibility, and parameterized on `isDebug` rather than reading
         * `BuildConfig.DEBUG` itself, so both branches are testable without a release
         * build — `sanitizeError` below is the thin wrapper that supplies the real flag.
         */
        internal fun sanitizeErrorMessage(
            isDebug: Boolean,
            detailedMessage: String,
            genericMessage: String,
        ): String = if (isDebug) detailedMessage else genericMessage

        /** Same debug/release split as [sanitizeErrorMessage], for the "operation: key_name" shape. */
        internal fun sanitizeErrorWithKeyNameMessage(
            isDebug: Boolean,
            keyName: String,
            operation: String,
        ): String = if (isDebug) "$operation: $keyName" else operation

        /**
         * Pure build-fingerprint classification backing [isEmulator]. Internal visibility,
         * and parameterized on the `Build.*` fields rather than reading them itself, so it
         * can be tested without Robolectric (the plain-JUnit test setup here leaves
         * `android.os.Build`'s fields null/unset).
         */
        internal fun classifyEmulator(
            fingerprint: String,
            model: String,
            manufacturer: String,
            brand: String,
            device: String,
            product: String,
            hardware: String,
        ): Boolean =
            (
                fingerprint.startsWith("generic") ||
                    fingerprint.startsWith("unknown") ||
                    model.contains("google_sdk") ||
                    model.contains("Emulator") ||
                    model.contains("Android SDK built for x86") ||
                    manufacturer.contains("Genymotion") ||
                    (brand.startsWith("generic") && device.startsWith("generic")) ||
                    product == "google_sdk" ||
                    product == "sdk_gphone_x86" ||
                    product == "sdk_gphone_x86_64" ||
                    product == "sdk_gphone64_arm64" ||
                    hardware.contains("goldfish") ||
                    hardware.contains("ranchu")
            )

        /**
         * Determines the strongest available backing tier, mirroring the equivalent
         * classification in the Rust (`windows.rs`) and Swift (`SecureEnclaveCore.swift`)
         * implementations. Internal visibility so the tier-precedence ordering
         * (discrete > integrated > firmware > software) is testable directly.
         */
        internal fun strongestBacking(
            discrete: Boolean,
            integrated: Boolean,
            firmware: Boolean,
        ): String =
            when {
                discrete -> BACKING_DISCRETE
                integrated -> BACKING_INTEGRATED
                firmware -> "firmware"
                else -> BACKING_SOFTWARE
            }

        /**
         * Checks if an exception indicates user authentication is required.
         *
         * Internal visibility (moved out of the instance so it's testable without an
         * `Activity`) — this only inspects the exception, never plugin state.
         */
        internal fun isUserNotAuthenticatedException(e: Exception): Boolean {
            // Check if the exception is UserNotAuthenticatedException
            // This exception was added in API 23, same as KeyGenParameterSpec
            if (e is android.security.keystore.UserNotAuthenticatedException ||
                e.cause is android.security.keystore.UserNotAuthenticatedException
            ) {
                return true
            }

            // Also check for KeyStoreException with "Key user not authenticated" message
            // Some Android versions/implementations throw KeyStoreException instead of UserNotAuthenticatedException
            if (e is android.security.KeyStoreException) {
                val message = e.message ?: ""
                // Check for the specific error message indicating user not authenticated
                // Error code -26 corresponds to KEY_USER_NOT_AUTHENTICATED
                if (message.contains("Key user not authenticated", ignoreCase = true) ||
                    message.contains("KEY_USER_NOT_AUTHENTICATED", ignoreCase = true) ||
                    message.contains("internal Keystore code: -26", ignoreCase = true)
                ) {
                    return true
                }
            }

            // Check cause as well
            if (e.cause is android.security.KeyStoreException) {
                val message = e.cause?.message ?: ""
                if (message.contains("Key user not authenticated", ignoreCase = true) ||
                    message.contains("KEY_USER_NOT_AUTHENTICATED", ignoreCase = true) ||
                    message.contains("internal Keystore code: -26", ignoreCase = true)
                ) {
                    return true
                }
            }

            return false
        }

        /**
         * Whether a [BiometricPrompt] can be shown. androidx returns silently from
         * `authenticate` - with no callback - when the FragmentManager has saved its
         * state, and the host activity being finished or destroyed is equally
         * unrecoverable, so the caller must settle the invoke itself.
         */
        internal fun promptCanBeShown(
            isStateSaved: Boolean,
            isFinishing: Boolean,
            isDestroyed: Boolean,
        ): Boolean = !isStateSaved && !isFinishing && !isDestroyed

        /**
         * Authenticators a prompt should offer for a key whose `KeyInfo` reports
         * [userAuthenticationType]. A biometric-only key can never be unlocked by a
         * PIN, so offering the credential option would let the user authenticate and
         * then fail at the cryptographic step. `null` (a failed lookup) offers
         * both; the key still enforces its own requirement.
         */

        internal fun allowedAuthenticatorsFor(userAuthenticationType: Int?): Int =
            if (userAuthenticationType == KeyProperties.AUTH_BIOMETRIC_STRONG) {
                BiometricManager.Authenticators.BIOMETRIC_STRONG
            } else {
                BiometricManager.Authenticators.BIOMETRIC_STRONG or
                    BiometricManager.Authenticators.DEVICE_CREDENTIAL
            }

        /**
         * Pure decision behind [backingOf]: maps what `KeyInfo` reported to a backing tier.
         *
         * `KeyInfo.getSecurityLevel()` only exists from API 31, but this library's minSdk
         * is 30. On API 30 the only signal is `isInsideSecureHardware`, which cannot tell
         * StrongBox from the TEE, so the tier is derived from whether StrongBox was the
         * requested (and successfully used) backing: a StrongBox key inside secure
         * hardware is discrete, any other key inside secure hardware is integrated.
         * On API 31+ the reported `securityLevel` is authoritative.
         */
        internal fun backingFromKeyInfo(
            sdkInt: Int,
            securityLevel: Int?,
            insideSecureHardware: Boolean,
            usedStrongBox: Boolean,
        ): String =
            if (sdkInt >= Build.VERSION_CODES.S && securityLevel != null) {
                when (securityLevel) {
                    KeyProperties.SECURITY_LEVEL_STRONGBOX -> BACKING_DISCRETE

                    KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT,
                    KeyProperties.SECURITY_LEVEL_UNKNOWN_SECURE,
                    -> BACKING_INTEGRATED

                    else -> BACKING_SOFTWARE
                }
            } else if (insideSecureHardware) {
                if (usedStrongBox) BACKING_DISCRETE else BACKING_INTEGRATED
            } else {
                BACKING_SOFTWARE
            }

        /**
         * True when [e] is, or is caused by, a [StrongBoxUnavailableException]. Key
         * generation surfaces it wrapped in a `ProviderException`, so the cause chain
         * is walked. Only this failure justifies falling back from StrongBox to the TEE.
         */
        internal fun isStrongBoxUnavailable(e: Throwable): Boolean {
            var current: Throwable? = e
            var depth = 0
            while (current != null && depth < 10) {
                if (current is StrongBoxUnavailableException) return true
                current = current.cause
                depth++
            }
            return false
        }

        /**
         * Classifies a `BiometricPrompt` authentication error.
         *
         * Pure and internal so the mapping is unit-testable — the callback it
         * serves needs a real `FragmentActivity` and cannot be exercised on the
         * host JVM.
         *
         * `ERROR_TIMEOUT` maps to [ErrorCodes.USER_CANCELLED] rather than to a
         * failure: the prompt closed because the user did not respond, which is
         * the same "nothing happened, don't show an error" outcome as dismissing
         * it. `ERROR_LOCKOUT`/`ERROR_LOCKOUT_PERMANENT` are authentication
         * failures rather than unavailability — the user did present a biometric,
         * repeatedly, and was rejected.
         */
        internal fun classifyBiometricError(errorCode: Int): String =
            when (errorCode) {
                BiometricPrompt.ERROR_CANCELED,
                BiometricPrompt.ERROR_USER_CANCELED,
                BiometricPrompt.ERROR_NEGATIVE_BUTTON,
                BiometricPrompt.ERROR_TIMEOUT,
                -> ErrorCodes.USER_CANCELLED

                BiometricPrompt.ERROR_LOCKOUT,
                BiometricPrompt.ERROR_LOCKOUT_PERMANENT,
                -> ErrorCodes.AUTH_FAILED

                BiometricPrompt.ERROR_NO_BIOMETRICS,
                BiometricPrompt.ERROR_NO_DEVICE_CREDENTIAL,
                -> ErrorCodes.DEVICE_NOT_SECURE

                // No biometric hardware at all is a capability the device lacks, not a
                // setup the user can fix. ERROR_HW_UNAVAILABLE is transient and falls
                // through to INTERNAL below.
                BiometricPrompt.ERROR_HW_NOT_PRESENT,
                -> ErrorCodes.UNSUPPORTED

                else -> ErrorCodes.INTERNAL
            }

        /**
         * Classifies an exception thrown while using an existing key.
         *
         * The case this exists for is [KeyPermanentlyInvalidatedException]:
         * Android throws it when a key created with
         * `setInvalidatedByBiometricEnrollment(true)` — the default, and what
         * `biometricOnly` relies on — is used after the enrolled biometric set
         * changed. The key is gone for good, and an app that cannot tell this
         * apart from an ordinary signing failure has no way to know it should
         * re-enroll rather than retry. Android is the only platform that reports
         * this precisely; Apple surfaces it as an indistinguishable
         * `errSecAuthFailed`.
         *
         * Pure and internal for the same testability reason as the rest of this
         * companion.
         */
        internal fun classifyKeyUseException(e: Exception): String =
            when {
                e is KeyPermanentlyInvalidatedException ||
                    e.cause is KeyPermanentlyInvalidatedException -> ErrorCodes.KEY_INVALIDATED

                isUserNotAuthenticatedException(e) -> ErrorCodes.AUTH_FAILED

                else -> ErrorCodes.INTERNAL
            }
    }

    /**
     * Machine-readable error codes passed to `Invoke.reject`.
     *
     * These must stay in sync with `ErrorCode` in `src/error.rs`, which parses
     * them and collapses anything it does not recognize to `internal`. Unlike
     * the messages beside them, codes are identical in debug and release
     * builds — they never embed a key name or an OS status — so they are the
     * only part of an error a shipping app can branch on.
     */
    internal object ErrorCodes {
        const val USER_CANCELLED = "userCancelled"
        const val AUTH_FAILED = "authFailed"
        const val KEY_INVALIDATED = "keyInvalidated"
        const val KEY_NOT_FOUND = "keyNotFound"
        const val KEY_ALREADY_EXISTS = "keyAlreadyExists"
        const val DEVICE_NOT_SECURE = "deviceNotSecure"
        const val UNSUPPORTED = "unsupported"
        const val VALIDATION = "validation"
        const val INTERNAL = "internal"
    }

    /**
     * Logs a failure with full detail (key names, exception text and stack) only in
     * debug builds; release builds log [releaseMessage], which carries neither a key
     * name nor the exception, so logcat shows that something failed without leaking
     * what it was about.
     */
    private fun logError(
        releaseMessage: String,
        detailedMessage: String,
        e: Throwable? = null,
    ) {
        if (BuildConfig.DEBUG) Log.e(TAG, detailedMessage, e) else Log.e(TAG, releaseMessage)
    }

    private fun logWarn(
        releaseMessage: String,
        detailedMessage: String,
        e: Throwable? = null,
    ) {
        if (BuildConfig.DEBUG) Log.w(TAG, detailedMessage, e) else Log.w(TAG, releaseMessage)
    }

    private fun sanitizeError(
        detailedMessage: String,
        genericMessage: String,
    ): String = sanitizeErrorMessage(BuildConfig.DEBUG, detailedMessage, genericMessage)

    private fun sanitizeErrorWithKeyName(
        keyName: String,
        operation: String,
    ): String = sanitizeErrorWithKeyNameMessage(BuildConfig.DEBUG, keyName, operation)

    private val keyStore: KeyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
    private val executor: Executor = ContextCompat.getMainExecutor(activity)

    // Admits one authentication prompt at a time across sign and delete. A request
    // that arrives while a prompt is up is rejected rather than shown, because
    // androidx.biometric would hand it the in-flight prompt's result (see AuthSlot).
    private val authSlot = AuthSlot()

    private fun getKeyEntry(keyName: String): KeyStore.PrivateKeyEntry? = keyStore.getEntry(keyName, null) as? KeyStore.PrivateKeyEntry

    private fun exportPublicKeyBase64(entry: KeyStore.PrivateKeyEntry): String? {
        val key = entry.certificate?.publicKey as? ECPublicKey ?: return null
        val point = EcCurve.uncompressedPoint(key) ?: return null
        return Base64.encodeToString(point, Base64.NO_WRAP)
    }

    private fun keyInfo(entry: KeyStore.PrivateKeyEntry): KeyInfo {
        val key = entry.privateKey
        return KeyFactory.getInstance(key.algorithm, "AndroidKeyStore").getKeySpec(key, KeyInfo::class.java)
    }

    // The larger signing profiles are deliberately TEE-only. Recheck the actual
    // key at use time, even after a restart or a change to the device configuration.
    private fun verifyTeeKey(
        entry: KeyStore.PrivateKeyEntry,
        curve: EcCurve,
    ) {
        val info = keyInfo(entry)
        check(
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.S &&
                info.securityLevel == KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT,
        )
        check(info.origin == KeyProperties.ORIGIN_GENERATED && info.keySize == curve.bits)
        check(info.purposes == KeyProperties.PURPOSE_SIGN && info.digests.singleOrNull() == curve.digest)
        check(entry.privateKey.encoded == null)
    }

    private fun signatureFor(entry: KeyStore.PrivateKeyEntry): Signature {
        val curve = checkNotNull(EcCurve.fromKey(entry.certificate.publicKey as ECPublicKey))
        if (curve != EcCurve.P256) verifyTeeKey(entry, curve)
        return curve.signature()
    }

    private fun checkKeyNotExists(
        keyName: String,
        operation: String,
        invoke: Invoke,
    ): Boolean {
        if (keyStore.containsAlias(aliasFor(keyName))) {
            val message = sanitizeErrorWithKeyName(keyName, "Key already exists")
            logError("$operation: key already exists", "$operation: Key already exists: $keyName")
            invoke.reject(message, ErrorCodes.KEY_ALREADY_EXISTS)
            return false
        }
        return true
    }

    private fun checkKeyExists(
        keyName: String,
        operation: String,
        invoke: Invoke,
    ): Boolean {
        if (!keyStore.containsAlias(aliasFor(keyName))) {
            val message = sanitizeErrorWithKeyName(keyName, "Key not found")
            logError("$operation: key not found", "$operation: Key not found: $keyName")
            invoke.reject(message, ErrorCodes.KEY_NOT_FOUND)
            return false
        }
        return true
    }

    /**
     * Builds a BiometricPrompt.PromptInfo for authentication.
     * [authenticators] comes from [allowedAuthenticatorsFor]. A prompt without
     * DEVICE_CREDENTIAL must carry a negative button, which the framework requires.
     */
    private fun buildPromptInfo(
        subtitle: String,
        authenticators: Int,
    ): BiometricPrompt.PromptInfo {
        val builder =
            BiometricPrompt.PromptInfo
                .Builder()
                .setTitle("Authentication Required")
                .setSubtitle(subtitle)
                .setAllowedAuthenticators(authenticators)
        if (authenticators and BiometricManager.Authenticators.DEVICE_CREDENTIAL == 0) {
            builder.setNegativeButtonText("Cancel")
        }
        return builder.build()
    }

    /**
     * The `KeyProperties.AUTH_*` mask the key was generated with
     * (`KeyInfo.getUserAuthenticationType`, available since API 30), or null when
     * the lookup fails. Same `KeyInfo` lookup as [backingOf]; see the note there on why
     * the key must not be narrowed to `ECPrivateKey`.
     */
    private fun userAuthenticationTypeOf(entry: KeyStore.PrivateKeyEntry): Int? =
        try {
            val privateKey = entry.privateKey
            val keyFactory = KeyFactory.getInstance(privateKey.algorithm, "AndroidKeyStore")
            keyFactory.getKeySpec(privateKey, KeyInfo::class.java).userAuthenticationType
        } catch (e: Exception) {
            logWarn(
                "Could not read the key's authentication type; offering all authenticators",
                "Could not read the key's authentication type; offering all authenticators: ${e.message}",
                e,
            )
            null
        }

    private fun buildKeyGenParameterSpec(
        alias: String,
        authMode: String,
        useSecureElement: Boolean,
        curve: EcCurve,
    ): KeyGenParameterSpec =
        KeyGenParameterSpec
            .Builder(
                alias,
                if (curve == EcCurve.P256) KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY else KeyProperties.PURPOSE_SIGN,
            ).setAlgorithmParameterSpec(ECGenParameterSpec(curve.parameterName))
            .setDigests(curve.digest)
            .apply {
                when (authMode) {
                    "none" -> {
                        // No authentication required
                    }

                    "biometricOnly" -> {
                        // Note: biometricOnly is rejected at generateSecureKey() for API < 30
                        setUserAuthenticationRequired(true)
                        setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
                    }

                    else -> {
                        // "pinOrBiometric" or default - allow both biometric and device
                        // credential. AUTH_DEVICE_CREDENTIAL is API 30+ only, which is
                        // this library's minSdk, so no pre-30 fallback is needed.
                        setUserAuthenticationRequired(true)
                        setUserAuthenticationParameters(
                            0,
                            KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL,
                        )
                    }
                }
                if (useSecureElement) {
                    setIsStrongBoxBacked(true)
                }
            }.build()

    /**
     * StrongBox availability. Probed once and memoized — this is a hardware fact that
     * cannot change while the process runs.
     */
    private val strongBoxSupported: Boolean by lazy { probeStrongBoxSupport() }

    /**
     * Hardware-backed (TEE) keystore availability. Probed once and memoized: the probe
     * generates and deletes a real keystore key pair, which is far too expensive to
     * repeat on every `checkSecureElementSupport()` call.
     */
    private val teeSupported: Boolean by lazy { probeTeeSupport() }

    /**
     * Check if Secure Element (StrongBox) is supported on this device.
     * StrongBox requires Android API level 28 (Android 9) or higher.
     *
     * Prefer the memoized [strongBoxSupported] over calling this directly.
     */
    private fun probeStrongBoxSupport(): Boolean {
        // StrongBox requires API level 28+
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) {
            return false
        }

        try {
            return activity.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)
        } catch (e: Exception) {
            logError("Error checking for StrongBox feature", "Error checking for StrongBox feature", e)
            throw e
        }
    }

    /**
     * Check if Trusted Execution Environment (TEE) / hardware-backed keystore is supported.
     * This checks if keys can be stored in hardware-backed storage (TEE) even without
     * StrongBox, i.e. ARM TrustZone
     *
     * Generates and deletes a throwaway keystore key pair, so it is expensive. Prefer
     * the memoized [teeSupported] over calling this directly.
     */
    private fun probeTeeSupport(): Boolean {
        // Try to create a test key and check if it's hardware-backed
        // Use a unique test key name that's unlikely to collide with real keys
        val testAlias = "__tee_test_${UUID.randomUUID()}"

        try {
            val keyPairGenerator =
                KeyPairGenerator.getInstance(
                    KeyProperties.KEY_ALGORITHM_EC,
                    "AndroidKeyStore",
                )

            val keyGenParameterSpec =
                KeyGenParameterSpec
                    .Builder(
                        testAlias,
                        KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY,
                    ).setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                    .setDigests(KeyProperties.DIGEST_SHA256)
                    .build()

            keyPairGenerator.initialize(keyGenParameterSpec)
            keyPairGenerator.generateKeyPair()

            val backing = backingOf(testAlias, usedStrongBox = false)
            Log.i(TAG, "TEE check: probe key backing=$backing")
            return backing == BACKING_INTEGRATED || backing == BACKING_DISCRETE
        } catch (e: Exception) {
            logError("TEE check failed", "TEE check failed", e)
            return false
        } finally {
            try {
                keyStore.deleteEntry(testAlias)
            } catch (e: Exception) {
                logWarn("Failed to clean up test key", "Failed to clean up test key", e)
            }
        }
    }

    /**
     * Determine the backing tier an already-created keystore key actually landed in,
     * by inspecting the key itself rather than trusting what was requested.
     *
     * Returns one of [BACKING_DISCRETE], [BACKING_INTEGRATED] or [BACKING_SOFTWARE].
     * A key that cannot be inspected is reported as [BACKING_SOFTWARE]: hardware
     * backing is a claim this plugin should only make when it can prove it, and
     * over-reporting would let a caller believe a key is protected when it isn't.
     */
    private fun backingOf(
        alias: String,
        usedStrongBox: Boolean,
    ): String {
        // KeyInfo is available from API 23, well below this library's minSdk of 30, so
        // the backing is always inspectable in principle.
        val entry = keyStore.getEntry(alias, null) as? KeyStore.PrivateKeyEntry
        // NB: must NOT be narrowed to `ECPrivateKey`. AndroidKeyStore EC keys are
        // `AndroidKeyStoreECPrivateKey`, which implements `ECKey` but NOT
        // `java.security.interfaces.ECPrivateKey` — the private scalar is
        // non-extractable, so `getS()` cannot be honoured. Casting to `ECPrivateKey`
        // always yields null and reports "no hardware" on every device, backed or not.
        val privateKey = entry?.privateKey
        if (privateKey == null) {
            logWarn(
                "Backing check: key could not be inspected, assuming software",
                "Backing check: key '$alias' could not be inspected, assuming software",
            )
            return BACKING_SOFTWARE
        }

        return try {
            val keyFactory = KeyFactory.getInstance(privateKey.algorithm, "AndroidKeyStore")
            val keyInfo = keyFactory.getKeySpec(privateKey, KeyInfo::class.java)
            val sdkInt = Build.VERSION.SDK_INT
            @Suppress("DEPRECATION")
            backingFromKeyInfo(
                sdkInt = sdkInt,
                // getSecurityLevel() exists from API 31 only; never touch it below that.
                securityLevel = if (sdkInt >= Build.VERSION_CODES.S) keyInfo.securityLevel else null,
                insideSecureHardware = keyInfo.isInsideSecureHardware,
                usedStrongBox = usedStrongBox,
            )
        } catch (e: Exception) {
            logWarn(
                "Backing check: failed to read KeyInfo, assuming software",
                "Backing check: failed to read KeyInfo for '$alias', assuming software",
                e,
            )
            BACKING_SOFTWARE
        }
    }

    /**
     * Check if the device has a secure lock screen (PIN, pattern, or password).
     * Returns null if a secure lock is configured, or an error message if not.
     */
    private fun checkDeviceSecure(): String? {
        val keyguardManager =
            activity.getSystemService(Context.KEYGUARD_SERVICE) as? KeyguardManager
                ?: return "Unable to check device security status."

        // isDeviceSecure() returns true if the device has a secure lock screen
        // (PIN, pattern, password, or biometric that requires one of these as backup)
        return if (keyguardManager.isDeviceSecure) {
            null // Device is secure
        } else {
            "No secure lock screen is configured. Please set up a PIN, pattern, or password in Settings."
        }
    }

    /**
     * Check if strong biometric authentication is available and enrolled.
     * Returns null if biometrics are available, or an error message if not.
     */
    private fun checkBiometricAvailability(): String? {
        val biometricManager = BiometricManager.from(activity)
        return when (biometricManager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)) {
            BiometricManager.BIOMETRIC_SUCCESS -> {
                null
            }

            // Biometrics available
            BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE -> {
                "Biometric hardware is not available on this device."
            }

            BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE -> {
                "Biometric hardware is currently unavailable."
            }

            BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED -> {
                "No biometric authentication is enrolled. Please set up fingerprint or face authentication in Settings."
            }

            BiometricManager.BIOMETRIC_ERROR_SECURITY_UPDATE_REQUIRED -> {
                "A security update is required before biometric authentication can be used."
            }

            else -> {
                "Biometric authentication is not available on this device."
            }
        }
    }

    @Command
    fun ping(invoke: Invoke) {
        val args = invoke.parseArgs(PingArgs::class.java)
        val ret = JSObject()
        ret.put("value", args.value ?: "")
        invoke.resolve(ret)
    }

    /**
     * Detect if running on an Android emulator.
     *
     * Best-effort only: this is build-fingerprint string matching, not a hardware- or
     * OS-reported signal (unlike iOS's compile-time simulator check or Windows' TBS TPM
     * interface type). It can be spoofed by a custom ROM or rooted device, and can
     * misfire on real hardware that ships with unusual build properties.
     */
    private fun isEmulator(): Boolean =
        classifyEmulator(
            fingerprint = Build.FINGERPRINT,
            model = Build.MODEL,
            manufacturer = Build.MANUFACTURER,
            brand = Build.BRAND,
            device = Build.DEVICE,
            product = Build.PRODUCT,
            hardware = Build.HARDWARE,
        )

    @Command
    fun checkSecureElementSupport(invoke: Invoke) {
        try {
            // StrongBox = discrete physical security chip
            val discrete = strongBoxSupported
            // TEE/TrustZone = on-die isolated security core
            val integrated = teeSupported
            // Android doesn't have firmware-only TPM tier
            val firmware = false
            // Check if running in emulator
            val emulated = isEmulator()
            // API 30+ (Android 11+) supports biometric-only enforcement at key level, and
            // biometrics must actually be enrolled — matches iOS/macOS, which reports live
            // enrollment rather than just OS-level capability.
            val canEnforceBiometricOnly =
                Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && checkBiometricAvailability() == null

            // Determine strongest backing (discrete > integrated > firmware > software)
            //
            // The floor is "software", not "none": AndroidKeyStore is always present,
            // so a key can always be created here — it just may not be hardware-backed.
            // Reporting "none" would imply key generation is unavailable, which is what
            // this plugin used to (wrongly) enforce.
            val strongest = strongestBacking(discrete, integrated, firmware)

            val ret = JSObject()
            ret.put("discrete", discrete)
            ret.put("integrated", integrated)
            ret.put("firmware", firmware)
            ret.put("emulated", emulated)
            ret.put("strongest", strongest)
            ret.put("canEnforceBiometricOnly", canEnforceBiometricOnly)
            invoke.resolve(ret)
        } catch (e: Exception) {
            logError("Error in checkSecureElementSupport", "Error in checkSecureElementSupport", e)
            val detailedMessage = "Failed to check Secure Element support: ${e.message ?: e.javaClass.simpleName}"
            val errorMessage = sanitizeError(detailedMessage, "Failed to check Secure Element support")
            invoke.reject(errorMessage, ErrorCodes.INTERNAL)
        }
    }

    private fun removeCandidate(alias: String) {
        if (keyStore.containsAlias(alias)) keyStore.deleteEntry(alias)
        check(!keyStore.containsAlias(alias))
    }

    @Command
    @Synchronized
    fun generateSecureKey(invoke: Invoke) {
        try {
            val args = invoke.parseArgs(GenerateSecureKeyArgs::class.java)
            if (!checkKeyNotExists(args.keyName, "generateSecureKey", invoke)) return

            val curve = EcCurve.values().firstOrNull { it.wireName == args.curve }
            if (curve == null) {
                invoke.reject("Invalid signing curve", ErrorCodes.VALIDATION)
                return
            }
            if (curve != EcCurve.P256) {
                if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) {
                    invoke.reject("Verifying TEE protection requires Android 12", ErrorCodes.UNSUPPORTED)
                    return
                }
                // No alias has been created yet. Only a missing curve or digest is
                // a capability failure. Never guess from a generic KeyStore error.
                try {
                    curve.parameters
                    curve.signature()
                } catch (e: java.security.NoSuchAlgorithmException) {
                    invoke.reject("Signing algorithm unavailable", ErrorCodes.UNSUPPORTED)
                    return
                } catch (e: java.security.spec.InvalidParameterSpecException) {
                    invoke.reject("EC parameters unavailable", ErrorCodes.UNSUPPORTED)
                    return
                }
            }
            val useSecureElement = curve == EcCurve.P256 && strongBoxSupported
            val authMode = args.authMode ?: "pinOrBiometric"

            // Validate authentication mode requirements
            when (authMode) {
                "biometricOnly" -> {
                    // Reject biometricOnly on API < 30 - cannot enforce at key level
                    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) {
                        invoke.reject(
                            "biometricOnly authentication mode requires Android 11 (API 30) or higher. " +
                                "Use 'pinOrBiometric' or 'none' on this device.",
                            ErrorCodes.UNSUPPORTED,
                        )
                        return
                    }
                    // Check that biometrics are available and enrolled
                    val biometricError = checkBiometricAvailability()
                    if (biometricError != null) {
                        invoke.reject(
                            "biometricOnly authentication mode requires biometric authentication. $biometricError",
                            ErrorCodes.DEVICE_NOT_SECURE,
                        )
                        return
                    }
                }

                "pinOrBiometric" -> {
                    // Check that device has a secure lock screen
                    val securityError = checkDeviceSecure()
                    if (securityError != null) {
                        invoke.reject(
                            "pinOrBiometric authentication mode requires a secure lock screen. $securityError",
                            ErrorCodes.DEVICE_NOT_SECURE,
                        )
                        return
                    }
                }
                // "none" - no validation required
            }

            var keyPairGenerator =
                KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")

            val alias = aliasFor(args.keyName)
            var keyGenParameterSpec = buildKeyGenParameterSpec(alias, authMode, useSecureElement, curve)

            // Track whether we successfully used StrongBox
            var usedStrongBox = useSecureElement

            try {
                keyPairGenerator.initialize(keyGenParameterSpec)
                keyPairGenerator.generateKeyPair()
                if (useSecureElement) {
                    Log.i(TAG, "generateSecureKey: Key created with StrongBox backing")
                }
            } catch (e: Exception) {
                // Only a StrongBox-unavailable failure justifies the TEE fallback; anything
                // else (bad spec, keystore failure) is a real error and must surface.
                if (!useSecureElement || !isStrongBoxUnavailable(e)) throw e
                // StrongBox was requested but is unavailable: fall back to regular hardware-backed storage
                logWarn(
                    "generateSecureKey: StrongBox unavailable, falling back to TEE",
                    "generateSecureKey: StrongBox key creation failed, falling back to TEE. " +
                        "Reason: ${e.message ?: e.javaClass.simpleName}",
                )

                // Never retry over a partial key if cleanup failed.
                removeCandidate(alias)

                // Create a new KeyPairGenerator instance since it can't be reinitialized
                keyPairGenerator =
                    KeyPairGenerator.getInstance(
                        KeyProperties.KEY_ALGORITHM_EC,
                        "AndroidKeyStore",
                    )

                keyGenParameterSpec = buildKeyGenParameterSpec(alias, authMode, false, curve)

                keyPairGenerator.initialize(keyGenParameterSpec)
                keyPairGenerator.generateKeyPair()
                usedStrongBox = false
                Log.i(TAG, "generateSecureKey: Key created with TEE backing (StrongBox fallback)")
            }

            // The alias was absent on entry and plugin mutations are serialized.
            // If inspection fails, remove this uncommitted candidate before rejecting.
            val publicKeyBase64: String
            val backing: String
            try {
                val entry = checkNotNull(getKeyEntry(alias))
                check(EcCurve.fromKey(entry.certificate.publicKey as ECPublicKey) == curve)
                if (curve != EcCurve.P256) verifyTeeKey(entry, curve)
                publicKeyBase64 = checkNotNull(exportPublicKeyBase64(entry))
                backing = backingOf(alias, usedStrongBox)
                if (curve != EcCurve.P256) check(backing == BACKING_INTEGRATED)
                if (args.requireHardware && backing == BACKING_SOFTWARE) {
                    removeCandidate(alias)
                    invoke.reject("Hardware protection unavailable", ErrorCodes.UNSUPPORTED)
                    return
                }
            } catch (e: Exception) {
                removeCandidate(alias)
                throw e
            }
            if (usedStrongBox && backing != BACKING_DISCRETE) {
                Log.w(TAG, "generateSecureKey: StrongBox requested but key reports backing=$backing")
            }
            if (backing == BACKING_SOFTWARE) {
                logWarn(
                    "generateSecureKey: key is NOT hardware-backed " +
                        "(no TEE or StrongBox on this device); returning backing=software",
                    "generateSecureKey: key '${args.keyName}' is NOT hardware-backed " +
                        "(no TEE or StrongBox on this device); returning backing=software",
                )
            }

            val ret = JSObject()
            ret.put("publicKey", publicKeyBase64)
            ret.put("keyName", args.keyName)
            ret.put("backing", backing)
            invoke.resolve(ret)
        } catch (e: Exception) {
            val detailedMessage = "Failed to create key: ${e.message ?: e.javaClass.simpleName}"
            val errorMessage = sanitizeError(detailedMessage, "Failed to create key")
            logError(
                "generateSecureKey failed",
                "generateSecureKey: $detailedMessage",
                e,
            )
            invoke.reject(errorMessage, ErrorCodes.INTERNAL)
        }
    }

    @Command
    fun listKeys(invoke: Invoke) {
        try {
            val args = invoke.parseArgs(ListKeysArgs::class.java)
            val keys = mutableListOf<Map<String, Any?>>()
            val aliases = keyStore.aliases()

            while (aliases.hasMoreElements()) {
                val alias = aliases.nextElement() as String

                // Only surface keys this plugin created; recover the user-facing name.
                val userKeyName = keyNameFromAlias(alias) ?: continue

                // Apply key name filter if provided
                if (args.keyName != null && args.keyName != userKeyName) {
                    continue
                }

                // Get the public key
                val entry = getKeyEntry(alias) ?: continue
                val publicKeyBase64 = exportPublicKeyBase64(entry) ?: continue

                // Apply public key filter if provided
                if (args.publicKey != null && args.publicKey != publicKeyBase64) {
                    continue
                }

                val keyInfo =
                    mapOf(
                        "keyName" to userKeyName,
                        "publicKey" to publicKeyBase64,
                    )
                keys.add(keyInfo)
            }

            // Use resolveObject with Map to ensure proper JSON serialization
            val ret = mapOf("keys" to keys)
            invoke.resolveObject(ret)
        } catch (e: Exception) {
            val detailedMessage = "Failed to list keys: ${e.message}"
            val errorMessage = sanitizeError(detailedMessage, "Failed to list keys")
            logError(
                "listKeys failed",
                "listKeys: $detailedMessage",
                e,
            )
            invoke.reject(errorMessage, ErrorCodes.INTERNAL)
        }
    }

    /**
     * Performs the actual signing operation with an already-initialized signature object
     */
    private fun performSign(
        signature: Signature,
        data: ByteArray,
    ): ByteArray {
        signature.update(data)
        return signature.sign()
    }

    /**
     * Shows BiometricPrompt and performs signing after successful authentication.
     *
     * Holds [authSlot] for the life of the prompt; a request arriving while another
     * prompt is up is rejected instead of shown. The [invoke] sits in a per-call
     * reference that every exit path takes atomically, so it is settled exactly once
     * and the slot is released exactly once with it. If the Activity is recreated
     * (e.g. screen rotation) while the prompt is visible, BiometricPrompt fires
     * onAuthenticationError(ERROR_CANCELED), which settles it via the normal
     * rejection path.
     */
    private fun signWithBiometricPrompt(
        entry: KeyStore.PrivateKeyEntry,
        data: ByteArray,
        keyName: String,
        reason: String?,
        invoke: Invoke,
    ) {
        val fragmentActivity =
            activity as? FragmentActivity
                ?: run {
                    invoke.reject(
                        "Activity is not a FragmentActivity - cannot show authentication UI",
                        ErrorCodes.INTERNAL,
                    )
                    return
                }

        if (!authSlot.tryAcquire()) {
            invoke.reject("Another authentication prompt is already in progress", ErrorCodes.INTERNAL)
            return
        }

        // Taking the invoke out of here is what settles it, and the slot is released
        // in the same step, so neither can happen twice whichever callback fires.
        val pending = AtomicReference<Invoke?>(invoke)

        fun takePending(): Invoke? = pending.getAndSet(null)?.also { authSlot.release() }

        // Create and initialize the signature object for the CryptoObject.
        // initSign is expected to succeed for per-use auth keys (duration=0) even before
        // authentication — the key can be initialized but not used until BiometricPrompt
        // unlocks it. On some older/vendor-specific Android versions it may throw instead,
        // so we handle that explicitly rather than letting the exception escape and
        // double-reject via the outer catch in signWithKey.
        val signature: Signature
        val cryptoObject: BiometricPrompt.CryptoObject
        try {
            signature = signatureFor(entry).apply { initSign(entry.privateKey) }
            cryptoObject = BiometricPrompt.CryptoObject(signature)
        } catch (e: Exception) {
            val detailedMessage = "Failed to initialize signature for authentication: ${e.message}"
            val errorMessage = sanitizeError(detailedMessage, "Failed to sign")
            logError(
                "signWithBiometricPrompt failed",
                "signWithBiometricPrompt: $detailedMessage",
                e,
            )
            takePending()?.reject(errorMessage, classifyKeyUseException(e))
            return
        }

        val callback =
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    super.onAuthenticationSucceeded(result)
                    // Take ownership; if already settled do nothing.
                    val settling = takePending() ?: return
                    // The result must carry the Signature this request initialised: one
                    // belonging to any other prompt would sign this request's data with
                    // that prompt's key.
                    if (result.cryptoObject?.signature !== signature) {
                        settling.reject("Authentication result does not belong to this request", ErrorCodes.INTERNAL)
                        return
                    }
                    try {
                        val signatureBytes = performSign(signature, data)

                        // Base64, not a byte array: the Rust bridge deserializes this through
                        // SignWithKeyResponse, whose `signature` field is base64 on the wire.
                        val signatureBase64 = Base64.encodeToString(signatureBytes, Base64.NO_WRAP)
                        settling.resolveObject(mapOf("signature" to signatureBase64))
                    } catch (e: Exception) {
                        val detailedMessage = "Failed to sign after authentication: ${e.message}"
                        val errorMessage = sanitizeError(detailedMessage, "Failed to sign")
                        logError(
                            "signWithKey (post-auth) failed",
                            "signWithKey (post-auth): $detailedMessage",
                            e,
                        )
                        settling.reject(errorMessage, classifyKeyUseException(e))
                    }
                }

                override fun onAuthenticationError(
                    errorCode: Int,
                    errString: CharSequence,
                ) {
                    super.onAuthenticationError(errorCode, errString)
                    val settling = takePending() ?: return
                    val detailedMessage = "Authentication failed: $errString (code: $errorCode)"
                    val errorMessage = sanitizeError(detailedMessage, "Authentication failed")
                    logError(
                        "signWithKey failed",
                        "signWithKey: $detailedMessage",
                    )
                    settling.reject(errorMessage, classifyBiometricError(errorCode))
                }

                override fun onAuthenticationFailed() {
                    super.onAuthenticationFailed()
                    // Called when a biometric is presented but not recognised.
                    // Do not reject — the user can retry within the same prompt session.
                    Log.d(TAG, "signWithKey: Authentication attempt failed, user can retry")
                }
            }

        // Building, constructing and showing the prompt can each throw synchronously
        // instead of going through the callback (PromptInfo.Builder.build() throws
        // IllegalArgumentException for an unsupported authenticator combination), so
        // route that failure through takePending like every other exit path here -
        // otherwise it escapes to signWithKey's outer catch, double-rejects the
        // invoke, and leaves the slot held forever.
        try {
            if (!promptCanBeShown(
                    fragmentActivity.supportFragmentManager.isStateSaved,
                    fragmentActivity.isFinishing,
                    fragmentActivity.isDestroyed,
                )
            ) {
                takePending()?.reject(
                    "Authentication prompt cannot be shown while the app is not in the foreground",
                    ErrorCodes.USER_CANCELLED,
                )
                return
            }
            // A caller-supplied reason is the only thing that tells the user *what*
            // they are approving — the bytes being signed are never displayed — so
            // it takes precedence over the generic key-name subtitle.
            val promptInfo =
                buildPromptInfo(
                    reason ?: "Sign with key: $keyName",
                    allowedAuthenticatorsFor(userAuthenticationTypeOf(entry)),
                )
            BiometricPrompt(fragmentActivity, executor, callback).authenticate(promptInfo, cryptoObject)
        } catch (e: Exception) {
            val detailedMessage = "Failed to show authentication prompt: ${e.message}"
            val errorMessage = sanitizeError(detailedMessage, "Failed to sign")
            logError(
                "signWithBiometricPrompt failed",
                "signWithBiometricPrompt: $detailedMessage",
                e,
            )
            takePending()?.reject(errorMessage, ErrorCodes.INTERNAL)
        }
    }

    @Command
    fun signWithKey(invoke: Invoke) {
        try {
            val args = invoke.parseArgs(SignWithKeyArgs::class.java)

            if (!checkKeyExists(args.keyName, "signWithKey", invoke)) {
                return
            }

            // Get the private key entry
            val entry =
                getKeyEntry(aliasFor(args.keyName))
                    ?: run {
                        invoke.reject("Failed to get key entry", ErrorCodes.KEY_NOT_FOUND)
                        return
                    }

            // The signature provider hashes the original bytes exactly once.
            val signature = signatureFor(entry)

            // Try to sign directly first - this will work for keys that don't require auth
            // For auth-required keys, this will throw UserNotAuthenticatedException
            try {
                signature.initSign(entry.privateKey)
                val signatureBytes = performSign(signature, args.data)

                // Success - key didn't require authentication
                // Base64, not a byte array: the Rust bridge deserializes this through
                // SignWithKeyResponse, whose `signature` field is base64 on the wire.
                val signatureBase64 = Base64.encodeToString(signatureBytes, Base64.NO_WRAP)
                invoke.resolveObject(mapOf("signature" to signatureBase64))
            } catch (e: Exception) {
                // Check if this is an authentication-required error
                if (isUserNotAuthenticatedException(e)) {
                    Log.d(TAG, "Key requires authentication, showing BiometricPrompt")
                    signWithBiometricPrompt(entry, args.data, args.keyName, args.reason, invoke)
                } else {
                    // Some other error - not auth related
                    val detailedMessage = "Failed to sign: ${e.message}"
                    val errorMessage = sanitizeError(detailedMessage, "Failed to sign")
                    logError(
                        "signWithKey failed",
                        "signWithKey: $detailedMessage",
                        e,
                    )
                    invoke.reject(errorMessage, classifyKeyUseException(e))
                }
            }
        } catch (e: Exception) {
            val detailedMessage = "Failed to sign: ${e.message}"
            val errorMessage = sanitizeError(detailedMessage, "Failed to sign")
            logError(
                "signWithKey failed",
                "signWithKey: $detailedMessage",
                e,
            )
            invoke.reject(errorMessage, classifyKeyUseException(e))
        }
    }

    @Command
    fun deleteKey(invoke: Invoke) {
        val args =
            try {
                invoke.parseArgs(DeleteKeyArgs::class.java)
            } catch (e: Exception) {
                val detailedMessage = "Failed to parse delete arguments: ${e.message}"
                val errorMessage = sanitizeError(detailedMessage, "Failed to delete key")
                logError(
                    "deleteKey failed",
                    "deleteKey: $detailedMessage",
                    e,
                )
                invoke.reject(errorMessage, ErrorCodes.VALIDATION)
                return
            }

        if (!args.requireAuth) {
            performDeleteKey(args, invoke)
            return
        }

        // Authenticate before the key is even looked up. Prompting only for keys
        // that exist would turn the prompt into an existence oracle for a caller
        // holding delete rights but not listing rights.
        authenticateForDeletion(args.reason ?: "Authenticate to delete a secure key", invoke) {
            performDeleteKey(args, invoke)
        }
    }

    /**
     * Shows a device-owner authentication prompt and runs [onAuthenticated] only
     * if it succeeds, rejecting [invoke] on every other path.
     *
     * Uses no `CryptoObject`: nothing here is unlocking a key, it is establishing
     * that a human holding the device credential approved a destructive action.
     * That also keeps the prompt usable when biometry is locked out or unenrolled,
     * since `DEVICE_CREDENTIAL` alone can satisfy it.
     */
    private fun authenticateForDeletion(
        reason: String,
        invoke: Invoke,
        onAuthenticated: () -> Unit,
    ) {
        val fragmentActivity =
            activity as? FragmentActivity
                ?: run {
                    invoke.reject(
                        "Activity is not a FragmentActivity - cannot show authentication UI",
                        ErrorCodes.INTERNAL,
                    )
                    return
                }

        if (!authSlot.tryAcquire()) {
            invoke.reject("Another authentication prompt is already in progress", ErrorCodes.INTERNAL)
            return
        }

        // Guards against the invoke being settled - and the slot released - twice if
        // a callback fires more than once (the same contract signWithBiometricPrompt
        // maintains).
        val pending = AtomicReference<Invoke?>(invoke)

        fun takePending(): Invoke? = pending.getAndSet(null)?.also { authSlot.release() }

        val callback =
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    super.onAuthenticationSucceeded(result)
                    takePending() ?: return
                    onAuthenticated()
                }

                override fun onAuthenticationError(
                    errorCode: Int,
                    errString: CharSequence,
                ) {
                    super.onAuthenticationError(errorCode, errString)
                    val invokeToReject = takePending() ?: return
                    val detailedMessage = "Authentication failed: $errString (code: $errorCode)"
                    val errorMessage = sanitizeError(detailedMessage, "Authentication failed")
                    logError(
                        "deleteKey failed",
                        "deleteKey: $detailedMessage",
                    )
                    invokeToReject.reject(errorMessage, classifyBiometricError(errorCode))
                }

                override fun onAuthenticationFailed() {
                    super.onAuthenticationFailed()
                    // A presented credential was not recognised; the user can
                    // retry within the same prompt, so do not reject yet.
                    Log.d(TAG, "deleteKey: Authentication attempt failed, user can retry")
                }
            }

        try {
            if (!promptCanBeShown(
                    fragmentActivity.supportFragmentManager.isStateSaved,
                    fragmentActivity.isFinishing,
                    fragmentActivity.isDestroyed,
                )
            ) {
                takePending()?.reject(
                    "Authentication prompt cannot be shown while the app is not in the foreground",
                    ErrorCodes.USER_CANCELLED,
                )
                return
            }
            BiometricPrompt(fragmentActivity, executor, callback).authenticate(buildPromptInfo(reason, ANY_AUTHENTICATOR))
        } catch (e: Exception) {
            val detailedMessage = "Failed to show authentication prompt: ${e.message}"
            val errorMessage = sanitizeError(detailedMessage, "Failed to delete key")
            logError(
                "deleteKey failed",
                "deleteKey: $detailedMessage",
                e,
            )
            takePending()?.reject(errorMessage, ErrorCodes.INTERNAL)
        }
    }

    /** The deletion itself, after any authentication gate has been satisfied. */
    @Synchronized
    private fun performDeleteKey(
        args: DeleteKeyArgs,
        invoke: Invoke,
    ) {
        try {
            // If keyName is provided, delete by name (fast path)
            if (args.keyName != null) {
                val alias = aliasFor(args.keyName!!)

                if (!keyStore.containsAlias(alias)) {
                    // Key doesn't exist, but we'll return success anyway (idempotent)
                    val ret = JSObject()
                    ret.put("success", true)
                    invoke.resolve(ret)
                    return
                }

                try {
                    keyStore.deleteEntry(alias)
                    val ret = JSObject()
                    ret.put("success", true)
                    invoke.resolve(ret)
                } catch (e: Exception) {
                    val detailedMessage = "Failed to delete key: ${e.message}"
                    val errorMessage = sanitizeError(detailedMessage, "Failed to delete key")
                    logError(
                        "deleteKey failed",
                        "deleteKey: $detailedMessage",
                        e,
                    )
                    invoke.reject(errorMessage, ErrorCodes.INTERNAL)
                }
                return
            }

            // If publicKey is provided, find the key by public key and delete it
            val targetPublicKey = args.publicKey
            if (targetPublicKey == null) {
                invoke.reject("Either keyName or publicKey must be provided", ErrorCodes.VALIDATION)
                return
            }

            val aliases = keyStore.aliases()
            var found = false

            while (aliases.hasMoreElements()) {
                val alias = aliases.nextElement() as String

                // Only consider keys this plugin created.
                if (keyNameFromAlias(alias) == null) continue

                // Get the public key
                val entry = getKeyEntry(alias) ?: continue
                val publicKeyBase64 = exportPublicKeyBase64(entry) ?: continue

                // Check if this key matches the target public key
                if (publicKeyBase64 == targetPublicKey) {
                    try {
                        keyStore.deleteEntry(alias)
                        found = true
                        break
                    } catch (e: Exception) {
                        val detailedMessage = "Failed to delete key: ${e.message}"
                        val errorMessage = sanitizeError(detailedMessage, "Failed to delete key")
                        logError(
                            "deleteKey failed",
                            "deleteKey: $detailedMessage",
                            e,
                        )
                        invoke.reject(errorMessage, ErrorCodes.INTERNAL)
                        return
                    }
                }
            }

            // Return success whether key was found or not (idempotent)
            val ret = JSObject()
            ret.put("success", true)
            invoke.resolve(ret)
        } catch (e: Exception) {
            val detailedMessage = "Failed to delete key: ${e.message}"
            val errorMessage = sanitizeError(detailedMessage, "Failed to delete key")
            logError(
                "deleteKey failed",
                "deleteKey: $detailedMessage",
                e,
            )
            invoke.reject(errorMessage, ErrorCodes.INTERNAL)
        }
    }
}

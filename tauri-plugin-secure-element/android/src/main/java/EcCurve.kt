package net.kackman.secureelement

import java.math.BigInteger
import java.security.AlgorithmParameters
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec

/** One profile determines generation, public point encoding and signing, including after restart. */
internal enum class EcCurve(
    val wireName: String,
    val parameterName: String,
    val bits: Int,
    val digest: String,
    val signatureAlgorithm: String,
) {
    P256("P-256", "secp256r1", 256, "SHA-256", "SHA256withECDSA"),
    P384("P-384", "secp384r1", 384, "SHA-384", "SHA384withECDSA"),
    P521("P-521", "secp521r1", 521, "SHA-512", "SHA512withECDSA"),
    ;

    val parameters: ECParameterSpec by lazy {
        AlgorithmParameters
            .getInstance("EC")
            .apply {
                init(ECGenParameterSpec(parameterName))
            }.getParameterSpec(ECParameterSpec::class.java)
    }

    fun signature(): Signature = Signature.getInstance(signatureAlgorithm)

    // BigInteger may have a sign byte or omit leading zeros. Never truncate a coordinate.
    internal fun coordinate(value: BigInteger): ByteArray {
        require(value.signum() >= 0 && value.bitLength() <= bits)
        val width = (bits + 7) / 8
        val bytes = value.toByteArray()
        return ByteArray(width).also { bytes.copyInto(it, maxOf(0, width - bytes.size), maxOf(0, bytes.size - width)) }
    }

    companion object {
        fun fromKey(publicKey: ECPublicKey): EcCurve? {
            val actual = publicKey.params
            val profile = values().firstOrNull { it.bits == actual.curve.field.fieldSize } ?: return null
            // Before P-384/P-521 every stored key was P-256 and was used without inspecting
            // its parameters. Keep that: a provider whose spec does not compare equal must not
            // hide existing keys from listKeys or break signing. Generation still cannot
            // substitute a curve, because it compares this result with the requested curve.
            if (profile == P256) return P256
            val expected = profile.parameters
            return profile.takeIf {
                actual.curve == expected.curve && actual.generator == expected.generator &&
                    actual.order == expected.order && actual.cofactor == expected.cofactor
            }
        }

        fun uncompressedPoint(publicKey: ECPublicKey): ByteArray? {
            val curve = fromKey(publicKey) ?: return null
            val point = publicKey.w
            return byteArrayOf(0x04) + curve.coordinate(point.affineX) + curve.coordinate(point.affineY)
        }
    }
}

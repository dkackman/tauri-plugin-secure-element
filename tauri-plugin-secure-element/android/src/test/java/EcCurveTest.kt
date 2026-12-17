package net.kackman.secureelement

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint

class EcCurveTest {
    @Test
    fun `each named curve round trips its uncompressed point and signs with the paired digest`() {
        val profiles =
            listOf(
                Triple("secp256r1", 32, "SHA256withECDSA"),
                Triple("secp384r1", 48, "SHA384withECDSA"),
                Triple("secp521r1", 66, "SHA512withECDSA"),
            )
        for ((name, width, algorithm) in profiles) {
            val pair = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec(name)) }.generateKeyPair()
            val key = pair.public as ECPublicKey
            val curve = checkNotNull(EcCurve.fromKey(key))
            assertEquals(name, curve.parameterName)
            val point = checkNotNull(EcCurve.uncompressedPoint(key))
            assertEquals(1 + width * 2, point.size)
            assertEquals(4, point[0].toInt())
            assertEquals(key.w.affineX, BigInteger(1, point.copyOfRange(1, 1 + width)))
            assertEquals(key.w.affineY, BigInteger(1, point.copyOfRange(1 + width, point.size)))
            val data = "round trip".toByteArray()
            val signature =
                curve.signature().run {
                    initSign(pair.private)
                    update(data)
                    sign()
                }
            assertTrue(
                Signature.getInstance(algorithm).run {
                    initVerify(key)
                    update(data)
                    verify(signature)
                },
            )
        }
    }

    @Test
    fun `P-521 preserves a zero leading byte and the 521st bit`() {
        val high = BigInteger.ONE.shiftLeft(520)
        assertArrayEquals(byteArrayOf(1) + ByteArray(65), EcCurve.P521.coordinate(high))
        assertArrayEquals(ByteArray(65) + byteArrayOf(1), EcCurve.P521.coordinate(BigInteger.ONE))
    }

    @Test
    fun `a 256-bit key is P-256 even when its provider spec does not compare equal`() {
        val key = skewed(generate("secp256r1"))
        assertEquals(EcCurve.P256, EcCurve.fromKey(key))
        assertEquals(65, EcCurve.uncompressedPoint(key)?.size)
    }

    @Test
    fun `larger curves still require an exact parameter match`() {
        val key = generate("secp384r1")
        assertEquals(EcCurve.P384, EcCurve.fromKey(key))
        assertNull(EcCurve.fromKey(skewed(key)))
    }

    private fun generate(name: String): ECPublicKey {
        val generator = KeyPairGenerator.getInstance("EC")
        generator.initialize(ECGenParameterSpec(name))
        return generator.generateKeyPair().public as ECPublicKey
    }

    // Stands in for a provider whose ECParameterSpec does not compare equal to the JVM's.
    private fun skewed(key: ECPublicKey): ECPublicKey {
        val p = key.params
        val generator = ECPoint(p.generator.affineX, p.generator.affineY + BigInteger.ONE)
        val spec = ECParameterSpec(p.curve, generator, p.order, p.cofactor)
        return object : ECPublicKey by key {
            override fun getParams(): ECParameterSpec = spec
        }
    }

    @Test(expected = IllegalArgumentException::class)
    fun `P-384 rejects oversized coordinates rather than truncating`() {
        EcCurve.P384.coordinate(BigInteger.ONE.shiftLeft(384))
    }
}

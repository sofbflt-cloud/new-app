package com.celzero.bravedns.features

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class LocalBackupCodecTest {
    @Test fun authenticatedEnvelopeRoundTrips() {
        val key = ByteArray(32) { it.toByte() }
        val plain = "local backup – private rules".toByteArray()
        val first = LocalBackupCodec.encrypt(plain, key)
        val second = LocalBackupCodec.encrypt(plain, key)
        assertArrayEquals(plain, LocalBackupCodec.decrypt(first, key))
        assertNotEquals(first.toList(), second.toList())
    }

    @Test(expected = javax.crypto.AEADBadTagException::class)
    fun modifiedEnvelopeIsRejected() {
        val key = ByteArray(32) { (it + 1).toByte() }
        val encrypted = LocalBackupCodec.encrypt("secret".toByteArray(), key)
        encrypted[encrypted.lastIndex] = (encrypted.last().toInt() xor 1).toByte()
        LocalBackupCodec.decrypt(encrypted, key)
    }

    @Test fun csvAndJsonEscapeUserData() {
        val csv = FeatureExport.csv(listOf(listOf("name", "note"), listOf("a,b", "say \"hi\"")))
        assertTrue(csv.contains("\"a,b\""))
        val json = FeatureExport.json(listOf(mapOf("text" to "line\nbreak", "nullable" to null)))
        assertTrue(json.contains("\\n"))
        assertTrue(json.contains("\"nullable\":null"))
    }
}

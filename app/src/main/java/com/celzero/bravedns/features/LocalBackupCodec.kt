/*
 * Copyright 2026 MOUHAMED MA
 * Licensed under the Apache License, Version 2.0.
 */
package com.celzero.bravedns.features

import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Versioned authenticated backup envelope. The Android integration must obtain
 * the 256-bit key from Android Keystore; this class never stores or derives keys.
 */
object LocalBackupCodec {
    private val magic = byteArrayOf(0x52, 0x44, 0x42, 0x4b) // RDBK
    private const val VERSION: Byte = 1
    private const val NONCE_BYTES = 12
    private const val TAG_BITS = 128

    fun encrypt(plainText: ByteArray, key: ByteArray): ByteArray {
        require(key.size == 32) { "AES-256 key must be exactly 32 bytes" }
        val nonce = ByteArray(NONCE_BYTES).also(SecureRandom()::nextBytes)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(TAG_BITS, nonce))
        cipher.updateAAD(magic + byteArrayOf(VERSION))
        val encrypted = cipher.doFinal(plainText)
        return ByteBuffer.allocate(magic.size + 1 + NONCE_BYTES + encrypted.size)
            .put(magic).put(VERSION).put(nonce).put(encrypted).array()
    }

    fun decrypt(envelope: ByteArray, key: ByteArray): ByteArray {
        require(key.size == 32) { "AES-256 key must be exactly 32 bytes" }
        require(envelope.size >= magic.size + 1 + NONCE_BYTES + 16) { "Backup is truncated" }
        val header = envelope.copyOfRange(0, magic.size)
        require(header.contentEquals(magic)) { "Unrecognized backup format" }
        require(envelope[magic.size] == VERSION) { "Unsupported backup version" }
        val nonceStart = magic.size + 1
        val nonce = envelope.copyOfRange(nonceStart, nonceStart + NONCE_BYTES)
        val cipherText = envelope.copyOfRange(nonceStart + NONCE_BYTES, envelope.size)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(TAG_BITS, nonce))
        cipher.updateAAD(magic + byteArrayOf(VERSION))
        return cipher.doFinal(cipherText)
    }
}

object FeatureExport {
    fun csv(rows: List<List<String>>): String = rows.joinToString("\n") { row ->
        row.joinToString(",") { value ->
            "\"" + value.replace("\"", "\"\"").replace("\r", " ").replace("\n", " ") + "\""
        }
    }

    /** Minimal deterministic JSON array-of-objects serializer for flat string records. */
    fun json(records: List<Map<String, String?>>): String = records.joinToString(
        prefix = "[", postfix = "]", separator = ","
    ) { record ->
        record.toSortedMap().entries.joinToString(prefix = "{", postfix = "}", separator = ",") {
            "\"" + escapeJson(it.key) + "\":" +
                (it.value?.let { value -> "\"" + escapeJson(value) + "\"" } ?: "null")
        }
    }

    private fun escapeJson(value: String): String = buildString {
        value.forEach { ch ->
            when (ch) {
                '\\' -> append("\\\\")
                '\"' -> append("\\\"")
                '\n' -> append("\\n")
                '\r' -> append("\\r")
                '\t' -> append("\\t")
                else -> if (ch.code < 0x20) append("\\u%04x".format(ch.code)) else append(ch)
            }
        }
    }
}

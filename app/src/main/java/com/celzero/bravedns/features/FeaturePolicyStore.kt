/*
 * Copyright 2026 MOUHAMED MA
 * Licensed under the Apache License, Version 2.0.
 */
package com.celzero.bravedns.features

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import com.google.gson.Gson
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Encrypted, local-only persistence for New-App policy metadata.
 * The AES key is non-exportable and is held by Android Keystore.
 * No network APIs are used by this class.
 */
class FeaturePolicyStore(context: Context) {
    private val prefs = context.applicationContext.getSharedPreferences(
        "new_app_feature_policy_v1",
        Context.MODE_PRIVATE
    )
    private val gson = Gson()

    @Synchronized
    fun load(): FeatureRuleState {
        val encoded = prefs.getString(KEY_STATE, null) ?: return FeatureRuleState()
        return try {
            val envelope = Base64.decode(encoded, Base64.NO_WRAP)
            require(envelope.size > NONCE_BYTES)
            val nonce = envelope.copyOfRange(0, NONCE_BYTES)
            val ciphertext = envelope.copyOfRange(NONCE_BYTES, envelope.size)
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, getOrCreateKey(), GCMParameterSpec(TAG_BITS, nonce))
            cipher.updateAAD(AAD.toByteArray(Charsets.UTF_8))
            gson.fromJson(String(cipher.doFinal(ciphertext), Charsets.UTF_8), FeatureRuleState::class.java)
                ?: FeatureRuleState()
        } catch (e: Exception) {
            throw IllegalStateException(
                "Local feature policy could not be decrypted; stored data was kept intact",
                e
            )
        }
    }

    @Synchronized
    fun save(state: FeatureRuleState) {
        val plaintext = gson.toJson(state).toByteArray(Charsets.UTF_8)
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey())
        cipher.updateAAD(AAD.toByteArray(Charsets.UTF_8))
        val envelope = cipher.iv + cipher.doFinal(plaintext)
        check(prefs.edit().putString(KEY_STATE, Base64.encodeToString(envelope, Base64.NO_WRAP)).commit()) {
            "Could not persist local feature policy"
        }
    }

    @Synchronized
    fun clear() {
        prefs.edit().remove(KEY_STATE).commit()
    }

    private fun getOrCreateKey(): SecretKey {
        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        (keyStore.getKey(KEY_ALIAS, null) as? SecretKey)?.let { return it }
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        generator.init(
            KeyGenParameterSpec.Builder(
                KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setRandomizedEncryptionRequired(true)
                .setKeySize(256)
                .build()
        )
        return generator.generateKey()
    }

    private companion object {
        const val KEY_STATE = "encrypted_state"
        const val KEY_ALIAS = "new_app_feature_policy_aes"
        const val ANDROID_KEYSTORE = "AndroidKeyStore"
        const val TRANSFORMATION = "AES/GCM/NoPadding"
        const val NONCE_BYTES = 12
        const val TAG_BITS = 128
        const val AAD = "new-app-feature-policy:v1"
    }
}

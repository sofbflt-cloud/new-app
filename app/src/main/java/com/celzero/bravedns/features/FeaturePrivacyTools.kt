/*
 * Copyright 2026 MOUHAMED MA
 * Licensed under the Apache License, Version 2.0.
 */
package com.celzero.bravedns.features

import android.content.Context
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.content.ContextCompat

enum class RiskBand { LOW, GUARDED, HIGH, CRITICAL }

data class DomainRiskEvidence(
    val malwareListMatch: Boolean = false,
    val phishingListMatch: Boolean = false,
    val manuallyBlocked: Boolean = false,
    val trackerListMatch: Boolean = false,
    val dnsRebindingObserved: Boolean = false,
    val suspiciousTtlObserved: Boolean = false,
    val tlsIdentityFailure: Boolean = false,
    val dnssecValidated: Boolean? = null,
    val firstSeenForApp: Boolean = false
)

data class DomainRiskReport(
    val score: Int,
    val band: RiskBand,
    val evidence: List<String>,
    val recommendations: List<String>
)

/**
 * Preview validation build marker: this branch tests the exact implementation snapshot.
 * Transparent local risk scoring. This class never performs reputation lookups:
 * callers must provide evidence already present in local blocklists and logs.
 */
object LocalDomainRiskAnalyzer {
    fun assess(evidence: DomainRiskEvidence): DomainRiskReport {
        val findings = mutableListOf<String>()
        val recommendations = mutableListOf<String>()
        var score = 0

        if (evidence.malwareListMatch) {
            score += 70
            findings += "Matched a locally installed malware list"
            recommendations += "Keep this domain blocked and review the source list"
        }
        if (evidence.phishingListMatch) {
            score += 65
            findings += "Matched a locally installed phishing list"
            recommendations += "Keep this domain blocked"
        }
        if (evidence.manuallyBlocked) {
            score += 45
            findings += "Explicitly blocked by the user's local policy"
        }
        if (evidence.dnsRebindingObserved) {
            score += 55
            findings += "Possible DNS rebinding pattern observed in local answers"
            recommendations += "Review address changes and do not allow private-address answers blindly"
        }
        if (evidence.tlsIdentityFailure) {
            score += 40
            findings += "TLS identity or certificate validation failed"
            recommendations += "Do not bypass certificate verification"
        }
        if (evidence.suspiciousTtlObserved) {
            score += 15
            findings += "DNS TTL is outside the configured review range"
        }
        if (evidence.trackerListMatch) {
            score += 12
            findings += "Matched a locally installed tracking list"
        }
        if (evidence.firstSeenForApp) {
            score += 5
            findings += "First observed for this app in the available local history"
        }
        if (evidence.dnssecValidated == true) {
            findings += "DNSSEC validation succeeded on the observed response"
        } else if (evidence.dnssecValidated == false) {
            findings += "DNSSEC was not validated on the observed response"
        }

        val bounded = score.coerceIn(0, 100)
        val band = when {
            bounded >= 80 -> RiskBand.CRITICAL
            bounded >= 50 -> RiskBand.HIGH
            bounded >= 20 -> RiskBand.GUARDED
            else -> RiskBand.LOW
        }
        if (findings.isEmpty()) findings += "No local risk evidence was supplied; this is not a reputation verdict"
        if (recommendations.isEmpty()) recommendations += "No automatic rule change was made"
        else recommendations += "Review the evidence before changing any rule"

        return DomainRiskReport(bounded, band, findings, recommendations.distinct())
    }
}

enum class RedactionMode { NONE, MASK_DOMAINS, MASK_IPS, MASK_IDENTIFIERS, STRICT }

/** Formatting-only redaction; it does not modify the underlying stored log rows. */
object LocalLogRedactor {
    private val domainRegex = Regex("(?i)(?<![a-z0-9_-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]{2,}(?![a-z0-9_-])")
    private val ipv4Regex = Regex("(?<![0-9])(?:[0-9]{1,3}\\.){3}[0-9]{1,3}(?![0-9])")
    private val uidRegex = Regex("(?i)\\b(uid|user|app)\\s*[=:]\\s*([0-9]+)")

    fun redact(input: String, mode: RedactionMode): String {
        if (mode == RedactionMode.NONE) return input
        var value = input
        if (mode == RedactionMode.MASK_DOMAINS || mode == RedactionMode.STRICT) {
            value = domainRegex.replace(value) { match ->
                val tld = match.value.substringAfterLast('.', "")
                "***.$tld"
            }
        }
        if (mode == RedactionMode.MASK_IPS || mode == RedactionMode.STRICT) {
            value = ipv4Regex.replace(value, "x.x.x.x")
        }
        if (mode == RedactionMode.MASK_IDENTIFIERS || mode == RedactionMode.STRICT) {
            value = uidRegex.replace(value) { match -> match.groupValues[1] + "=***" }
        }
        return value
    }
}

data class PermissionFinding(
    val permission: String,
    val label: String,
    val category: String,
    val granted: Boolean
)

/**
 * Inspects only the package's declared/requested Android permissions.
 * It does not claim to inspect SDK trackers, runtime network behavior, or hidden code.
 */
object AppPrivacyInspector {
    private val sensitiveCategories = mapOf(
        "android.permission.CAMERA" to "Camera",
        "android.permission.RECORD_AUDIO" to "Microphone",
        "android.permission.ACCESS_FINE_LOCATION" to "Precise location",
        "android.permission.ACCESS_COARSE_LOCATION" to "Approximate location",
        "android.permission.ACCESS_BACKGROUND_LOCATION" to "Background location",
        "android.permission.READ_CONTACTS" to "Contacts",
        "android.permission.WRITE_CONTACTS" to "Contacts",
        "android.permission.READ_CALENDAR" to "Calendar",
        "android.permission.WRITE_CALENDAR" to "Calendar",
        "android.permission.READ_SMS" to "SMS",
        "android.permission.RECEIVE_SMS" to "SMS",
        "android.permission.SEND_SMS" to "SMS",
        "android.permission.READ_CALL_LOG" to "Call history",
        "android.permission.WRITE_CALL_LOG" to "Call history",
        "android.permission.READ_PHONE_STATE" to "Phone state",
        "android.permission.CALL_PHONE" to "Phone calls",
        "android.permission.BODY_SENSORS" to "Body sensors",
        "android.permission.ACTIVITY_RECOGNITION" to "Physical activity",
        "android.permission.READ_MEDIA_IMAGES" to "Photos",
        "android.permission.READ_MEDIA_VIDEO" to "Videos",
        "android.permission.READ_MEDIA_AUDIO" to "Audio files",
        "android.permission.READ_EXTERNAL_STORAGE" to "Shared storage",
        "android.permission.WRITE_EXTERNAL_STORAGE" to "Shared storage",
        "android.permission.BLUETOOTH_SCAN" to "Nearby devices",
        "android.permission.BLUETOOTH_CONNECT" to "Nearby devices",
        "android.permission.NEARBY_WIFI_DEVICES" to "Nearby Wi-Fi devices"
    )

    fun inspect(context: Context, packageName: String): List<PermissionFinding> {
        val pm = context.packageManager
        val info: PackageInfo = try {
            if (Build.VERSION.SDK_INT >= 33) {
                pm.getPackageInfo(
                    packageName,
                    PackageManager.PackageInfoFlags.of(PackageManager.GET_PERMISSIONS.toLong())
                )
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageInfo(packageName, PackageManager.GET_PERMISSIONS)
            }
        } catch (e: Exception) {
            return emptyList()
        }

        return info.requestedPermissions.orEmpty()
            .mapNotNull { permission ->
                val category = sensitiveCategories[permission] ?: return@mapNotNull null
                val granted = try {
                    ContextCompat.checkSelfPermission(context, permission) ==
                        PackageManager.PERMISSION_GRANTED
                } catch (_: Exception) {
                    false
                }
                PermissionFinding(
                    permission = permission,
                    label = permission.substringAfterLast('.'),
                    category = category,
                    granted = granted
                )
            }
            .distinctBy { it.permission }
            .sortedWith(compareByDescending<PermissionFinding> { it.granted }.thenBy { it.category })
    }
}

object FeatureRetentionPolicy {
    fun cutoffTimestamp(nowMillis: Long, retentionDays: Int): Long {
        require(retentionDays in 1..3650) { "Retention must be between 1 and 3650 days" }
        val retentionMillis = retentionDays.toLong() * 24L * 60L * 60L * 1000L
        return (nowMillis - retentionMillis).coerceAtLeast(0L)
    }
}

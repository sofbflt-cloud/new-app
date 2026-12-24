/*
 * Copyright 2026 MOUHAMED MA
 * Licensed under the Apache License, Version 2.0.
 */
package com.celzero.bravedns.features

import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.URI

enum class DnsResponseState { SUCCESS, NXDOMAIN, SERVFAIL, REFUSED, TIMEOUT, MALFORMED, EMPTY }

data class DnsAnswer(
    val owner: String,
    val address: String,
    val ttlSeconds: Long,
    val cnameTarget: String? = null
)

data class DnsAssessment(
    val state: DnsResponseState,
    val issues: List<String>,
    val privateAddressAnswers: List<String>,
    val suspiciousTtlAnswers: List<String>
)

data class EndpointAssessment(
    val valid: Boolean,
    val normalizedUri: String?,
    val issues: List<String>
)

object FeatureDiagnostics {
    private val privateV4 = listOf(
        "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
        "127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10",
        "0.0.0.0/8", "224.0.0.0/4"
    )

    /** Offline analysis only: does not send DNS queries or capture traffic. */
    fun assessDnsResponse(
        state: DnsResponseState,
        answers: List<DnsAnswer>,
        previousPublicAddresses: Set<String> = emptySet()
    ): DnsAssessment {
        val issues = mutableListOf<String>()
        if (state != DnsResponseState.SUCCESS) issues += when (state) {
            DnsResponseState.NXDOMAIN -> "Name does not exist (NXDOMAIN)"
            DnsResponseState.SERVFAIL -> "Resolver failed to process the query"
            DnsResponseState.REFUSED -> "Resolver refused the query"
            DnsResponseState.TIMEOUT -> "No response before timeout"
            DnsResponseState.MALFORMED -> "Response could not be parsed"
            DnsResponseState.EMPTY -> "Successful response contains no answer records"
            DnsResponseState.SUCCESS -> ""
        }
        if (state == DnsResponseState.SUCCESS && answers.isEmpty()) {
            issues += "Empty successful DNS response"
        }
        val privateAnswers = answers.filter { isPrivateOrSpecialAddress(it.address) }.map { it.address }.distinct()
        if (privateAnswers.isNotEmpty()) issues += "Private or special-use address returned"
        val suspiciousTtl = answers.filter { it.ttlSeconds < 0 || it.ttlSeconds > 604800 }.map { it.owner }
        if (suspiciousTtl.isNotEmpty()) issues += "TTL outside the conservative 0–7 day review range"
        val current = answers.map { it.address }.toSet()
        if (previousPublicAddresses.isNotEmpty() && current.isNotEmpty() &&
            current.any(::isPrivateOrSpecialAddress) && previousPublicAddresses.any { !isPrivateOrSpecialAddress(it) }) {
            issues += "Possible DNS rebinding: public answers changed to private/special-use addresses"
        }
        return DnsAssessment(state, issues.distinct(), privateAnswers, suspiciousTtl)
    }

    fun validateEndpoint(raw: String, allowHttp: Boolean = false): EndpointAssessment {
        val issues = mutableListOf<String>()
        val uri = try { URI(raw.trim()) } catch (_: Exception) {
            return EndpointAssessment(false, null, listOf("Malformed endpoint URI"))
        }
        val scheme = uri.scheme?.lowercase()
        if (scheme !in if (allowHttp) setOf("https", "http") else setOf("https")) {
            issues += if (allowHttp) "Only HTTPS or explicitly permitted HTTP is supported"
            else "HTTPS is required"
        }
        if (uri.host.isNullOrBlank()) issues += "Endpoint host is missing"
        if (uri.userInfo != null) issues += "Credentials embedded in endpoint URLs are rejected"
        if (uri.fragment != null) issues += "URL fragments are not sent to servers and should be removed"
        if (uri.port !in -1..65535) issues += "Invalid TCP port"
        val normalized = if (issues.isEmpty()) uri.normalize().toASCIIString() else null
        return EndpointAssessment(issues.isEmpty(), normalized, issues)
    }

    fun isPrivateOrSpecialAddress(raw: String): Boolean {
        // Accept IP literals only. Never resolve hostnames from this offline analyzer.
        val value = raw.trim()
        val isV4Literal = value.matches(Regex("[0-9]{1,3}(\\\\.[0-9]{1,3}){3}"))
        val isV6Literal = value.contains(':') && value.matches(Regex("[0-9a-fA-F:.%]+"))
        if (!isV4Literal && !isV6Literal) return false
        val address = try { InetAddress.getByName(value) } catch (_: Exception) { return false }
        if (address.isAnyLocalAddress || address.isLoopbackAddress ||
            address.isLinkLocalAddress || address.isSiteLocalAddress || address.isMulticastAddress) return true
        if (address is Inet4Address) {
            val bytes = address.address.map { it.toInt() and 0xff }
            val a = bytes[0]; val b = bytes[1]
            return a == 0 || a == 10 || a == 127 || a >= 224 ||
                (a == 169 && b == 254) || (a == 172 && b in 16..31) ||
                (a == 192 && b == 168) || (a == 100 && b in 64..127)
        }
        if (address is Inet6Address) {
            val first = address.address[0].toInt() and 0xff
            return (first and 0xfe) == 0xfc // unique-local fc00::/7
        }
        return false
    }

    fun classifyAddress(raw: String): String {
        val address = try { InetAddress.getByName(raw) } catch (_: Exception) { return "invalid" }
        return when {
            address is Inet6Address && address.isIPv4CompatibleAddress -> "ipv4-compatible"
            address is Inet6Address && (address.address.take(12).all { it == 0.toByte() }) -> "ipv4-mapped-or-compatible"
            address is Inet6Address -> "ipv6"
            address is Inet4Address -> "ipv4"
            else -> "unknown"
        }
    }

    /** Conservative client-side guidance; the caller must verify path MTU on the active route. */
    fun suggestedTunnelMtu(ipv6: Boolean, underlyingMtu: Int? = null): Int {
        val base = if (ipv6) 1280 else 1500
        val path = underlyingMtu?.takeIf { it in 576..9000 } ?: base
        return (path - if (ipv6) 80 else 60).coerceAtLeast(576).coerceAtMost(1500)
    }

    fun isValidDomainName(input: String): Boolean {
        val value = input.trim().trimEnd('.')
        if (value.isEmpty() || value.length > 253 || value.contains("..")) return false
        return value.split('.').all { label ->
            label.isNotEmpty() && label.length <= 63 &&
                label.first().isLetterOrDigit() && label.last().isLetterOrDigit() &&
                label.all { it.isLetterOrDigit() || it == '-' }
        }
    }

    fun normalizeDomain(input: String): String? =
        input.trim().trimEnd('.').lowercase().takeIf(::isValidDomainName)
}

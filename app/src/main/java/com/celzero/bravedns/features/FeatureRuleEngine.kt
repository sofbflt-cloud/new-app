/*
 * Copyright 2026 MOUHAMED MA
 * Licensed under the Apache License, Version 2.0.
 */
package com.celzero.bravedns.features

import java.util.UUID
import java.util.concurrent.locks.ReentrantReadWriteLock
import kotlin.concurrent.read
import kotlin.concurrent.write

/**
 * Local-first rule workspace used by the advanced policy layer.
 *
 * This engine is deliberately independent from Android services. Callers must
 * translate a decision into the existing Rethink firewall/DNS managers; it
 * never claims to enforce a packet rule by itself.
 */
enum class PolicyAction { ALLOW, BLOCK, ROUTE, INHERIT }
enum class PolicyTarget { APPLICATION, DOMAIN, IP, NETWORK, PROFILE }
enum class NetworkKind { WIFI, CELLULAR, ETHERNET, VPN, OTHER }

data class RuleCondition(
    val appId: String? = null,
    val domain: String? = null,
    val ipOrCidr: String? = null,
    val network: NetworkKind? = null,
    val wifiSsid: String? = null,
    val chargingRequired: Boolean? = null,
    val screenInteractive: Boolean? = null,
    val startMinuteLocal: Int? = null,
    val endMinuteLocal: Int? = null,
    val daysOfWeek: Set<Int> = emptySet()
)

data class PolicyRule(
    val id: String = UUID.randomUUID().toString(),
    val name: String,
    val target: PolicyTarget,
    val action: PolicyAction,
    val priority: Int = 100,
    val enabled: Boolean = true,
    val condition: RuleCondition = RuleCondition(),
    val tags: Set<String> = emptySet(),
    val notes: String = "",
    val createdAt: Long = System.currentTimeMillis(),
    val updatedAt: Long = createdAt,
    val hitCount: Long = 0,
    val lastHitAt: Long? = null
)

data class PolicyContext(
    val appId: String? = null,
    val domain: String? = null,
    val ip: String? = null,
    val network: NetworkKind? = null,
    val wifiSsid: String? = null,
    val charging: Boolean? = null,
    val screenInteractive: Boolean? = null,
    val minuteOfDay: Int,
    val dayOfWeek: Int,
    val target: PolicyTarget? = null
)

data class TemporaryException(
    val id: String = UUID.randomUUID().toString(),
    val appId: String? = null,
    val domain: String? = null,
    val expiresAt: Long,
    val reason: String
)

data class PolicySnapshot(
    val id: String = UUID.randomUUID().toString(),
    val createdAt: Long = System.currentTimeMillis(),
    val rules: List<PolicyRule>,
    val label: String
)

data class PolicyDecision(
    val action: PolicyAction,
    val matchedRuleId: String?,
    val explanation: String,
    val conflictingRuleIds: List<String> = emptyList()
)

class FeatureRuleEngine {
    private val lock = ReentrantReadWriteLock()
    private val rules = linkedMapOf<String, PolicyRule>()
    private val exceptions = linkedMapOf<String, TemporaryException>()
    private val snapshots = ArrayDeque<PolicySnapshot>()

    fun allRules(): List<PolicyRule> = lock.read { rules.values.sortedWith(ruleOrder) }

    fun upsert(rule: PolicyRule): PolicyRule = lock.write {
        val normalized = rule.copy(
            name = rule.name.trim(),
            tags = rule.tags.map { it.trim().lowercase() }.filter { it.isNotEmpty() }.toSet(),
            notes = rule.notes.trim(),
            updatedAt = System.currentTimeMillis()
        )
        require(normalized.name.isNotBlank()) { "Rule name cannot be empty" }
        require(normalized.priority in 0..10000) { "Priority must be between 0 and 10000" }
        require(normalized.condition.startMinuteLocal == null || normalized.condition.startMinuteLocal in 0..1439)
        require(normalized.condition.endMinuteLocal == null || normalized.condition.endMinuteLocal in 0..1439)
        rules[normalized.id] = normalized
        normalized
    }

    fun remove(ruleId: String): Boolean = lock.write { rules.remove(ruleId) != null }

    /** Applies a whole set as one in-memory transaction; on validation failure nothing changes. */
    fun applyAtomically(changes: List<PolicyRule>, deleteIds: Set<String> = emptySet()) = lock.write {
        val before = LinkedHashMap(rules)
        try {
            deleteIds.forEach(rules::remove)
            changes.forEach { candidate ->
                require(candidate.name.isNotBlank())
                require(candidate.priority in 0..10000)
                require(candidate.condition.startMinuteLocal == null || candidate.condition.startMinuteLocal in 0..1439)
                require(candidate.condition.endMinuteLocal == null || candidate.condition.endMinuteLocal in 0..1439)
            }
            changes.forEach { rules[it.id] = it.copy(updatedAt = System.currentTimeMillis()) }
        } catch (failure: Throwable) {
            rules.clear()
            rules.putAll(before)
            throw failure
        }
    }

    fun preview(context: PolicyContext, now: Long = System.currentTimeMillis()): PolicyDecision = lock.read {
        val activeException = exceptions.values.firstOrNull {
            it.expiresAt > now &&
                (it.appId == null || it.appId == context.appId) &&
                (it.domain == null || normalizeDomain(it.domain) == normalizeDomain(context.domain.orEmpty()))
        }
        if (activeException != null) {
            return@read PolicyDecision(PolicyAction.ALLOW, null, "Temporary exception: ${activeException.reason}")
        }

        val matched = rules.values.filter { it.enabled && (context.target == null || it.target == context.target || it.target == PolicyTarget.APPLICATION || it.target == PolicyTarget.PROFILE) && matches(it.condition, context) }.sortedWith(ruleOrder)
        val winner = matched.firstOrNull()
        if (winner == null) return@read PolicyDecision(PolicyAction.INHERIT, null, "No matching custom rule")
        val conflicts = matched.drop(1).filter { it.action != winner.action }.map { it.id }
        PolicyDecision(
            winner.action,
            winner.id,
            "Matched '${winner.name}' (priority ${winner.priority})",
            conflicts
        )
    }

    /** Records a hit after the caller has actually enforced the returned decision. */
    fun recordEnforcedHit(ruleId: String, at: Long = System.currentTimeMillis()) = lock.write {
        val rule = rules[ruleId] ?: return@write
        rules[ruleId] = rule.copy(hitCount = rule.hitCount + 1, lastHitAt = at)
    }

    fun addTemporaryException(exception: TemporaryException) = lock.write {
        require(exception.expiresAt > System.currentTimeMillis()) { "Exception must expire in the future" }
        require(exception.appId != null || exception.domain != null) { "Exception must target an app or domain" }
        exceptions[exception.id] = exception
    }

    fun removeTemporaryException(id: String): Boolean = lock.write { exceptions.remove(id) != null }

    fun activeExceptions(now: Long = System.currentTimeMillis()): List<TemporaryException> = lock.write {
        exceptions.entries.removeIf { it.value.expiresAt <= now }
        exceptions.values.sortedBy { it.expiresAt }
    }

    fun unusedRules(before: Long): List<PolicyRule> = lock.read {
        rules.values.filter { it.enabled && (it.lastHitAt ?: it.createdAt) < before }
    }

    fun conflicts(): List<Pair<PolicyRule, PolicyRule>> = lock.read {
        val active = rules.values.filter { it.enabled }
        buildList {
            for (i in active.indices) for (j in i + 1 until active.size) {
                val a = active[i]
                val b = active[j]
                if (a.action != b.action && sameScope(a.condition, b.condition)) add(a to b)
            }
        }
    }

    fun saveSnapshot(label: String): PolicySnapshot = lock.write {
        require(label.isNotBlank())
        val snapshot = PolicySnapshot(rules = rules.values.toList(), label = label.trim())
        snapshots.addLast(snapshot)
        while (snapshots.size > 20) snapshots.removeFirst()
        snapshot
    }

    fun restoreSnapshot(snapshotId: String): Boolean = lock.write {
        val snapshot = snapshots.firstOrNull { it.id == snapshotId } ?: return@write false
        val restored = snapshot.rules.associateBy { it.id }
        rules.clear()
        rules.putAll(restored)
        true
    }

    fun snapshots(): List<PolicySnapshot> = lock.read { snapshots.toList() }

    private fun matches(c: RuleCondition, x: PolicyContext): Boolean {
        if (c.appId != null && c.appId != x.appId) return false
        if (c.domain != null && !domainMatches(c.domain, x.domain.orEmpty())) return false
        if (c.ipOrCidr != null && c.ipOrCidr != x.ip) return false
        if (c.network != null && c.network != x.network) return false
        if (c.wifiSsid != null && c.wifiSsid != x.wifiSsid) return false
        if (c.chargingRequired != null && c.chargingRequired != x.charging) return false
        if (c.screenInteractive != null && c.screenInteractive != x.screenInteractive) return false
        if (c.daysOfWeek.isNotEmpty() && x.dayOfWeek !in c.daysOfWeek) return false
        val start = c.startMinuteLocal
        val end = c.endMinuteLocal
        if (start != null && end != null) {
            val inWindow = if (start <= end) x.minuteOfDay in start..end
            else x.minuteOfDay >= start || x.minuteOfDay <= end
            if (!inWindow) return false
        } else if (start != null && x.minuteOfDay < start) return false
        else if (end != null && x.minuteOfDay > end) return false
        return true
    }

    private fun sameScope(a: RuleCondition, b: RuleCondition): Boolean =
        a.appId == b.appId && a.domain == b.domain && a.ipOrCidr == b.ipOrCidr &&
            a.network == b.network && a.wifiSsid == b.wifiSsid

    private fun domainMatches(ruleDomain: String, candidate: String): Boolean {
        val rule = normalizeDomain(ruleDomain)
        val value = normalizeDomain(candidate)
        return rule.isNotEmpty() && (value == rule || value.endsWith(".$rule"))
    }

    private fun normalizeDomain(value: String): String =
        value.trim().trimEnd('.').lowercase()

    private companion object {
        val ruleOrder = compareByDescending<PolicyRule> { it.priority }
            .thenByDescending { it.updatedAt }
            .thenBy { it.id }
    }
}

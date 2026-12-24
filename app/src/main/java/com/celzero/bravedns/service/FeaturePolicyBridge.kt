/*
 * Copyright 2026 MOUHAMED MA
 * Licensed under the Apache License, Version 2.0.
 */
package com.celzero.bravedns.service

import com.celzero.bravedns.features.FeatureRuleEngine
import com.celzero.bravedns.features.NetworkKind
import com.celzero.bravedns.features.PolicyAction
import com.celzero.bravedns.features.PolicyContext
import com.celzero.bravedns.features.PolicyRule
import com.celzero.bravedns.features.PolicyTarget
import java.util.Calendar

/**
 * Connects New-App domain/application rules to the existing DNS decision path.
 *
 * The bridge intentionally handles only ALLOW and BLOCK. Routing remains controlled by
 * Rethink's established proxy and VPN managers. Rules are currently process-local; durable
 * rule storage and the management UI are separate implementation tasks.
 */
object FeaturePolicyBridge {
    private val engine = FeatureRuleEngine()

    fun upsert(rule: PolicyRule): PolicyRule = engine.upsert(rule)

    fun remove(ruleId: String): Boolean = engine.remove(ruleId)

    fun rules(): List<PolicyRule> = engine.allRules()

    fun domainOverride(domain: String, uid: Int, now: Long = System.currentTimeMillis()): PolicyAction? {
        val calendar = Calendar.getInstance().apply { timeInMillis = now }
        val decision = engine.preview(
            PolicyContext(
                appId = uid.toString(),
                domain = domain,
                network = NetworkKind.OTHER,
                minuteOfDay = calendar.get(Calendar.HOUR_OF_DAY) * 60 + calendar.get(Calendar.MINUTE),
                dayOfWeek = calendar.get(Calendar.DAY_OF_WEEK),
                target = PolicyTarget.DOMAIN
            ),
            now
        )
        return when (decision.action) {
            PolicyAction.ALLOW, PolicyAction.BLOCK -> decision.action
            PolicyAction.ROUTE, PolicyAction.INHERIT -> null
        }
    }

    fun recordEnforcedHit(ruleId: String) = engine.recordEnforcedHit(ruleId)
}

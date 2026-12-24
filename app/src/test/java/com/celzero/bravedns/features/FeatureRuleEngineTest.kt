package com.celzero.bravedns.features

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class FeatureRuleEngineTest {
    @Test fun higherPriorityRuleWinsAndReportsConflict() {
        val engine = FeatureRuleEngine()
        val broad = PolicyRule(name = "Block tracker", target = PolicyTarget.DOMAIN,
            action = PolicyAction.BLOCK, priority = 50,
            condition = RuleCondition(domain = "tracker.example"))
        val override = PolicyRule(name = "Allow app", target = PolicyTarget.APPLICATION,
            action = PolicyAction.ALLOW, priority = 100,
            condition = RuleCondition(domain = "tracker.example", appId = "com.example.app"))
        engine.upsert(broad)
        engine.upsert(override)
        val decision = engine.preview(PolicyContext(
            appId = "com.example.app", domain = "cdn.tracker.example",
            minuteOfDay = 500, dayOfWeek = 2
        ))
        assertEquals(PolicyAction.ALLOW, decision.action)
        assertEquals(override.id, decision.matchedRuleId)
        assertTrue(decision.conflictingRuleIds.contains(broad.id))
    }

    @Test fun temporaryExceptionExpiresAndIsScoped() {
        val engine = FeatureRuleEngine()
        val rule = engine.upsert(PolicyRule(name = "Block", target = PolicyTarget.APPLICATION,
            action = PolicyAction.BLOCK, condition = RuleCondition(appId = "app")))
        engine.addTemporaryException(TemporaryException(
            appId = "app", expiresAt = System.currentTimeMillis() + 60_000, reason = "Test"
        ))
        val ctx = PolicyContext(appId = "app", minuteOfDay = 0, dayOfWeek = 1)
        assertEquals(PolicyAction.ALLOW, engine.preview(ctx).action)
        engine.activeExceptions(System.currentTimeMillis() + 120_000)
        assertEquals(PolicyAction.BLOCK, engine.preview(ctx).action)
        assertEquals(rule.id, engine.preview(ctx).matchedRuleId)
    }

    @Test fun failedAtomicUpdateRollsBack() {
        val engine = FeatureRuleEngine()
        val original = engine.upsert(PolicyRule(name = "Original", target = PolicyTarget.PROFILE,
            action = PolicyAction.ALLOW))
        try {
            engine.applyAtomically(
                changes = listOf(PolicyRule(name = "", target = PolicyTarget.PROFILE, action = PolicyAction.BLOCK)),
                deleteIds = setOf(original.id)
            )
        } catch (_: IllegalArgumentException) {}
        assertEquals(listOf(original.id), engine.allRules().map { it.id })
    }

    @Test fun domainNormalizationAndEndpointValidationAreStrict() {
        assertEquals("example.com", FeatureDiagnostics.normalizeDomain("Example.COM."))
        assertFalse(FeatureDiagnostics.isValidDomainName("bad..example"))
        assertTrue(FeatureDiagnostics.validateEndpoint("https://dns.example/dns-query").valid)
        assertFalse(FeatureDiagnostics.validateEndpoint("http://dns.example/dns-query").valid)
        assertFalse(FeatureDiagnostics.validateEndpoint("https://user:pass@dns.example").valid)
    }

    @Test fun dnsRebindingIsFlaggedWithoutNetworkAccess() {
        val assessment = FeatureDiagnostics.assessDnsResponse(
            DnsResponseState.SUCCESS,
            listOf(DnsAnswer("host.example", "192.168.1.5", 60)),
            setOf("203.0.113.7")
        )
        assertTrue(assessment.issues.any { it.contains("rebinding") })
        assertTrue(assessment.privateAddressAnswers.contains("192.168.1.5"))
    }
    @Test fun profileScopedRulesActivateOnlyWithTheirProfile() {
        val engine = FeatureRuleEngine()
        val profile = PolicyProfile(name = "Home")
        engine.putProfile(profile)
        val rule = engine.upsert(
            PolicyRule(
                name = "Block background app",
                target = PolicyTarget.APPLICATION,
                action = PolicyAction.BLOCK,
                profileId = profile.id,
                condition = RuleCondition(appId = "12345")
            )
        )
        val context = PolicyContext(
            appId = "12345",
            minuteOfDay = 500,
            dayOfWeek = 2,
            target = PolicyTarget.APPLICATION
        )
        assertEquals(PolicyAction.INHERIT, engine.preview(context).action)
        assertTrue(engine.activateProfile(profile.id))
        assertEquals(rule.id, engine.preview(context).matchedRuleId)
        assertEquals(PolicyAction.BLOCK, engine.preview(context).action)
    }

    @Test fun scheduleNetworkBatteryAndBackgroundConditionsAreEvaluatedTogether() {
        val engine = FeatureRuleEngine()
        val rule = engine.upsert(
            PolicyRule(
                name = "Night mobile restriction",
                target = PolicyTarget.APPLICATION,
                action = PolicyAction.BLOCK,
                condition = RuleCondition(
                    appId = "12345",
                    network = NetworkKind.WIFI,
                    wifiSsid = "Home",
                    startMinuteLocal = 600,
                    endMinuteLocal = 900,
                    daysOfWeek = setOf(2),
                    batteryPercentAtOrBelow = 20,
                    powerSaveEnabled = true,
                    backgroundOnly = true
                )
            )
        )
        val context = PolicyContext(
            appId = "12345",
            minuteOfDay = 700,
            dayOfWeek = 2,
            target = PolicyTarget.APPLICATION,
            network = NetworkKind.WIFI,
            wifiSsid = "Home",
            batteryPercent = 15,
            powerSaveEnabled = true,
            isForeground = false
        )
        assertEquals(rule.id, engine.preview(context).matchedRuleId)
        assertEquals(PolicyAction.BLOCK, engine.preview(context).action)
        assertEquals(PolicyAction.INHERIT, engine.preview(context.copy(wifiSsid = "Work")).action)
        assertEquals(PolicyAction.INHERIT, engine.preview(context.copy(isForeground = true)).action)
    }

    @Test fun groupScopedRuleAppliesToAllGroupMembersOnly() {
        val engine = FeatureRuleEngine()
        val group = AppGroup(name = "Work", appIds = setOf("1001", "1002"))
        engine.putGroup(group)
        val rule = engine.upsert(
            PolicyRule(
                name = "Block work group domain",
                target = PolicyTarget.DOMAIN,
                action = PolicyAction.BLOCK,
                condition = RuleCondition(groupId = group.id, domain = "telemetry.example")
            )
        )
        val first = PolicyContext(
            appId = "1001",
            domain = "api.telemetry.example",
            minuteOfDay = 500,
            dayOfWeek = 2,
            target = PolicyTarget.DOMAIN
        )
        val outside = first.copy(appId = "2001")
        assertEquals(rule.id, engine.preview(first).matchedRuleId)
        assertEquals(PolicyAction.BLOCK, engine.preview(first).action)
        assertEquals(PolicyAction.INHERIT, engine.preview(outside).action)
    }

    @Test fun profileOnlyRulesNeverRunWithoutAnActiveProfile() {
        val engine = FeatureRuleEngine()
        val profile = PolicyProfile(name = "Travel")
        engine.putProfile(profile)
        val rule = engine.upsert(
            PolicyRule(
                name = "Profile-only rule",
                target = PolicyTarget.PROFILE,
                action = PolicyAction.BLOCK
            )
        )
        engine.putProfile(profile.copy(ruleIds = setOf(rule.id)))
        val context = PolicyContext(minuteOfDay = 600, dayOfWeek = 3)
        assertEquals(PolicyAction.INHERIT, engine.preview(context).action)
        assertTrue(engine.activateProfile(profile.id))
        assertEquals(rule.id, engine.preview(context).matchedRuleId)
    }

}

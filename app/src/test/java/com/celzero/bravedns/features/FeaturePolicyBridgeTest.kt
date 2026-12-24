package com.celzero.bravedns.features

import com.celzero.bravedns.service.FeaturePolicyBridge
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class FeaturePolicyBridgeTest {
    @Test fun domainBlockAndAllowRulesReachTheDnsPolicyBridge() {
        FeaturePolicyBridge.upsert(
            PolicyRule(
                id = "bridge-block-test",
                name = "Block test domain",
                target = PolicyTarget.DOMAIN,
                action = PolicyAction.BLOCK,
                priority = 1000,
                condition = RuleCondition(domain = "bridge-test.example")
            )
        )
        assertEquals(
            PolicyAction.BLOCK,
            FeaturePolicyBridge.domainOverride("cdn.bridge-test.example", 12345)
        )

        FeaturePolicyBridge.upsert(
            PolicyRule(
                id = "bridge-allow-test",
                name = "Allow test app",
                target = PolicyTarget.APPLICATION,
                action = PolicyAction.ALLOW,
                priority = 2000,
                condition = RuleCondition(appId = "12345", domain = "bridge-test.example")
            )
        )
        assertEquals(
            PolicyAction.ALLOW,
            FeaturePolicyBridge.domainOverride("cdn.bridge-test.example", 12345)
        )
    }

    @Test fun routeAndUnmatchedRulesDoNotOverrideExistingDnsBehavior() {
        FeaturePolicyBridge.upsert(
            PolicyRule(
                id = "bridge-route-test",
                name = "Route test domain",
                target = PolicyTarget.DOMAIN,
                action = PolicyAction.ROUTE,
                priority = 3000,
                condition = RuleCondition(domain = "route-test.example")
            )
        )
        assertNull(FeaturePolicyBridge.domainOverride("route-test.example", 100))
        assertNull(FeaturePolicyBridge.domainOverride("unmatched.example", 100))
    }
}

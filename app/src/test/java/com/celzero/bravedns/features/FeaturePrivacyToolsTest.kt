package com.celzero.bravedns.features

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class FeaturePrivacyToolsTest {
    @Test
    fun localRiskScoreUsesOnlySuppliedEvidence() {
        val unknown = LocalDomainRiskAnalyzer.assess(DomainRiskEvidence())
        assertEquals(0, unknown.score)
        assertEquals(RiskBand.LOW, unknown.band)
        assertTrue(unknown.evidence.first().contains("No local risk evidence"))

        val severe = LocalDomainRiskAnalyzer.assess(
            DomainRiskEvidence(
                malwareListMatch = true,
                phishingListMatch = true,
                dnsRebindingObserved = true
            )
        )
        assertEquals(100, severe.score)
        assertEquals(RiskBand.CRITICAL, severe.band)
    }

    @Test
    fun localLogRedactorMasksDomainsIpsAndIdentifiers() {
        val source = "uid=1234 host=tracker.example.com dst=192.168.1.25"
        val result = LocalLogRedactor.redact(source, RedactionMode.STRICT)
        assertTrue(result.contains("uid=***"))
        assertTrue(result.contains("***.com"))
        assertTrue(result.contains("x.x.x.x"))
    }

    @Test
    fun retentionCutoffValidatesAndCalculatesDays() {
        val now = 2_000_000_000_000L
        assertEquals(now - 7L * 24L * 60L * 60L * 1000L,
            FeatureRetentionPolicy.cutoffTimestamp(now, 7))
    }

    @Test(expected = IllegalArgumentException::class)
    fun retentionRejectsUnboundedValues() {
        FeatureRetentionPolicy.cutoffTimestamp(System.currentTimeMillis(), 0)
    }
}

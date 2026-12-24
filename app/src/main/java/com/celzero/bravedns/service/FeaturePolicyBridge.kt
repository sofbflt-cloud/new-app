/*
 * Copyright 2026 MOUHAMED MA
 * Licensed under the Apache License, Version 2.0.
 */
package com.celzero.bravedns.service

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.wifi.WifiInfo
import android.os.BatteryManager
import android.os.PowerManager
import com.celzero.bravedns.features.AppGroup
import com.celzero.bravedns.features.FeaturePolicyStore
import com.celzero.bravedns.features.FeatureRuleEngine
import com.celzero.bravedns.features.FeatureRuleState
import com.celzero.bravedns.features.NetworkKind
import com.celzero.bravedns.features.PolicyAction
import com.celzero.bravedns.features.PolicyContext
import com.celzero.bravedns.features.PolicyProfile
import com.celzero.bravedns.features.PolicyRule
import com.celzero.bravedns.features.PolicyTarget
import com.celzero.bravedns.features.TemporaryException
import java.util.Calendar

/**
 * Connects New-App rules to Rethink's existing DNS decision path.
 * It does not replace VPN, DNS, firewall, or proxy managers.
 */
object FeaturePolicyBridge {
    private val engine = FeatureRuleEngine()
    @Volatile private var store: FeaturePolicyStore? = null
    @Volatile private var appContext: Context? = null

    @Synchronized
    fun initialize(context: Context) {
        if (store != null) return
        val applicationContext = context.applicationContext
        val localStore = FeaturePolicyStore(applicationContext)
        val state = localStore.load()
        engine.restoreState(state)
        appContext = applicationContext
        store = localStore
    }

    private fun persist() {
        store?.save(engine.exportState())
    }

    fun exportState(): FeatureRuleState = engine.exportState()
    fun upsert(rule: PolicyRule): PolicyRule = engine.upsert(rule).also { persist() }
    fun remove(ruleId: String): Boolean = engine.remove(ruleId).also { persist() }
    fun rules(): List<PolicyRule> = engine.allRules()

    fun addTemporaryException(exception: TemporaryException) {
        engine.addTemporaryException(exception)
        persist()
    }

    fun removeTemporaryException(id: String): Boolean =
        engine.removeTemporaryException(id).also { persist() }

    fun activeExceptions(): List<TemporaryException> =
        engine.activeExceptions().also { persist() }

    fun saveSnapshot(label: String) = engine.saveSnapshot(label).also { persist() }
    fun restoreSnapshot(id: String): Boolean = engine.restoreSnapshot(id).also { persist() }
    fun groups(): List<AppGroup> = engine.allGroups()
    fun putGroup(group: AppGroup) = engine.putGroup(group).also { persist() }
    fun removeGroup(id: String): Boolean = engine.removeGroup(id).also { persist() }
    fun profiles(): List<PolicyProfile> = engine.allProfiles()
    fun putProfile(profile: PolicyProfile) = engine.putProfile(profile).also { persist() }
    fun activateProfile(id: String?): Boolean = engine.activateProfile(id).also { persist() }
    fun activeProfile(): PolicyProfile? = engine.activeProfile()

    fun setEmergencyDnsBlock(enabled: Boolean) {
        engine.setEmergencyDnsBlock(enabled)
        persist()
    }

    fun isEmergencyDnsBlockEnabled(): Boolean = engine.isEmergencyDnsBlockEnabled()

    fun domainOverride(domain: String, uid: Int, now: Long = System.currentTimeMillis()): PolicyAction? {
        if (engine.isEmergencyDnsBlockEnabled()) return PolicyAction.BLOCK
        val calendar = Calendar.getInstance().apply { timeInMillis = now }
        val decision = engine.preview(buildContext(domain, uid, calendar), now)
        if (decision.matchedRuleId != null) {
            engine.recordEnforcedHit(decision.matchedRuleId, now)
            persist()
        }
        return when (decision.action) {
            PolicyAction.ALLOW, PolicyAction.BLOCK -> decision.action
            PolicyAction.ROUTE, PolicyAction.INHERIT -> null
        }
    }

    private fun buildContext(domain: String, uid: Int, calendar: Calendar): PolicyContext {
        val context = appContext
        val connectivity =
            context?.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        val network = try { connectivity?.activeNetwork } catch (_: SecurityException) { null }
        val capabilities = try {
            if (network != null) connectivity?.getNetworkCapabilities(network) else null
        } catch (_: SecurityException) {
            null
        }

        val kind = when {
            capabilities?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true -> NetworkKind.WIFI
            capabilities?.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) == true -> NetworkKind.CELLULAR
            capabilities?.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) == true -> NetworkKind.ETHERNET
            capabilities?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true -> NetworkKind.VPN
            capabilities == null -> null
            else -> NetworkKind.OTHER
        }

        val ssid = (capabilities?.transportInfo as? WifiInfo)?.ssid
            ?.takeIf { it.isNotBlank() && it != "<unknown ssid>" }
            ?.trim('"')

        val battery = context?.getSystemService(Context.BATTERY_SERVICE) as? BatteryManager
        val batteryPercent = battery?.getIntProperty(BatteryManager.BATTERY_PROPERTY_CAPACITY)
            ?.takeIf { it in 0..100 }
        val power = context?.getSystemService(Context.POWER_SERVICE) as? PowerManager
        val powerSave = try { power?.isPowerSaveMode } catch (_: Exception) { null }
        val interactive = try { power?.isInteractive } catch (_: Exception) { null }

        return PolicyContext(
            appId = uid.toString(),
            domain = domain,
            network = kind,
            wifiSsid = ssid,
            charging = try { battery?.isCharging } catch (_: Exception) { null },
            screenInteractive = interactive,
            minuteOfDay = calendar.get(Calendar.HOUR_OF_DAY) * 60 + calendar.get(Calendar.MINUTE),
            dayOfWeek = calendar.get(Calendar.DAY_OF_WEEK),
            target = PolicyTarget.DOMAIN,
            batteryPercent = batteryPercent,
            powerSaveEnabled = powerSave
        )
    }
}

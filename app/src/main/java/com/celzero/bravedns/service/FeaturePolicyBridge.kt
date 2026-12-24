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
import android.os.Build
import android.os.PowerManager
import android.os.SystemClock
import com.celzero.bravedns.features.AppGroup
import com.celzero.bravedns.features.FeaturePolicyStore
import com.celzero.bravedns.features.FeatureRuleEngine
import com.celzero.bravedns.features.FeatureRuleState
import com.celzero.bravedns.features.PolicyAction
import com.celzero.bravedns.features.PolicyContext
import com.celzero.bravedns.features.PolicyProfile
import com.celzero.bravedns.features.PolicyRule
import com.celzero.bravedns.features.PolicyTarget
import com.celzero.bravedns.features.TemporaryException
import java.util.Calendar

/**
 * Connects New-App rules to Rethink's existing DNS and packet-firewall decision paths.
 * It never replaces the upstream VPN, DNS, firewall, or proxy managers.
 */
object FeaturePolicyBridge {
    private val engine = FeatureRuleEngine()
    @Volatile private var store: FeaturePolicyStore? = null
    @Volatile private var appContext: Context? = null
    @Volatile private var persistenceEnabled = true
    @Volatile var persistenceError: String? = null
        private set

    private data class DeviceSnapshot(
        val capturedAtElapsedMs: Long,
        val network: com.celzero.bravedns.features.NetworkKind?,
        val wifiSsid: String?,
        val batteryPercent: Int?,
        val charging: Boolean?,
        val powerSaveEnabled: Boolean?,
        val screenInteractive: Boolean?
    )

    @Volatile private var cachedDeviceSnapshot: DeviceSnapshot? = null

    @Synchronized
    fun initialize(context: Context) {
        if (store != null) return
        val applicationContext = context.applicationContext
        val localStore = FeaturePolicyStore(applicationContext)
        val loadedState = try {
            localStore.load()
        } catch (e: Exception) {
            persistenceEnabled = false
            persistenceError = e.message ?: "Encrypted policy store unavailable"
            FeatureRuleState()
        }
        engine.restoreState(loadedState)
        appContext = applicationContext
        store = localStore
    }

    @Synchronized
    private fun persist() {
        if (!persistenceEnabled) return
        try {
            store?.save(engine.exportState())
            persistenceError = null
        } catch (e: Exception) {
            persistenceEnabled = false
            persistenceError = e.message ?: "Could not save encrypted policy state"
        }
    }

    fun exportState(): FeatureRuleState = engine.exportState()
    fun upsert(rule: PolicyRule): PolicyRule = engine.upsert(rule).also { persist() }
    fun remove(ruleId: String): Boolean = engine.remove(ruleId).also { persist() }
    fun rules(): List<PolicyRule> = engine.allRules()

    fun previewDomain(domain: String, uid: Int, now: Long = System.currentTimeMillis()): com.celzero.bravedns.features.PolicyDecision {
        val calendar = Calendar.getInstance().apply { timeInMillis = now }
        return engine.preview(buildContext(domain, null, uid, null, calendar), now)
    }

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
        val decision = engine.preview(buildContext(domain, null, uid, null, calendar), now)
        if (decision.matchedRuleId != null) engine.recordEnforcedHit(decision.matchedRuleId, now)
        return when (decision.action) {
            PolicyAction.ALLOW, PolicyAction.BLOCK -> decision.action
            PolicyAction.ROUTE, PolicyAction.INHERIT -> null
        }
    }

    /**
     * Packet-level policy check. Called by TunFirewallManager only after the
     * upstream explicit app/firewall protections have been evaluated.
     */
    fun connectionOverride(
        uid: Int,
        domain: String?,
        ip: String?,
        isForeground: Boolean?,
        now: Long = System.currentTimeMillis()
    ): PolicyAction? {
        if (engine.isEmergencyDnsBlockEnabled()) return PolicyAction.BLOCK
        val calendar = Calendar.getInstance().apply { timeInMillis = now }
        val decision = engine.preview(buildContext(domain, ip, uid, isForeground, calendar), now)
        if (decision.matchedRuleId != null) engine.recordEnforcedHit(decision.matchedRuleId, now)
        return when (decision.action) {
            PolicyAction.ALLOW, PolicyAction.BLOCK -> decision.action
            PolicyAction.ROUTE, PolicyAction.INHERIT -> null
        }
    }

    private fun readDeviceSnapshot(context: Context?): DeviceSnapshot {
        val now = SystemClock.elapsedRealtime()
        cachedDeviceSnapshot?.let { cached ->
            if (now - cached.capturedAtElapsedMs < 2_000L) return cached
        }

        synchronized(this) {
            cachedDeviceSnapshot?.let { cached ->
                if (now - cached.capturedAtElapsedMs < 2_000L) return cached
            }

            val connectivity =
                context?.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            val candidates = try {
                connectivity?.allNetworks.orEmpty().mapNotNull { network ->
                    val capabilities = connectivity?.getNetworkCapabilities(network)
                        ?: return@mapNotNull null
                    if (capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return@mapNotNull null
                    if (!capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) return@mapNotNull null
                    capabilities
                }
            } catch (_: SecurityException) {
                emptyList()
            }

            val capabilities = candidates.firstOrNull {
                it.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
            } ?: candidates.firstOrNull()

            val networkKind = when {
                capabilities?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true ->
                    com.celzero.bravedns.features.NetworkKind.WIFI
                capabilities?.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) == true ->
                    com.celzero.bravedns.features.NetworkKind.CELLULAR
                capabilities?.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) == true ->
                    com.celzero.bravedns.features.NetworkKind.ETHERNET
                capabilities == null -> null
                else -> com.celzero.bravedns.features.NetworkKind.OTHER
            }

            val ssid = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                (capabilities?.transportInfo as? WifiInfo)?.ssid
                    ?.takeIf { it.isNotBlank() && it != "<unknown ssid>" }
                    ?.trim('"')
            } else {
                null
            }

            val battery = context?.getSystemService(Context.BATTERY_SERVICE) as? BatteryManager
            val batteryPercent = battery?.getIntProperty(BatteryManager.BATTERY_PROPERTY_CAPACITY)
                ?.takeIf { it in 0..100 }
            val power = context?.getSystemService(Context.POWER_SERVICE) as? PowerManager
            val powerSave = try { power?.isPowerSaveMode } catch (_: Exception) { null }
            val interactive = try { power?.isInteractive } catch (_: Exception) { null }
            val charging = try { battery?.isCharging } catch (_: Exception) { null }

            return DeviceSnapshot(
                capturedAtElapsedMs = now,
                network = networkKind,
                wifiSsid = ssid,
                batteryPercent = batteryPercent,
                charging = charging,
                powerSaveEnabled = powerSave,
                screenInteractive = interactive
            ).also { cachedDeviceSnapshot = it }
        }
    }

    private fun buildContext(
        domain: String?,
        ip: String?,
        uid: Int,
        isForeground: Boolean?,
        calendar: Calendar
    ): PolicyContext {
        val snapshot = readDeviceSnapshot(appContext)
        return PolicyContext(
            appId = uid.toString(),
            domain = domain,
            ip = ip,
            network = snapshot.network,
            wifiSsid = snapshot.wifiSsid,
            charging = snapshot.charging,
            screenInteractive = snapshot.screenInteractive,
            minuteOfDay = calendar.get(Calendar.HOUR_OF_DAY) * 60 + calendar.get(Calendar.MINUTE),
            dayOfWeek = calendar.get(Calendar.DAY_OF_WEEK),
            target = null,
            batteryPercent = snapshot.batteryPercent,
            powerSaveEnabled = snapshot.powerSaveEnabled,
            isForeground = isForeground
        )
    }

}

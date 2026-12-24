#!/usr/bin/env python3
"""Re-apply small New-App integration patches after importing upstream Rethink.

The upstream files remain the source of truth. Each patch is deliberately small,
idempotent, and fails closed if its expected upstream anchor changes.
"""
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]

def apply(path: str, anchor: str, replacement: str, label: str) -> None:
    target = ROOT / path
    if not target.is_file():
        raise RuntimeError(f"{label}: upstream file not found: {path}")
    text = target.read_text(encoding="utf-8")
    if replacement in text:
        print(f"[skip] {label}: already applied")
        return
    if anchor not in text:
        raise RuntimeError(f"{label}: upstream anchor changed; refusing unsafe patch")
    target.write_text(text.replace(anchor, replacement, 1), encoding="utf-8")
    print(f"[ok] {label}")

def main() -> int:
    # 1) Application startup: load the encrypted local policy store after Koin starts.
    app_path = "app/src/main/java/com/celzero/bravedns/RethinkDnsApplication.kt"
    app_anchor = "        maybeForceTvDebugTestMode(this)\n"
    app_patch = "        com.celzero.bravedns.service.FeaturePolicyBridge.initialize(this)\n" + app_anchor
    apply(app_path, app_anchor, app_patch, "initialize local policy store")

    # 2) Manifest: the feature centre is an internal activity, never exported.
    manifest_path = "app/src/main/AndroidManifest.xml"
    manifest_anchor = '        <service\n            android:name=".service.BraveVPNService"'
    manifest_patch = (
        '        <activity\n'
        '            android:name=".features.FeatureCenterActivity"\n'
        '            android:exported="false" />\n\n'
        + manifest_anchor
    )
    apply(manifest_path, manifest_anchor, manifest_patch, "register feature centre activity")

    # 3) Domain rules: custom decisions are evaluated before the original domain trie.
    domain_path = "app/src/main/java/com/celzero/bravedns/service/DomainRulesManager.kt"
    domain_anchor = (
        "        val domain = d.lowercase(Locale.ROOT)\n"
        "        // check if the domain is added in custom domain list\n"
    )
    domain_patch = (
        "        val domain = d.lowercase(Locale.ROOT)\n"
        "        // New-App ALLOW/BLOCK decisions are evaluated before legacy custom-domain rules.\n"
        "        when (FeaturePolicyBridge.domainOverride(domain, uid)) {\n"
        "            com.celzero.bravedns.features.PolicyAction.BLOCK -> return Status.BLOCK\n"
        "            com.celzero.bravedns.features.PolicyAction.ALLOW -> return Status.TRUST\n"
        "            else -> Unit\n"
        "        }\n"
        "        // check if the domain is added in custom domain list\n"
    )
    domain_text = (ROOT / domain_path).read_text(encoding="utf-8")
    if "FeaturePolicyBridge.domainOverride(domain, uid)" in domain_text:
        print("[skip] connect domain policies: already applied")
    else:
        apply(domain_path, domain_anchor, domain_patch, "connect domain policies")

    # 4) Packet firewall: emergency stop blocks VPN-managed app flows; app rules run
    # after upstream explicit app blocks so custom ALLOW cannot weaken core safeguards.
    firewall_path = "app/src/main/java/com/celzero/bravedns/service/TunFirewallManager.kt"
    self_anchor = "                return FirewallRuleset.RULE0\n            }\n\n            logd(\"firewall($connId): "
    self_patch = (
        "                return FirewallRuleset.RULE0\n"
        "            }\n\n"
        "            // Emergency stop covers traffic managed by this VPN; Rethink's own\n"
        "            // control traffic remains available for recovery.\n"
        "            if (FeaturePolicyBridge.isEmergencyDnsBlockEnabled()) {\n"
        "                logd(\"firewall($connId): New-App emergency block\")\n"
        "                return FirewallRuleset.RULE1\n"
        "            }\n\n"
        "            logd(\"firewall($connId): "
    )
    apply(firewall_path, self_anchor, self_patch, "connect emergency firewall stop")

    app_rule_anchor = (
        "            if (appRuleset != null) {\n"
        "                logd(\"firewall($connId): app blocked, $uid\")\n"
        "                return appRuleset\n"
        "            }\n"
    )
    app_rule_patch = app_rule_anchor + (
        "\n"
        "            // Custom BLOCK decisions are enforced at packet level after upstream\n"
        "            // explicit app blocks. Custom ALLOW never bypasses upstream safeguards.\n"
        "            val featureAction = FeaturePolicyBridge.connectionOverride(\n"
        "                uid = uid,\n"
        "                domain = params.connInfo.query,\n"
        "                ip = params.connInfo.destIP,\n"
        "                isForeground = FirewallManager.isAppForeground(uid, params.keyguardManager)\n"
        "            )\n"
        "            if (featureAction == com.celzero.bravedns.features.PolicyAction.BLOCK) {\n"
        "                logd(\"firewall($connId): New-App policy blocked, $uid\")\n"
        "                return FirewallRuleset.RULE1\n"
        "            }\n"
    )
    apply(firewall_path, app_rule_anchor, app_rule_patch, "connect custom packet rules")

    # 5) Add a UID-scoped aggregate query to the original Rethink connection-log DAO.
    dao_path = "app/src/main/java/com/celzero/bravedns/database/RethinkLogDao.kt"
    dao_anchor = (
        "    @Query(\n"
        "        \\"SELECT uid, SUM(uploadBytes) AS uploadBytes, SUM(downloadBytes) AS downloadBytes FROM RethinkLog where timeStamp >= :fromTime and timeStamp <= :toTime\\"\n"
        "    )\n"
        "    fun getDataUsage(fromTime: Long, toTime: Long): DataUsage?\n\n"
    )
    dao_patch = dao_anchor + (
        "    @Query(\n"
        "        \\"SELECT :uid AS uid, COALESCE(SUM(uploadBytes), 0) AS uploadBytes, COALESCE(SUM(downloadBytes), 0) AS downloadBytes FROM RethinkLog WHERE uid = :uid AND timeStamp >= :fromTime AND timeStamp < :toTime\\"\n"
        "    )\n"
        "    suspend fun getDataUsageForUid(uid: Int, fromTime: Long, toTime: Long): DataUsage?\n\n"
    )
    dao_text = (ROOT / dao_path).read_text(encoding="utf-8")
    if "getDataUsageForUid(" in dao_text:
        print("[skip] add per-app data query: already applied")
    else:
        apply(dao_path, dao_anchor, dao_patch, "add per-app data query")

    # 6) Expose the aggregation through the existing repository.
    repository_path = "app/src/main/java/com/celzero/bravedns/database/RethinkLogRepository.kt"
    repository_anchor = (
        "    fun getDataUsage(from: Long, to: Long): DataUsage? {\n"
        "        return logDao.getDataUsage(from, to)\n"
        "    }\n\n"
    )
    repository_patch = repository_anchor + (
        "    suspend fun getDataUsageForUid(uid: Int, from: Long, to: Long): DataUsage? {\n"
        "        return logDao.getDataUsageForUid(uid, from, to)\n"
        "    }\n\n"
    )
    repository_text = (ROOT / repository_path).read_text(encoding="utf-8")
    if "getDataUsageForUid(" in repository_text:
        print("[skip] expose per-app data query: already applied")
    else:
        apply(repository_path, repository_anchor, repository_patch, "expose per-app data query")

    # 7) Make the control centre reachable from the home settings bottom sheet.
    sheet_path = "app/src/main/java/com/celzero/bravedns/ui/bottomsheet/HomeScreenSettingBottomSheet.kt"
    sheet_text = (ROOT / sheet_path).read_text(encoding="utf-8")
    imports = [
        ("import android.widget.Toast\n", "import android.widget.Toast\nimport android.widget.LinearLayout\n"),
        (
            "import com.celzero.bravedns.ui.activity.ProxySettingsActivity\n",
            "import com.celzero.bravedns.features.FeatureCenterActivity\n"
            "import com.google.android.material.button.MaterialButton\n"
            "import com.celzero.bravedns.ui.activity.ProxySettingsActivity\n"
        ),
    ]
    for old, new in imports:
        if new not in sheet_text:
            if old not in sheet_text:
                raise RuntimeError("feature centre navigation: import anchor changed")
            sheet_text = sheet_text.replace(old, new, 1)

    call_anchor = "        initializeClickListeners()\n"
    call_patch = call_anchor + "        addNewAppFeatureEntry()\n"
    method = """    private fun addNewAppFeatureEntry() {
        var current: View? = b.bsHomeScreenConnectedStatus
        var host: LinearLayout? = null
        while (current != null) {
            if (current is LinearLayout && current.orientation == LinearLayout.VERTICAL) {
                host = current
                break
            }
            current = current.parent as? View
        }
        val container = host ?: return
        if (container.findViewWithTag<View>("new_app_feature_center") != null) return

        val button = MaterialButton(requireContext()).apply {
            tag = "new_app_feature_center"
            text = when (resources.configuration.locale.language) {
                "ar" -> "🛡️ مركز الحماية المتقدم"
                "fr" -> "🛡️ Centre de protection avancée"
                else -> "🛡️ Advanced protection centre"
            }
            isAllCaps = false
            setOnClickListener {
                startActivity(Intent(requireContext(), FeatureCenterActivity::class.java))
                dismissAllowingStateLoss()
            }
        }
        container.addView(
            button,
            LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply {
                topMargin = (8 * resources.displayMetrics.density).toInt()
            }
        )
    }

"""
    if method not in sheet_text:
        if call_anchor not in sheet_text:
            raise RuntimeError("feature centre navigation: onViewCreated anchor changed")
        sheet_text = sheet_text.replace(call_anchor, call_patch, 1)
        method_anchor = "    private fun addAnimation() {\n"
        if method_anchor not in sheet_text:
            raise RuntimeError("feature centre navigation: method anchor changed")
        sheet_text = sheet_text.replace(method_anchor, method + method_anchor, 1)
        (ROOT / sheet_path).write_text(sheet_text, encoding="utf-8")
        print("[ok] add home entry for feature centre")
    else:
        print("[skip] add home entry for feature centre")

    return 0

if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as error:
        print(f"PATCH ERROR: {error}", file=sys.stderr)
        raise SystemExit(1)

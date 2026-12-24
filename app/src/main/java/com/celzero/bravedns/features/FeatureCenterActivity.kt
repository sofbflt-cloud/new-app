/*
 * Copyright 2026 MOUHAMED MA
 * Licensed under the Apache License, Version 2.0.
 */
package com.celzero.bravedns.features

import android.app.AlertDialog
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.content.res.Configuration
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.os.Build
import android.os.Bundle
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.util.TypedValue
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.Spinner
import android.widget.Switch
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.lifecycle.lifecycleScope
import com.celzero.bravedns.database.RethinkLogRepository
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.koin.android.ext.android.inject
import java.util.Calendar
import com.celzero.bravedns.service.FeaturePolicyBridge
import com.google.android.material.button.MaterialButton

/**
 * Local-first New-App feature centre.
 * All editor actions are local. The emergency switch controls traffic that is
 * actually routed through Rethink's VPN and does not change Android VPN ownership.
 */
class FeatureCenterActivity : AppCompatActivity() {
    private val rethinkLogRepository: RethinkLogRepository by inject()
    private data class InstalledApp(val label: String, val packageName: String, val uid: Int) {
        override fun toString(): String = label + " · " + packageName
    }

    private lateinit var root: LinearLayout
    private lateinit var appSpinner: Spinner
    private lateinit var groupSpinner: Spinner
    private lateinit var actionSpinner: Spinner
    private lateinit var networkSpinner: Spinner
    private lateinit var domainInput: EditText
    private lateinit var ssidInput: EditText
    private lateinit var startTimeInput: EditText
    private lateinit var endTimeInput: EditText
    private lateinit var batteryInput: EditText
    private lateinit var backgroundSwitch: Switch
    private lateinit var powerSaveSwitch: Switch
    private lateinit var profileSpinner: Spinner
    private lateinit var rulesContainer: LinearLayout
    private lateinit var assistantOutput: TextView
    private lateinit var advancedContainer: LinearLayout
    private lateinit var demoOutput: TextView
    private var advancedMode = false
    private var demoMode = false
    private var installedApps: List<InstalledApp> = emptyList()

    private val isArabic: Boolean
        get() = resources.configuration.locale.language == "ar"

    private val language: String
        get() = resources.configuration.locale.language

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        FeaturePolicyBridge.initialize(applicationContext)
        installedApps = loadInstalledApps()
        buildScreen()
        refreshRules()
        refreshProfiles()
        showPersistenceStatus()
    }

    private fun tr(ar: String, en: String, fr: String): String = when (language) {
        "ar" -> ar
        "fr" -> fr
        else -> en
    }

    private fun buildScreen() {
        val scroll = ScrollView(this).apply {
            isFillViewport = true
            setBackgroundColor(resolveColor(android.R.attr.colorBackground, Color.rgb(246, 248, 251)))
        }
        root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(18), dp(20), dp(18), dp(28))
            layoutDirection = if (isArabic) View.LAYOUT_DIRECTION_RTL else View.LAYOUT_DIRECTION_LTR
        }
        scroll.addView(root, ViewGroup.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT
        ))
        setContentView(scroll)

        addText(
            root,
            tr("مركز التحكم المتقدم", "Advanced Protection Centre", "Centre de protection avancée"),
            26f,
            true,
            resolveColor(android.R.attr.textColorPrimary, Color.BLACK)
        )
        addText(
            root,
            tr(
                "قواعد محلية مشفرة تعمل مع محرك Rethink الأصلي. لا تُرسل سجلاتك إلى خادم خارجي.",
                "Encrypted local policies integrated with the original Rethink engine. Your logs are not uploaded.",
                "Règles locales chiffrées intégrées au moteur Rethink. Vos journaux ne sont pas téléversés."
            ),
            14f,
            false,
            resolveColor(android.R.attr.textColorSecondary, Color.DKGRAY)
        )

        addEmergencyCard()
        addModeCard()
        addPolicyEditor()
        addGroupCard()
        addProfileCard()
        addRulesCard()
        addSimulatorCard()
        addAssistantCard()
        addPrivacyToolsCard()
        addTrafficUsageCard()
        addExportCard()
        addDemoCard()
        addIdentityCard()
    }

    private fun addEmergencyCard() {
        val card = newCard()
        addText(
            card,
            tr("🛑 قطع اتصالات VPN الطارئ", "🛑 Emergency VPN traffic stop", "🛑 Arrêt d'urgence du trafic VPN"),
            18f,
            true,
            Color.rgb(185, 28, 28)
        )
        addText(
            card,
            tr(
                "يحظر الاتصالات التي يديرها نفق Rethink. لا يوقف حركة التطبيقات المستثناة من VPN أو المسارات التي لا يديرها التطبيق.",
                "Blocks app connections handled by the Rethink tunnel. It cannot stop traffic bypassing this VPN.",
                "Bloque les connexions gérées par le tunnel Rethink. Ne bloque pas le trafic contournant ce VPN."
            ),
            13f,
            false,
            resolveColor(android.R.attr.textColorSecondary, Color.DKGRAY)
        )

        val emergencySwitch = Switch(this).apply {
            text = tr("تفعيل وضع الطوارئ", "Enable emergency stop", "Activer l'arrêt d'urgence")
            isChecked = FeaturePolicyBridge.isEmergencyDnsBlockEnabled()
        }
        emergencySwitch.setOnCheckedChangeListener { _, enabled ->
            if (enabled) {
                val dialog = AlertDialog.Builder(this@FeatureCenterActivity)
                    .setTitle(tr("تأكيد قطع الاتصالات", "Confirm emergency stop", "Confirmer l'arrêt d'urgence"))
                    .setMessage(
                        tr(
                            "سيتم حظر حركة التطبيقات التي تمر عبر VPN الخاص بـ Rethink. هل تريد المتابعة؟",
                            "Traffic routed through Rethink's VPN will be blocked. Continue?",
                            "Le trafic passant par le VPN Rethink sera bloqué. Continuer ?"
                        )
                    )
                    .setNegativeButton(tr("إلغاء", "Cancel", "Annuler")) { _, _ ->
                        emergencySwitch.isChecked = false
                    }
                    .setPositiveButton(tr("حظر الآن", "Block now", "Bloquer")) { _, _ ->
                        FeaturePolicyBridge.setEmergencyDnsBlock(true)
                        showToast(tr("تم تفعيل حظر حركة VPN المُدارة", "Managed VPN traffic is blocked", "Le trafic VPN géré est bloqué"))
                    }
                    .create()
                dialog.setOnCancelListener { emergencySwitch.isChecked = false }
                dialog.show()
            } else {
                FeaturePolicyBridge.setEmergencyDnsBlock(false)
                showToast(tr("تمت استعادة القواعد المعتادة", "Normal policy restored", "La politique normale est restaurée"))
            }
        }
        card.addFull(emergencySwitch)
        root.addFull(card)
    }

    private fun addModeCard() {
        val card = newCard()
        addText(card, tr("طريقة العرض", "Interface mode", "Mode d'affichage"), 18f, true)
        val button = MaterialButton(this).apply {
            text = tr("التبديل بين المبتدئ والمحترف", "Toggle beginner / expert", "Basculer débutant / expert")
            setOnClickListener {
                advancedMode = !advancedMode
                advancedContainer.visibility = if (advancedMode) View.VISIBLE else View.GONE
                text = if (advancedMode) {
                    tr("الوضع المحترف مفعّل", "Expert mode enabled", "Mode expert activé")
                } else {
                    tr("الوضع المبسط مفعّل", "Beginner mode enabled", "Mode débutant activé")
                }
            }
        }
        card.addFull(button)
        addText(card,
            tr("الوضع المبسط يعرض الخيارات الأساسية. الوضع المحترف يكشف شروط الشبكة والجدولة والطاقة.",
                "Beginner mode shows essential controls. Expert mode reveals network, schedule, and power conditions.",
                "Le mode débutant affiche l'essentiel. Le mode expert révèle le réseau, la planification et l'énergie."),
            13f, false, resolveColor(android.R.attr.textColorSecondary, Color.DKGRAY))
        root.addFull(card)
    }

    private fun addPolicyEditor() {
        val card = newCard()
        addText(card, tr("إنشاء قاعدة حماية", "Create a protection rule", "Créer une règle de protection"), 19f, true)
        addText(card,
            tr("اختر تطبيقاً. اترك النطاق فارغاً لتطبيق قاعدة على اتصالات التطبيق المُدارة عبر VPN، أو أدخل نطاقاً لتخصيص قاعدة DNS.",
                "Select an app. Leave the domain empty for a VPN-managed app rule, or enter a domain for a DNS-specific rule.",
                "Choisissez une application. Laissez le domaine vide pour une règle applicative gérée par VPN, ou saisissez un domaine."),
            13f, false, resolveColor(android.R.attr.textColorSecondary, Color.DKGRAY))

        appSpinner = Spinner(this)
        val appLabels = if (installedApps.isEmpty()) {
            listOf(tr("لم يتم العثور على تطبيقات", "No apps found", "Aucune application trouvée"))
        } else installedApps.map { it.toString() }
        appSpinner.adapter = ArrayAdapter(this, android.R.layout.simple_spinner_dropdown_item, appLabels)
        card.addFull(appSpinner)

        addText(card, tr("تطبيق القاعدة على", "Apply rule to", "Appliquer la règle à"), 14f, true)
        groupSpinner = Spinner(this)
        card.addFull(groupSpinner)
        refreshGroups()

        domainInput = editText(tr("النطاق اختياري مثال: ads.example.com", "Optional domain, e.g. ads.example.com", "Domaine facultatif, ex. ads.example.com"))
        card.addFull(domainInput)

        actionSpinner = Spinner(this).apply {
            adapter = ArrayAdapter(
                this@FeatureCenterActivity,
                android.R.layout.simple_spinner_dropdown_item,
                listOf(tr("حظر", "Block", "Bloquer"), tr("سماح", "Allow", "Autoriser"))
            )
        }
        card.addFull(actionSpinner)

        advancedContainer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            visibility = View.GONE
        }
        networkSpinner = Spinner(this).apply {
            adapter = ArrayAdapter(
                this@FeatureCenterActivity,
                android.R.layout.simple_spinner_dropdown_item,
                listOf("Any network", "Wi-Fi", "Cellular", "Ethernet")
            )
        }
        addText(advancedContainer, tr("نوع الشبكة", "Network type", "Type de réseau"), 14f, true)
        advancedContainer.addFull(networkSpinner)
        ssidInput = editText(tr("اسم شبكة Wi-Fi (اختياري)", "Wi-Fi SSID (optional)", "SSID Wi-Fi (facultatif)"))
        advancedContainer.addFull(ssidInput)
        startTimeInput = editText(tr("وقت البداية HH:mm (اختياري)", "Start time HH:mm (optional)", "Heure de début HH:mm (facultatif)"))
        endTimeInput = editText(tr("وقت النهاية HH:mm (اختياري)", "End time HH:mm (optional)", "Heure de fin HH:mm (facultatif)"))
        advancedContainer.addFull(startTimeInput)
        advancedContainer.addFull(endTimeInput)
        batteryInput = editText(tr("حد البطارية % (مثال 20)", "Battery threshold % (e.g. 20)", "Seuil de batterie % (ex. 20)"))
        batteryInput.inputType = android.text.InputType.TYPE_CLASS_NUMBER
        advancedContainer.addFull(batteryInput)
        backgroundSwitch = Switch(this).apply {
            text = tr("تطبيق القاعدة في الخلفية فقط", "Apply rule only in background", "Appliquer uniquement en arrière-plan")
        }
        powerSaveSwitch = Switch(this).apply {
            text = tr("عند تفعيل توفير الطاقة", "When battery saver is enabled", "Lorsque l'économiseur de batterie est activé")
        }
        advancedContainer.addFull(backgroundSwitch)
        advancedContainer.addFull(powerSaveSwitch)
        card.addFull(advancedContainer)

        val addButton = actionButton(
            tr("＋ إضافة القاعدة", "＋ Add rule", "＋ Ajouter la règle"),
            Color.rgb(22, 101, 52)
        ) { createRule() }
        card.addFull(addButton)

        val exceptionButton = actionButton(
            tr("السماح مؤقتاً لمدة 15 دقيقة", "Temporary allow for 15 minutes", "Autoriser temporairement pendant 15 minutes"),
            Color.rgb(37, 99, 235)
        ) { addTemporaryException() }
        card.addFull(exceptionButton)

        root.addFull(card)
    }

    private fun addGroupCard() {
        val card = newCard()
        addText(card, tr("مجموعات التطبيقات", "Application groups", "Groupes d'applications"), 18f, true)
        val name = editText(tr("اسم المجموعة مثال: العمل", "Group name, e.g. Work", "Nom du groupe, ex. Travail"))
        card.addFull(name)
        val button = actionButton(
            tr("إنشاء مجموعة للتطبيق المحدد", "Create group for selected app", "Créer un groupe pour l'application sélectionnée"),
            Color.rgb(124, 58, 237)
        ) {
            val app = selectedApp()
            val groupName = name.text.toString().trim()
            if (app == null || groupName.isBlank()) {
                showToast(tr("اختر تطبيقاً واكتب اسم المجموعة", "Select an app and enter a group name", "Choisissez une application et saisissez un nom"))
            } else {
                FeaturePolicyBridge.putGroup(AppGroup(name = groupName, appIds = setOf(app.uid.toString())))
                name.text.clear()
                refreshGroups()
                refreshProfiles()
                showToast(tr("تم حفظ المجموعة محلياً", "Group saved locally", "Groupe enregistré localement"))
            }
        }
        card.addFull(button)
        val groupList = FeaturePolicyBridge.groups()
        addText(card, groupList.joinToString("\n") { "• " + it.name + " (" + it.appIds.size + ")" }
            .ifBlank { tr("لا توجد مجموعات بعد", "No groups yet", "Aucun groupe pour le moment") },
            13f, false, resolveColor(android.R.attr.textColorSecondary, Color.DKGRAY))
        root.addFull(card)
    }

    private fun addProfileCard() {
        val card = newCard()
        addText(card, tr("ملفات الحماية", "Protection profiles", "Profils de protection"), 18f, true)
        val name = editText(tr("اسم الملف مثال: المنزل", "Profile name, e.g. Home", "Nom du profil, ex. Maison"))
        card.addFull(name)
        val create = actionButton(
            tr("حفظ وتفعيل ملف جديد", "Save and activate profile", "Enregistrer et activer le profil"),
            Color.rgb(2, 132, 199)
        ) {
            val value = name.text.toString().trim()
            if (value.isBlank()) {
                showToast(tr("اكتب اسم الملف أولاً", "Enter a profile name first", "Saisissez d'abord un nom"))
            } else {
                val profile = PolicyProfile(name = value, description = tr("ملف محلي مخصص", "Custom local profile", "Profil local personnalisé"))
                FeaturePolicyBridge.putProfile(profile)
                FeaturePolicyBridge.activateProfile(profile.id)
                name.text.clear()
                refreshProfiles()
                refreshRules()
            }
        }
        card.addFull(create)
        profileSpinner = Spinner(this)
        card.addFull(profileSpinner)
        val controls = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        controls.addView(actionButton(tr("تفعيل", "Activate", "Activer"), Color.rgb(14, 116, 144)) {
            val profiles = FeaturePolicyBridge.profiles()
            val selected = profiles.getOrNull(profileSpinner.selectedItemPosition)
            if (selected != null) {
                FeaturePolicyBridge.activateProfile(selected.id)
                refreshRules()
                showToast(tr("تم تفعيل الملف", "Profile activated", "Profil activé"))
            }
        }, LinearLayout.LayoutParams(0, dp(48), 1f).apply { marginEnd = dp(4) })
        controls.addView(actionButton(tr("إيقاف الملفات", "Disable profiles", "Désactiver les profils"), Color.GRAY) {
            FeaturePolicyBridge.activateProfile(null)
            refreshRules()
            showToast(tr("تم الرجوع للقواعد العامة", "Global rules restored", "Règles globales restaurées"))
        }, LinearLayout.LayoutParams(0, dp(48), 1f).apply { marginStart = dp(4) })
        card.addFull(controls)
        root.addFull(card)
    }

    private fun refreshGroups() {
        if (!::groupSpinner.isInitialized) return
        val groups = FeaturePolicyBridge.groups()
        val labels = listOf(tr("تطبيق واحد فقط", "Selected app only", "Application sélectionnée uniquement")) +
            groups.map { it.name }
        groupSpinner.adapter = ArrayAdapter(
            this,
            android.R.layout.simple_spinner_dropdown_item,
            labels
        )
        groupSpinner.setSelection(0)
    }

    private fun refreshProfiles() {
        if (!::profileSpinner.isInitialized) return
        val profiles = FeaturePolicyBridge.profiles()
        profileSpinner.adapter = ArrayAdapter(
            this,
            android.R.layout.simple_spinner_dropdown_item,
            profiles.map { it.name }.ifEmpty { listOf(tr("لا توجد ملفات", "No profiles", "Aucun profil")) }
        )
        val active = FeaturePolicyBridge.activeProfile()
        if (active != null) profileSpinner.setSelection(profiles.indexOfFirst { it.id == active.id }.coerceAtLeast(0))
    }

    private fun addRulesCard() {
        val card = newCard()
        addText(card, tr("القواعد المحفوظة", "Saved rules", "Règles enregistrées"), 18f, true)
        rulesContainer = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        card.addFull(rulesContainer)
        root.addFull(card)
    }

    private fun refreshRules() {
        if (!::rulesContainer.isInitialized) return
        rulesContainer.removeAllViews()
        val rules = FeaturePolicyBridge.rules()
        if (rules.isEmpty()) {
            addText(rulesContainer,
                tr("لا توجد قواعد مخصصة بعد.", "No custom rules yet.", "Aucune règle personnalisée pour le moment."),
                14f, false, resolveColor(android.R.attr.textColorSecondary, Color.DKGRAY))
            return
        }
        rules.forEach { rule ->
            val row = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                setPadding(dp(8), dp(8), dp(8), dp(8))
            }
            val label = TextView(this).apply {
                text = rule.name + "\n" + rule.action.name + " · " + rule.target.name +
                    (rule.condition.domain?.let { " · " + it } ?: "") +
                    (rule.condition.appId?.let { " · UID " + it } ?: "")
                textSize = 12f
                setTextColor(resolveColor(android.R.attr.textColorPrimary, Color.BLACK))
                layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
            }
            row.addView(label)
            row.addView(actionButton(tr("حذف", "Delete", "Supprimer"), Color.rgb(185, 28, 28)) {
                FeaturePolicyBridge.remove(rule.id)
                refreshRules()
            })
            rulesContainer.addView(row)
        }
    }

    private fun addSimulatorCard() {
        val card = newCard()
        addText(card, tr("اختبار القواعد قبل الاعتماد", "Preview a rule decision", "Prévisualiser une décision"), 18f, true)
        val domain = editText(tr("النطاق المراد اختباره", "Domain to test", "Domaine à tester"))
        card.addFull(domain)
        val button = actionButton(tr("محاكاة القرار", "Simulate decision", "Simuler la décision"), Color.rgb(14, 116, 144)) {
            val app = selectedApp()
            val value = domain.text.toString().trim()
            if (app == null || value.isBlank()) {
                showToast(tr("اختر تطبيقاً وأدخل نطاقاً", "Select an app and enter a domain", "Choisissez une application et saisissez un domaine"))
            } else {
                val result = FeaturePolicyBridge.previewDomain(value, app.uid)
                assistantOutput.text = result.explanation + "\n" +
                    tr("القرار: ", "Decision: ", "Décision : ") + result.action.name +
                    "\n" + tr("القاعدة: ", "Rule: ", "Règle : ") + (result.matchedRuleId ?: "—") +
                    "\n" + tr("التعارضات: ", "Conflicts: ", "Conflits : ") + result.conflictingRuleIds.size
            }
        }
        card.addFull(button)
        root.addFull(card)
    }

    private fun addAssistantCard() {
        val card = newCard()
        addText(card, tr("المساعد المحلي", "Local network assistant", "Assistant réseau local"), 18f, true)
        addText(card,
            tr("يحلل قواعدك المخزنة محلياً فقط. لا يرسل السجلات أو أسماء النطاقات إلى خدمة خارجية.",
                "Analyses locally stored policy metadata only. No logs or domains are sent to an external service.",
                "Analyse uniquement les règles locales. Aucun journal ni domaine n'est envoyé à un service externe."),
            13f, false, resolveColor(android.R.attr.textColorSecondary, Color.DKGRAY))
        assistantOutput = addText(card, "", 13f, false, resolveColor(android.R.attr.textColorPrimary, Color.BLACK))
        card.addFull(actionButton(tr("تحليل القواعد", "Analyze rules", "Analyser les règles"), Color.rgb(124, 58, 237)) {
            val rules = FeaturePolicyBridge.rules()
            val domains = rules.mapNotNull { it.condition.domain }.distinct()
            val conflicts = rules.groupBy { it.condition.appId to it.condition.domain }
                .values.count { bucket -> bucket.map { it.action }.distinct().size > 1 }
            assistantOutput.text = tr(
                "عدد القواعد: " + rules.size + "\nقواعد النطاقات: " + domains.size +
                    "\nتعارضات واضحة في نفس النطاق والتطبيق: " + conflicts +
                    "\nالتوصية: راجع القواعد المتعارضة قبل تفعيلها.",
                "Rules: " + rules.size + "\nDomain rules: " + domains.size +
                    "\nClear same-scope conflicts: " + conflicts +
                    "\nSuggestion: review conflicts before enabling them.",
                "Règles : " + rules.size + "\nRègles de domaine : " + domains.size +
                    "\nConflits évidents de même portée : " + conflicts +
                    "\nConseil : vérifiez les conflits avant activation."
            )
        })
        root.addFull(card)
    }

    private fun addPrivacyToolsCard() {
        val card = newCard()
        addText(card, tr("فاحص الخصوصية ومخاطر النطاقات", "Privacy and domain risk inspector", "Inspecteur de confidentialité et de risque"), 18f, true)

        val permissionsOutput = addText(
            card,
            tr("اختر تطبيقاً لفحص الأذونات الحساسة التي يعلنها.", "Select an app to inspect its declared sensitive permissions.", "Choisissez une application pour examiner ses permissions sensibles déclarées."),
            13f,
            false,
            resolveColor(android.R.attr.textColorSecondary, Color.DKGRAY)
        )
        card.addFull(actionButton(
            tr("فحص أذونات التطبيق المحدد", "Inspect selected app permissions", "Examiner les permissions de l'application"),
            Color.rgb(2, 132, 199)
        ) {
            val app = selectedApp()
            if (app == null) {
                permissionsOutput.text = tr("لا يوجد تطبيق محدد.", "No app selected.", "Aucune application sélectionnée.")
            } else {
                val findings = AppPrivacyInspector.inspect(this, app.packageName)
                permissionsOutput.text = if (findings.isEmpty()) {
                    tr(
                        "لم تُكتشف أذونات حساسة ضمن القائمة المتاحة. هذا الفحص لا يكشف SDK المتتبعات أو السلوك المخفي.",
                        "No sensitive permissions were found in the available manifest. This does not inspect embedded trackers or hidden behavior.",
                        "Aucune permission sensible trouvée dans le manifeste disponible. Cela ne détecte pas les SDK de suivi ni les comportements cachés."
                    )
                } else {
                    app.label + "\n" + findings.joinToString("\n") {
                        (if (it.granted) "● " else "○ ") + it.category + " — " + it.permission
                    }
                }
            }
        })

        val domainInput = editText(tr("النطاق المراد تقييمه", "Domain to assess", "Domaine à évaluer"))
        card.addFull(domainInput)
        val riskOutput = addText(card, "", 13f, false, resolveColor(android.R.attr.textColorPrimary, Color.BLACK))
        card.addFull(actionButton(
            tr("تقييم الأدلة المحلية", "Assess local evidence", "Évaluer les indices locaux"),
            Color.rgb(124, 58, 237)
        ) {
            val domain = FeatureDiagnostics.normalizeDomain(domainInput.text.toString())
            if (domain == null) {
                riskOutput.text = tr("أدخل نطاقاً صالحاً أولاً.", "Enter a valid domain first.", "Saisissez d'abord un domaine valide.")
            } else {
                val localBlock = FeaturePolicyBridge.rules().any {
                    it.enabled &&
                        it.action == PolicyAction.BLOCK &&
                        it.condition.domain?.let { ruleDomain ->
                            domain == ruleDomain || domain.endsWith("." + ruleDomain)
                        } == true
                }
                val report = LocalDomainRiskAnalyzer.assess(
                    DomainRiskEvidence(manuallyBlocked = localBlock)
                )
                riskOutput.text =
                    tr("الدرجة: ", "Score: ", "Score : ") + report.score + "/100 · " + report.band.name +
                        "\n" + report.evidence.joinToString("\n") +
                        "\n" + report.recommendations.joinToString("\n") +
                        "\n" + tr(
                            "يعتمد التقييم على الأدلة المحلية المدخلة فقط، ولا يمثل فحص سمعة عبر الإنترنت.",
                            "This score uses supplied local evidence only; it is not an online reputation check.",
                            "Ce score repose uniquement sur les indices locaux fournis ; il ne s'agit pas d'une vérification en ligne."
                        )
            }
        })

        val redactionOutput = addText(card, "", 12f, false, resolveColor(android.R.attr.textColorSecondary, Color.DKGRAY))
        card.addFull(actionButton(
            tr("معاينة تمويه السجل", "Preview log redaction", "Prévisualiser le masquage des journaux"),
            Color.rgb(71, 85, 105)
        ) {
            val sample = "uid=12345 host=tracker.example.com dst=192.168.1.25"
            redactionOutput.text = LocalLogRedactor.redact(sample, RedactionMode.STRICT)
        })
        root.addFull(card)
    }

    private fun addTrafficUsageCard() {
        val card = newCard()
        addText(
            card,
            tr("استهلاك البيانات لكل تطبيق", "Per-app data usage", "Utilisation des données par application"),
            18f,
            true
        )
        addText(
            card,
            tr(
                "يجمع الرفع والتنزيل من سجلات اتصالات Rethink المحلية للتطبيق المحدد.",
                "Upload and download totals are aggregated from Rethink's local connection records for the selected app.",
                "Les volumes envoyés et reçus sont calculés à partir des journaux de connexions locaux de Rethink."
            ),
            13f,
            false,
            resolveColor(android.R.attr.textColorSecondary, Color.DKGRAY)
        )

        val periodSpinner = Spinner(this).apply {
            adapter = ArrayAdapter(
                this@FeatureCenterActivity,
                android.R.layout.simple_spinner_dropdown_item,
                listOf(
                    tr("اليوم", "Today", "Aujourd'hui"),
                    tr("هذا الأسبوع", "This week", "Cette semaine"),
                    tr("هذا الشهر", "This month", "Ce mois-ci")
                )
            )
        }
        card.addFull(periodSpinner)
        val output = addText(
            card,
            tr("اختر التطبيق والفترة لعرض الإحصاءات.", "Select an app and period to view usage.", "Choisissez une application et une période pour afficher l'utilisation."),
            13f,
            false,
            resolveColor(android.R.attr.textColorPrimary, Color.BLACK)
        )
        card.addFull(actionButton(
            tr("حساب الاستهلاك", "Calculate usage", "Calculer l'utilisation"),
            Color.rgb(2, 132, 199)
        ) {
            val app = selectedApp()
            if (app == null) {
                output.text = tr("اختر تطبيقاً أولاً.", "Select an app first.", "Choisissez d'abord une application.")
            } else {
                val now = System.currentTimeMillis()
                val calendar = Calendar.getInstance().apply {
                    timeInMillis = now
                    set(Calendar.HOUR_OF_DAY, 0)
                    set(Calendar.MINUTE, 0)
                    set(Calendar.SECOND, 0)
                    set(Calendar.MILLISECOND, 0)
                    when (periodSpinner.selectedItemPosition) {
                        1 -> set(Calendar.DAY_OF_WEEK, firstDayOfWeek)
                        2 -> set(Calendar.DAY_OF_MONTH, 1)
                    }
                }
                val from = calendar.timeInMillis
                output.text = tr("جارٍ حساب السجلات المحلية…", "Calculating local records…", "Calcul des journaux locaux…")
                lifecycleScope.launch {
                    val result = withContext(Dispatchers.IO) {
                        runCatching {
                            rethinkLogRepository.getDataUsageForUid(app.uid, from, now)
                        }
                    }
                    result.onSuccess { usage ->
                        val upload = usage?.uploadBytes ?: 0L
                        val download = usage?.downloadBytes ?: 0L
                        output.text =
                            app.label + "\n" +
                                tr("رفع: ", "Upload: ", "Envoyé : ") + formatBytes(upload) + "\n" +
                                tr("تنزيل: ", "Download: ", "Reçu : ") + formatBytes(download) + "\n" +
                                tr("الإجمالي: ", "Total: ", "Total : ") + formatBytes(upload + download) + "\n" +
                                tr(
                                    "النتائج من الاتصالات المسجلة فقط؛ قد تختلف عن عداد النظام إذا لم تكن كل حركة التطبيق تحت مراقبة Rethink.",
                                    "Based on recorded connections only; may differ from Android's system counter when some app traffic is outside Rethink.",
                                    "Basé uniquement sur les connexions enregistrées ; peut différer du compteur Android si une partie du trafic échappe à Rethink."
                                )
                    }.onFailure { error ->
                        output.text = tr("تعذر قراءة السجلات: ", "Could not read local logs: ", "Impossible de lire les journaux : ") +
                            (error.message ?: "Unknown error")
                    }
                }
            }
        })
        root.addFull(card)
    }

    private fun formatBytes(bytes: Long): String {
        if (bytes < 1024L) return "$bytes B"
        val units = listOf("KB", "MB", "GB", "TB")
        var value = bytes.toDouble()
        var unit = "B"
        for (next in units) {
            value /= 1024.0
            unit = next
            if (value < 1024.0 || next == "TB") break
        }
        return String.format(java.util.Locale.ROOT, "%.2f %s", value, unit)
    }

    private fun addExportCard() {
        val card = newCard()
        addText(card, tr("تصدير ومشاركة", "Export and share", "Exporter et partager"), 18f, true)
        val buttons = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        buttons.addView(actionButton("JSON", Color.rgb(37, 99, 235)) {
            shareText("application/json", FeatureExport.json(FeaturePolicyBridge.rules().map { rule ->
                mapOf(
                    "id" to rule.id,
                    "name" to rule.name,
                    "target" to rule.target.name,
                    "action" to rule.action.name,
                    "uid" to rule.condition.appId,
                    "domain" to rule.condition.domain,
                    "profileId" to rule.profileId
                )
            }))
        }, LinearLayout.LayoutParams(0, dp(48), 1f).apply { marginEnd = dp(4) })
        buttons.addView(actionButton("CSV", Color.rgb(22, 101, 52)) {
            val rows = mutableListOf(
                listOf("id", "name", "target", "action", "uid", "domain", "profileId")
            )
            FeaturePolicyBridge.rules().forEach { rule ->
                rows += listOf(
                    rule.id, rule.name, rule.target.name, rule.action.name,
                    rule.condition.appId.orEmpty(), rule.condition.domain.orEmpty(),
                    rule.profileId.orEmpty()
                )
            }
            shareText("text/csv", FeatureExport.csv(rows))
        }, LinearLayout.LayoutParams(0, dp(48), 1f).apply { marginStart = dp(4) })
        card.addFull(buttons)
        root.addFull(card)
    }

    private fun addDemoCard() {
        val card = newCard()
        addText(card, tr("وضع العرض التجريبي", "Demo mode", "Mode démonstration"), 18f, true)
        val toggle = Switch(this).apply {
            text = tr("عرض بيانات تجريبية فقط", "Show sample data only", "Afficher uniquement des données de démonstration")
            setOnCheckedChangeListener { _, checked ->
                demoMode = checked
                demoOutput.visibility = if (checked) View.VISIBLE else View.GONE
            }
        }
        card.addFull(toggle)
        demoOutput = addText(card,
            tr("مثال تجريبي: تطبيق تجريبي ← analytics.example.test ← محجوب. هذه بيانات توضيحية ولا تُشغّل VPN ولا تغيّر القواعد.",
                "Sample only: Demo app → analytics.example.test → blocked. This is illustrative data; it does not start VPN or change rules.",
                "Exemple : application démo → analytics.example.test → bloqué. Données fictives ; aucun VPN ni règle n'est modifié."),
            13f, false, Color.rgb(37, 99, 235))
        demoOutput.visibility = View.GONE
        root.addFull(card)
    }

    private fun addIdentityCard() {
        val card = newCard()
        addText(card, "New-App · MOUHAMED MA", 16f, true)
        addText(card,
            tr("نسخة معدلة مبنية على Rethink DNS مفتوح المصدر. يحتفظ المشروع الأصلي بحقوقه وتراخيصه ومساهماته.",
                "A community modification built on open-source Rethink DNS. Upstream copyright, licenses, and contributors remain acknowledged.",
                "Modification communautaire basée sur Rethink DNS open source. Les droits, licences et contributeurs d'origine restent reconnus."),
            12f, false, resolveColor(android.R.attr.textColorSecondary, Color.DKGRAY))
        root.addFull(card)
    }

    private fun createRule() {
        val app = selectedApp()
        if (app == null) {
            showToast(tr("لا توجد تطبيقات متاحة للاختيار", "No app is available to select", "Aucune application disponible"))
            return
        }
        val domain = domainInput.text.toString().trim().lowercase().takeIf { it.isNotBlank() }
        if (domain != null && !FeatureDiagnostics.isValidDomainName(domain)) {
            showToast(tr("اسم النطاق غير صالح", "Invalid domain name", "Nom de domaine invalide"))
            return
        }
        val action = if (actionSpinner.selectedItemPosition == 0) PolicyAction.BLOCK else PolicyAction.ALLOW
        val network = if (!advancedMode) null else when (networkSpinner.selectedItemPosition) {
            1 -> NetworkKind.WIFI
            2 -> NetworkKind.CELLULAR
            3 -> NetworkKind.ETHERNET
            else -> null
        }
        val ssid = if (advancedMode) ssidInput.text.toString().trim().takeIf { it.isNotBlank() } else null
        val start = if (advancedMode) parseMinute(startTimeInput.text.toString()) else null
        val end = if (advancedMode) parseMinute(endTimeInput.text.toString()) else null
        if (advancedMode && (startTimeInput.text.isNotBlank() && start == null ||
                endTimeInput.text.isNotBlank() && end == null)) {
            showToast(tr("استخدم تنسيق HH:mm للوقت", "Use HH:mm for time values", "Utilisez le format HH:mm"))
            return
        }
        if (advancedMode && (start != null) != (end != null)) {
            showToast(tr("أدخل وقت البداية والنهاية معاً", "Enter both start and end times", "Saisissez les heures de début et de fin"))
            return
        }
        val battery = if (advancedMode) batteryInput.text.toString().trim().toIntOrNull() else null
        if (battery != null && battery !in 0..100) {
            showToast(tr("حد البطارية يجب أن يكون بين 0 و100", "Battery threshold must be between 0 and 100", "Le seuil doit être compris entre 0 et 100"))
            return
        }
        val selectedGroup = if (::groupSpinner.isInitialized) {
            FeaturePolicyBridge.groups().getOrNull(groupSpinner.selectedItemPosition - 1)
        } else null
        val condition = RuleCondition(
            appId = if (selectedGroup == null) app.uid.toString() else null,
            groupId = selectedGroup?.id,
            domain = domain,
            network = network,
            wifiSsid = ssid,
            startMinuteLocal = start,
            endMinuteLocal = end,
            batteryPercentAtOrBelow = battery,
            powerSaveEnabled = if (advancedMode && powerSaveSwitch.isChecked) true else null,
            backgroundOnly = if (advancedMode && backgroundSwitch.isChecked) true else null
        )
        val activeProfile = FeaturePolicyBridge.activeProfile()
        val rule = PolicyRule(
            name = (if (domain == null) app.label else app.label + " · " + domain) +
                if (action == PolicyAction.BLOCK) " (Block)" else " (Allow)",
            target = if (domain == null) PolicyTarget.APPLICATION else PolicyTarget.DOMAIN,
            action = action,
            priority = 1000,
            condition = condition,
            profileId = activeProfile?.id,
            tags = setOf("new-app")
        )
        try {
            FeaturePolicyBridge.upsert(rule)
            refreshRules()
            showToast(tr("تم حفظ القاعدة محلياً وبشكل مشفر", "Rule saved locally and encrypted", "Règle enregistrée localement et chiffrée"))
        } catch (e: Exception) {
            showToast(e.message ?: tr("تعذر حفظ القاعدة", "Could not save rule", "Impossible d'enregistrer la règle"))
        }
    }

    private fun addTemporaryException() {
        val app = selectedApp() ?: return
        val domain = domainInput.text.toString().trim().lowercase().takeIf { it.isNotBlank() }
        if (domain != null && !FeatureDiagnostics.isValidDomainName(domain)) {
            showToast(tr("اسم النطاق غير صالح", "Invalid domain name", "Nom de domaine invalide"))
            return
        }
        try {
            FeaturePolicyBridge.addTemporaryException(
                TemporaryException(
                    appId = app.uid.toString(),
                    domain = domain,
                    expiresAt = System.currentTimeMillis() + 15L * 60L * 1000L,
                    reason = "User-approved 15 minute exception"
                )
            )
            showToast(tr("تمت إضافة استثناء لمدة 15 دقيقة", "15-minute exception added", "Exception de 15 minutes ajoutée"))
        } catch (e: Exception) {
            showToast(e.message ?: tr("تعذر إضافة الاستثناء", "Could not add exception", "Impossible d'ajouter l'exception"))
        }
    }

    private fun showPersistenceStatus() {
        FeaturePolicyBridge.persistenceError?.let {
            AlertDialog.Builder(this)
                .setTitle(tr("تنبيه التخزين المشفر", "Encrypted storage warning", "Avertissement du stockage chiffré"))
                .setMessage(tr(
                    "تعذر فتح مخزن القواعد المشفر. لم يتم حذف البيانات الموجودة، وتم إيقاف الكتابة لحمايتها.\n" + it,
                    "The encrypted policy store could not be opened. Existing data was kept and writes were disabled to protect it.\n" + it,
                    "Le stockage chiffré n'a pas pu être ouvert. Les données existantes sont conservées et l'écriture est désactivée.\n" + it
                ))
                .setPositiveButton(tr("حسناً", "OK", "OK"), null)
                .show()
        }
    }

    private fun refreshProfilesPlaceholder() = Unit

    private fun loadInstalledApps(): List<InstalledApp> {
        val applications = try {
            if (Build.VERSION.SDK_INT >= 33) {
                packageManager.getInstalledApplications(PackageManager.ApplicationInfoFlags.of(0))
            } else {
                @Suppress("DEPRECATION")
                packageManager.getInstalledApplications(0)
            }
        } catch (_: Exception) {
            emptyList()
        }
        return applications
            .filter { it.uid > 0 && it.packageName != packageName }
            .map {
                InstalledApp(
                    label = try { packageManager.getApplicationLabel(it).toString() } catch (_: Exception) { it.packageName },
                    packageName = it.packageName,
                    uid = it.uid
                )
            }
            .distinctBy { it.uid }
            .sortedBy { it.label.lowercase() }
    }

    private fun selectedApp(): InstalledApp? = installedApps.getOrNull(appSpinner.selectedItemPosition)

    private fun parseMinute(raw: String): Int? {
        if (raw.isBlank()) return null
        val match = Regex("^([0-1][0-9]|2[0-3]):([0-5][0-9])$").matchEntire(raw.trim()) ?: return null
        return match.groupValues[1].toInt() * 60 + match.groupValues[2].toInt()
    }

    private fun editText(hintText: String): EditText = EditText(this).apply {
        hint = hintText
        textSize = 14f
        setSingleLine(true)
        setPadding(dp(12), dp(8), dp(12), dp(8))
        setTextColor(resolveColor(android.R.attr.textColorPrimary, Color.BLACK))
    }

    private fun newCard(): LinearLayout = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        setPadding(dp(16), dp(14), dp(16), dp(14))
        background = GradientDrawable().apply {
            cornerRadius = dp(18).toFloat()
            setColor(resolveColor(android.R.attr.colorBackgroundFloating, Color.WHITE))
            setStroke(dp(1), resolveColor(android.R.attr.colorControlHighlight, Color.LTGRAY))
        }
    }

    private fun addText(
        parent: LinearLayout,
        value: String,
        size: Float,
        bold: Boolean,
        color: Int = resolveColor(android.R.attr.textColorPrimary, Color.BLACK)
    ): TextView {
        val text = TextView(this).apply {
            this.text = value
            textSize = size
            setTextColor(color)
            if (bold) setTypeface(typeface, Typeface.BOLD)
            gravity = if (isArabic) Gravity.RIGHT else Gravity.LEFT
            textAlignment = View.TEXT_ALIGNMENT_VIEW_START
            setLineSpacing(dp(2).toFloat(), 1.05f)
        }
        parent.addFull(text)
        return text
    }

    private fun actionButton(label: String, color: Int, action: () -> Unit): MaterialButton =
        MaterialButton(this).apply {
            text = label
            isAllCaps = false
            setTextColor(Color.WHITE)
            backgroundTintList = android.content.res.ColorStateList.valueOf(color)
            cornerRadius = dp(12)
            setOnClickListener { action() }
        }

    private fun LinearLayout.addFull(view: View) {
        addView(view, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT
        ).apply {
            topMargin = dp(8)
        })
    }

    private fun rootAddFull(view: View) = root.addFull(view)

    private fun shareText(mime: String, text: String) {
        val intent = Intent(Intent.ACTION_SEND).apply {
            type = mime
            putExtra(Intent.EXTRA_TEXT, text)
        }
        startActivity(Intent.createChooser(intent, tr("مشاركة ملف محلي", "Share local export", "Partager l'export local")))
    }

    private fun resolveColor(attribute: Int, fallback: Int): Int {
        val value = TypedValue()
        return if (theme.resolveAttribute(attribute, value, true)) {
            if (value.resourceId != 0) ContextCompat.getColor(this, value.resourceId) else value.data
        } else fallback
    }

    private fun dp(value: Int): Int = (value * resources.displayMetrics.density).toInt()

    private fun showToast(message: String) {
        Toast.makeText(this, message, Toast.LENGTH_SHORT).show()
    }
}

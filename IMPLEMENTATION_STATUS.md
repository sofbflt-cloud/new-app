# New-App implementation status

This document distinguishes code that is implemented and connected from roadmap items that still need engineering or device verification. A roadmap entry is not proof of implementation.

## Implemented on this branch

- The original Rethink VPN, DNS, firewall, WireGuard, Room databases, language resources, and build flavors are retained. The upstream VPN/DNS services are not replaced.
- A custom policy engine supports per-UID rules, domain matching, application groups, profile scoping, network and SSID conditions, day/time windows, battery and power-saver conditions, background-only matching, temporary exceptions, priority, conflict reporting, hit counts, snapshots, and atomic in-memory updates.
- Custom policy state is persisted locally in an encrypted preferences envelope using AES-256-GCM and a non-exportable Android Keystore key. A decryption error preserves the stored ciphertext and disables writes rather than silently erasing the state.
- The policy bridge is initialized from the application lifecycle and is connected to the original DNS-domain decision path and packet firewall. Custom BLOCK actions are enforced. Custom ALLOW does not bypass the upstream packet firewall's explicit protections.
- The emergency stop blocks application traffic managed by the Rethink VPN tunnel while keeping Rethink's own control traffic available for recovery. It does not block applications that bypass this VPN.
- A local feature centre is registered as an internal activity and reachable from the home settings sheet. It exposes rule creation, groups, profiles, temporary exceptions, rule preview, emergency stop, local policy analysis, JSON/CSV rule export, an isolated demo presentation, developer attribution, permission inspection, evidence-based domain risk, log-redaction preview, and per-app local traffic usage.
- Per-app traffic totals are aggregated by UID and time window from the upstream Rethink connection log database; no schema migration is required.
- Offline domain diagnostics, endpoint validation, local risk scoring, app permission inspection, output redaction, and retention-cutoff helpers are implemented.
- Unit tests cover policy priorities, exceptions, atomic rollback, profiles, context conditions, group membership, local risk scoring, log redaction, and retention calculations.
- The upstream import workflow now preserves New-App modules, re-applies required integration patches, and builds the branch that triggered it. The patcher is intended to fail closed if upstream anchors change.

## Existing upstream capabilities retained

These are provided by the upstream Rethink source rather than newly implemented by this branch:

- VPNService-based tunnel, DNS-over-HTTPS, DNS-over-TLS, DNSCrypt, Oblivious DoH, firewall and per-app rules.
- WireGuard and upstream split-tunnel behavior.
- Existing blocklists, allowlists, custom domain/IP rules, DNS logs, per-app connection logs and original statistics screens.
- Existing Quick Settings Tile and Tasker/MacroDroid automation integration.
- Original Arabic, English, and French resources, subject to upstream translation coverage.

## Still incomplete or requiring integration

The following requested capabilities are not complete merely because their names appear in the roadmap or supporting helper code exists:

- DNS failover with live provider health state; per-app DNS-provider routing; full DNS cache inspection and controls; safe-search enforcement; DNSSEC and TLS-provider UI; encrypted-DNS downgrade detection; bootstrap probes and live DNS behavior lab.
- New app-specific blocklist feeds and authenticated signature verification for downloaded lists.
- Real-time new-domain notifications; historical per-app usage dashboards beyond the local UID totals; domain relationship/CDN classification; behavior baselines and upload anomaly alerts.
- Full app-detail consolidation, global search, customizable dashboard, app pinning, complete preset profiles, scheduled profile activation UI, conflict remediation, automatic connectivity rollback, and complete rule-history UI.
- Local network discovery/map, external DNS leak test, live tunnel RTT/loss probes, multi-hop route diagnostics, QUIC/HTTP3 inspection, PCAP reader/capture filters, and packet/TCP lab.
- Actual Shizuku API integration. Shizuku must remain optional and cannot be a core dependency.
- Home-screen AppWidget. The upstream Quick Settings Tile is retained.
- Full SQLCipher/Room database encryption. Only the new policy store is encrypted; the upstream Room log databases are not re-encrypted by this branch.
- Integration of the authenticated portable backup codec with the full BackupAgent/RestoreAgent workflow, portable key recovery, restore comparison, and automatic restore points.
- Full local assistant analysis of stored connection/DNS logs. The current assistant analyses local policy metadata and does not apply changes automatically.
- Full accessibility audit, responsive tablet/landscape redesign, complete help centre, license catalogue, complete custom theme editor, and finished branded artwork.
- Device-level verification of Android 14 behavior, OEM background restrictions, Always-on VPN/Lockdown, local-network discovery, battery use, and all routing edge cases.

## Android and privacy constraints

- Core VPN/firewall operation is designed to work without root. Shizuku is not required and is not yet integrated.
- Per-app controls can only enforce traffic that Android routes through the active Rethink VPN. An app excluded from the VPN can use the normal network path.
- SSID visibility and local-network discovery depend on Android version, runtime permission state, OEM behavior, and user consent.
- App permission inspection reads declared package permissions; it cannot prove the absence of embedded trackers or inspect arbitrary hidden runtime behavior.
- The local risk score only uses evidence supplied from local state. It is not an online reputation verdict.
- The per-app traffic screen is based on connections observed and recorded by Rethink. It is not a replacement for Android's complete NetworkStatsManager totals when usage access is unavailable.
- Offline operation covers local policy decisions, locally stored logs, diagnostics, and exports. External DNS resolution and blocklist updates necessarily use the selected provider/source when the user requests them.
- F-Droid builds skip Firebase integrations in the existing upstream build configuration. This does not by itself prove every network request in every flavor has been removed; verify network behavior per flavor.

## Build and release status

- The automated workflow runs unit tests, Android lint, then builds assembleFdroidFullDebug and uploads the resulting APK as a short-lived GitHub Actions artifact.
- A successful Gradle build is not proof of Android 14 device behavior. Real-device smoke tests are still required.
- The debug APK is for testing; a production release requires the developer's release signing key, versioning, and final permission/privacy review.

Preview-validation branch created from implementation/feature-foundation at commit 013cba5b28d786c12f2a90339ee152c12549e8b2. It exists only to run an independent CI build.

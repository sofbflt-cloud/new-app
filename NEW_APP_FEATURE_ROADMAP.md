# New-App — Rethink feature expansion roadmap

This project imports the upstream Android application from https://github.com/celzero/rethink-app.
The upstream implementation remains the source of truth for VPN, DNS, firewall, WireGuard, packet capture, and network-monitoring behavior. This roadmap records the 120 requested additions; it is not a claim that these features are already implemented.

## Product invariants
- No root requirement. Shizuku is optional and must never be required for core operation.
- Android 14 compatibility is a primary target; newer/older API behavior must be capability-gated.
- Arabic, English, and French; light and dark themes; accessible, responsive UI.
- Local-first processing. No user traffic, DNS history, app inventory, or diagnostics sent to external services by default.
- Preserve upstream functionality and license notices. Do not silently remove upstream features.
- Never claim protection, detection, or test results that the implementation cannot substantiate.
- Every feature must have a real implementation, tests, permission rationale, and graceful unsupported-device behavior.

## 120 requested additions

### 01–10 · Per-app control and automation
1. Independent controls for each installed app.
2. Separate Wi-Fi and mobile-data rules.
3. Per-app background-network control.
4. Domain-based rules.
5. App groups.
6. Protection schedules.
7. Preset protection profiles.
8. Rules that change by Wi-Fi network.
9. Rules based on device state.
10. Emergency internet cut-off.

### 11–20 · DNS and filtering
11. Multiple DNS providers: DoH, DoT, and DNSCrypt.
12. Automatic fallback DNS.
13. Per-app DNS selection where supported by the VPN architecture.
14. Specialized blocklists.
15. Personal allowlists and blocklists.
16. Safe-search mode.
17. Family content filtering.
18. DNS cache management.
19. Suspicious-domain protection.
20. Intelligent blocklist updates with integrity checks.

### 21–30 · Network visibility and tunnels
21. Live network-traffic dashboard.
22. Per-app data usage.
23. Per-app connection viewer.
24. Advanced connection log.
25. New-connection alerts.
26. WireGuard configuration manager.
27. Advanced split tunneling.
28. VPN lockdown / fail-closed support where Android permits.
29. Network-dependent switching.
30. Tunnel-quality monitor.

### 31–40 · Privacy and assistance
31. Tracker and ad counter, based only on observable blocked requests.
32. Domain risk indicators with transparent evidence.
33. App privacy inspector.
34. Local-network device map, subject to Android permissions and network limits.
35. DNS leak test with clear test scope.
36. Tasker and MacroDroid integration.
37. Widgets and quick actions.
38. Encrypted local backup.
39. Full UI redesign with Arabic, English, French, light and dark themes.
40. Offline on-device network analysis assistant; recommendations only, no automatic rule changes.

### 41–50 · Usability and configuration
41. Beginner and advanced modes.
42. First-run setup wizard.
43. Explain why a connection was allowed or blocked.
44. Preview rules before activation.
45. Global search.
46. Customizable home dashboard.
47. Pin important apps.
48. Unified app details screen.
49. Rule-change history and rollback.
50. Multiple profiles for home, travel, and work.

### 51–60 · Rule intelligence and behavior analysis
51. Rule-conflict detector.
52. Temporary exceptions.
53. Recovery guidance after internet loss.
54. Lock sensitive settings with biometrics or device credential.
55. Protect system components from accidental blocking.
56. Network-event timeline.
57. Learn app behavior locally.
58. Detect unusual upload spikes against local baselines.
59. Analyze connection frequency.
60. Visualize relationships between domains.

### 61–70 · DNS assurance and reliability
61. Show DNSSEC status when verifiable.
62. Inspect DNS-provider TLS certificate and validation.
63. Detect fallback to unencrypted DNS where observable.
64. Redact sensitive data in logs.
65. Automatic log retention and deletion.
66. Show the app's own resource consumption.
67. Smart resource-saving mode.
68. Service stability monitor.
69. VPN conflict assistant.
70. Device compatibility checker.

### 71–80 · Integrity, reports, and UI
71. Verify protection-list source and checksum/signature.
72. HTML/PDF diagnostic report.
73. Encrypted local settings transfer.
74. Restore points.
75. Storage manager.
76. Custom UI colors.
77. Consistent colored icon system.
78. Accessibility improvements.
79. Adaptive layouts for different screens.
80. Offline help center.

### 81–90 · Network laboratory
81. Internet test lab for DNS/TCP/HTTPS.
82. Custom endpoint tests.
83. Wi-Fi captive-portal detector.
84. IPv6 and NAT64 lab.
85. MTU and packet-fragmentation test.
86. Visual connection-route map.
87. Proxy configuration preflight.
88. Diagnose each hop in multi-hop connections.
89. Per-app protocol compatibility matrix.
90. QUIC and HTTP/3 analyzer.

### 91–100 · Packet and device diagnostics
91. Offline PCAP reader.
92. Packet-capture filter builder.
93. TCP-session analyzer.
94. Detailed DNS record explorer (A/AAAA/CNAME/MX/TXT/TTL).
95. Export captures with privacy redaction.
96. Work Profile compatibility manager.
97. Hotspot and USB tethering monitor.
98. SIM and network-interface monitor.
99. OEM-specific background-operation guide (including XOS, MIUI, and One UI).
100. Protection check after device reboot.

### 101–110 · Rule and DNS diagnostics
101. Per-rule hit counter.
102. Unused-rule detector.
103. Visual rule-priority editor.
104. Atomic rule-change transactions.
105. Notes and labels for rules.
106. DNS rebinding protection.
107. DNS response-error analyzer.
108. EDNS Client Subnet inspector.
109. DNS-provider bootstrap checker.
110. DNS response-behavior lab.

### 111–120 · Data lifecycle, identity, and demo
111. Local database encryption.
112. Settings migration assistant between app versions.
113. Database integrity checker.
114. Compare settings before restore.
115. JSON and CSV export.
116. In-app change log.
117. Clearly distinguish upstream features from New-App additions.
118. License and contributor acknowledgements.
119. Custom developer identity page.
120. Demo mode with sample data and no VPN start or rule mutation.

## Implementation status policy
- **Imported**: source files are present in this repository.
- **Implemented**: code exists, is wired into the app, and has tests.
- **Verified**: relevant automated tests pass; device-only behavior is separately labeled.
- **Blocked / unsupported**: Android API, OEM, VPN ownership, or permission constraints are documented.
- A roadmap entry alone is never evidence of implementation.

## Important Android constraints
A single Android VpnService owner generally controls the active VPN slot; simultaneous third-party VPNs can conflict. Per-app routing, tethering visibility, Work Profile visibility, packet capture, cellular interface details, and DNS leak verification vary by Android release, OEM, and permission model. Unsupported capabilities must be explained in the UI, not simulated. Some tests require a real device or controlled test network and cannot be proven by a successful Gradle build alone.

## Build
The GitHub Actions workflow `.github/workflows/import-and-build.yml` imports the latest upstream `main` source into this repository and runs lint plus the F-Droid debug APK build. The resulting APK is published as a workflow artifact when the job succeeds.

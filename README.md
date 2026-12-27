# Windows-Host-Attack-Remcos-Dridex-Investigation
SOC Investigation: Windows Host infected with Dridex + Remcos RAT on 2019-03-19. Sguil IDS triage, Kibana log hunting, Wireshark file extraction, Talos &amp; VirusTotal verification. Full IOCs + MITRE ATT&amp;CK + Remediation.
# Dridex + Remcos RAT — SOC Investigation

**Analyst:** Khidir Muazu
**Environment:** Security Onion | Sguil | Wireshark | Kibana | Cisco Talos
**Victim:** Bobby-Tiger-PC — 10.0.90.215 — littletigers.info
**Traffic Date:** 19 March 2019, 01:45 - 01:49 UTC

---

## Executive Summary

A Windows 7 host downloaded two malicious executables within 4 minutes, which installed a Dridex banking trojan dropper and opened a Remcos Remote Access Trojan (RAT) backdoor.

The host then beaconed 404 times to a Command & Control (C2) server on a non-standard port, over encrypted traffic. Dridex also attempted SSL connections to known malicious certificates.

This report documents the full investigation from IDS alert → packet transcript → malware extraction → hash verification → SIEM correlation → DNS analysis, with actionable IOCs.

---

## 1. Attack Chain

| Stage | Activity |
| :--- | :--- |
| 1. Initial Download | `test1.exe` from 209.141.34.8 |
| 2. C2 Check-in | Remcos RAT check-in to 103.1.184.108:2404 |
| 3. Second Download | `f4.exe` from 217.23.14.81 (HFS server) |
| 4. Banking Trojan | Dridex SSL connections to 3 C2 IPs |
| 5. Persistence | Remcos beaconing — 404 check-ins |

---

## 2. SIEM Analysis — Kibana Home

**Total Logs:** 1,152 on 19 March 2019, 00:03 - 06:12
**Top Log Type:** snort 541, bro_conn 271, bro_dns 85

**Finding:** Massive spike at 01:45-01:50, ~200 logs/min — the attack burst window. Smaller bumps later = C2 beaconing.

![Kibana Home](11-kibana-home.png)
*Figure 1: Kibana Home — total logs 1,152, spike at attack time.*

---

## 3. IDS Alert Triage — Sguil

**First Alerts:**
- 5.439 / 5.440 / 5.441 — ET TROJAN Dridex / Likely Evil EXE — 209.141.34.8 → 10.0.90.215
- 5.480 — Remcos RAT Checkin 23 — 10.0.90.215 → 103.1.184.108:2404
- 5.482 - 5.533 — Second EXE group — 217.23.14.81 → 10.0.90.215

**Assessment:** Multiple alerts, one victim, one time window, 3 attacker servers — single multi-stage infection.

![Sguil Alerts](07-sguil-second-exe.png)
*Figure 2: Sguil — second EXE alert group from 217.23.14.81.*

---

## 4. Transcript Analysis — First EXE

**Method:** Sguil → Transcript for Alert 5.440

**Finding:**
GET /test1.exe HTTP/1.1
Host: 209.141.34.8
User-Agent: Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 6.1; WOW64; Trident/7.0)
Server: Apache/2.4.6 (CentOS)
Content-Length: 811520
MZ... This program cannot be run in DOS mode.

MZ = Windows PE executable. User-Agent = Windows 7 / IE 7 compatibility mode.

![Transcript test1.exe](03-transcript-test1.png)
*Figure 3: Transcript — GET /test1.exe, 811,520 bytes, MZ signature.*

---

## 5. Transcript Analysis — Remcos RAT C2

**Alert:** 5.480 Remcos RAT Checkin 23
**Connection:** 10.0.90.215:49205 → 103.1.184.108:2404

**Finding:**
- **Dst Port 2404 = NOT well-known.** Well-known = 80, 443, 53. Attackers use weird ports to evade firewalls.
- **Traffic = Encrypted / Obfuscated.** No readable English, only binary / symbols. Remcos uses RC4 + Base64 + custom binary protocol.
- **Behavior = Beaconing / Check-in.** Repeating SRC → DST → SRC → DST pattern. Infected host calling home: "I'm ready, send orders."

![Remcos Transcript](06-remcos-transcript.png)
*Figure 4: Remcos transcript — encrypted traffic to 103.1.184.108:2404.*

---

## 6. Transcript Analysis — Second EXE

**Alert:** 5.482
**Connection:** 10.0.90.215:49206 → 217.23.14.81:80
GET /f4.exe HTTP/1.1
Host: 217.23.14.81
Server: HFS 2.3k
Content-Length: 176128
Content-Disposition: attachment; filename="F4.exe";
MZ... This program cannot be run in DOS mode.

**Finding:** Filename `f4.exe` = Terse Named File. Attackers use very short names to hide. Server HFS 2.3k = Http File Server, a tiny Windows tool hackers love for quick hosting.

![Transcript f4.exe](08-transcript-second-exe.png)
*Figure 5: Transcript — GET /f4.exe, HFS 2.3k, 176,128 bytes.*

---

## 7. Malware Extraction & Verification

**Method:** Sguil → Pivot to Wireshark → File → Export Objects → HTTP → Save → `sha256sum`

| File | Size | SHA256 |
| :--- | :--- | :--- |
| test1.exe | 811,520 bytes | `2a9b0ed40f1f0bc0c13ff35d304689e9cadd633781cbcad1c2d2b92ced3f1c85` |
| f4.exe | 176,128 bytes | `5865e801e6324166d6d05b39a14f2a8a798c6eb652831f78c2634f2b7a400eaf` |

Size in transcript = Size in Wireshark = Size in Talos. Triple match = integrity verified.

![Hash f4.exe](09-hash-f4.png)
*Figure 6: sha256sum for f4.exe.*

---

## 8. Threat Intelligence — Cisco Talos

**test1.exe:**
- Verdict: Malicious
- Type: PE32 executable (GUI), Intel 80386, for MS Windows
- Cisco Detection: `W32.2A9B0ED40F-95.SBX.TG`
- Aliases: Trojan/Win32.Generic.C3113109, Win32:Evo-gen [Trj]

![Talos test1.exe](05-talos-test1.png)
*Figure 7: Talos — test1.exe Malicious.*

**f4.exe:**
- Verdict: Malicious
- Type: PE32 executable (console) — no window, runs silently
- Cisco Detection: `Win.Dropper.Cridex::1201`
- Aliases: Trojan/Win.Generic.R457226, Trojan.Downloader.JUPC

**Cridex = Dridex.** Dropper / Downloader = its only job is to bring in the real Dridex banking trojan.

![Talos f4.exe](10-talos-f4.png)
*Figure 8: Talos — f4.exe Win.Dropper.Cridex.*

---

## 9. Kibana NIDS Correlation

**NIDS Alert Summary:**
- Remcos RAT Checkin 23: **404** alerts, 10.0.90.215 → 103.1.184.108
- Dridex SSL Blacklist: **32** alerts total — 31.22.4.176 (16), 203.45.1.75 (13), 115.112.43.81 (3)
- Evil EXE downloads: **12** alerts each from 209.141.34.8 (test1.exe) and 217.23.14.81 (f4.exe, HFS, no referer)
- Terse Named Filename EXE: **12** alerts for f4.exe
- Dotted-quad Host: Downloads from raw IP, not domain = evasion
- Possible Malicious Macro DL: Suggests phishing Word macro may have started the chain

![Kibana NIDS Page 1](12-kibana-nids-summary.png)
*Figure 9: Kibana NIDS — Remcos 404, Dridex SSL, Evil EXE.*

![Kibana NIDS Page 2](13-kibana-nids-page2.png)
*Figure 10: Kibana NIDS Page 2 — Terse Named, PE EXE, Dotted-quad.*

---

## 10. DNS Analysis — Zeek

**Total DNS Logs:** 85
**Spike:** 01:50 (20 queries) and 04:30-05:00 (beaconing)

| Query | Answer | Assessment |
| :--- | :--- | :--- |
| `toptoptop1.online` | `103.1.184.108` | **EVIL — Remcos C2 domain, DGA-style gibberish** |
| `littletigers-dc.littletigers.info` | `10.0.90.9` | Normal — internal Domain Controller |
| `crl.microsoft.com` | `a1363.dscg.akamai.net` | Normal — cert check |
| `www.msftncsi.com` | `209.121.139.185` | Normal — Windows connectivity check |

**Key Finding:** Only 1 DNS query for `toptoptop1.online`, but 404 C2 connections. Host cached the answer, then connected directly to IP. One lookup → 404 beacons.

![Zeek DNS](15-kibana-dns-query.png)
*Figure 11: Zeek DNS — toptoptop1.online → 103.1.184.108.*

---

## 11. Geo-Location

**Source Geo:** No results — source is private IP 10.0.90.215 (RFC 1918, no public GeoIP). Correct behavior.

**Attack Infrastructure (WHOIS / Registry):**
- 209.141.34.8 — ARIN / US — FranTech Solutions, Las Vegas — VPS hosting
- 217.23.14.81 — RIPE NCC / Europe — VPS hosting
- 103.1.184.108 — APNIC / Asia-Pacific — VPS hosting

**Analyst Note:** Infrastructure spread across 3 regions for resilience. IP geolocation shows where the *server* is rented, NOT where the human attacker sits. Never attribute attacker identity from IP alone.

---

## 12. Indicators of Compromise (IOCs)

| Type | Indicator | Action |
| :--- | :--- | :--- |
| SHA256 | `2a9b0ed40f1f0bc0c13ff35d304689e9cadd633781cbcad1c2d2b92ced3f1c85` | Block in EDR / AV |
| SHA256 | `5865e801e6324166d6d05b39a14f2a8a798c6eb652831f78c2634f2b7a400eaf` | Block in EDR / AV |
| File | `test1.exe` / `f4.exe` | Block by hash + filename |
| IP | `209.141.34.8` | Block at firewall / proxy |
| IP | `217.23.14.81` | Block at firewall / proxy |
| IP | `103.1.184.108` | Block at firewall / proxy — Remcos C2 |
| IP | `31.22.4.176`, `203.45.1.75`, `115.112.43.81` | Block — Dridex SSL C2s |
| Domain | `toptoptop1.online` | Block at DNS / proxy |
| Port | `2404` TCP | Alert on outbound 2404 from workstations |
| Detection | `W32.2A9B0ED40F-95.SBX.TG` | Hunt in Cisco Secure Endpoint |
| Detection | `Win.Dropper.Cridex::1201` | Hunt in Cisco Secure Endpoint |
| Victim | `10.0.90.215` / Bobby-Tiger-PC | Isolate, reimage |

---

## 13. MITRE ATT&CK Mapping

| Tactic | Technique |
| :--- | :--- |
| Initial Access | Phishing — Malicious Macro / Drive-by (T1566 / T1189) |
| Execution | User Execution — Malicious File (T1204.002) |
| Persistence | Remcos RAT — Remote Access Tool |
| Defense Evasion | Obfuscated / Encrypted C2, Terse Filename, Dotted-quad Host |
| Command & Control | Application Layer Protocol (T1071) — Port 2404, Encrypted |
| Collection | Credential Access — Dridex Banking Trojan (T1555) |
| Impact | Financial Theft — Banking Credentials |

---

## 14. Recommendations

1. **Isolate** Bobby-Tiger-PC immediately — disconnect from network
2. **Block** all IPs + domain + hashes in Section 12 at firewall, DNS, proxy, EDR
3. **Reset** all banking + email + domain passwords for user Bobby — Dridex steals credentials
4. **Reimage** the host — do NOT just clean. RAT = full compromise, attacker had remote control
5. **Hunt** for other hosts contacting same IOCs in last 30 days in Kibana / EDR
6. **Alert** on outbound TCP 2404 from workstations — no legitimate app should use it
7. **Disable macros** in Office by GPO, block EXE downloads from dotted-quad IPs
8. **Notify** finance / fraud team if banking was accessed from this host

---

## Disclaimer

Investigation performed in an isolated lab environment using training traffic. Malware was extracted for analysis only and was never executed. Only hashes and IOCs are shared — no live malware is distributed in this repository.

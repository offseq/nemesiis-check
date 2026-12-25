# NemesIIS Check

[![CI](https://github.com/offseq/nemesiis-check/actions/workflows/ci.yml/badge.svg)](https://github.com/offseq/nemesiis-check/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Exposure and detection toolkit for **NemesIIS** ([CVE-2026-142748](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748)), a pre-authentication remote code execution flaw in the ASP.NET Framework runtime compilation pipeline on IIS. CVSS 9.8, fixed in the 8 December 2026 .NET Framework updates.

It answers three questions: is this server patched, is ASP.NET Framework reachable from outside, and has anyone tried? It contains no exploit code and never sends exploit-shaped requests.

| Tool | Runs on | Answers |
|---|---|---|
| [`Check-NemesIIS.ps1`](Check-NemesIIS.ps1) | the IIS host | Patched or vulnerable. Authoritative. |
| [`nemesiis_exposure.py`](nemesiis_exposure.py) | any machine | Is ASP.NET Framework serving this URL? |
| [`hunt_iis_logs.py`](hunt_iis_logs.py) | any machine with the logs | Attempts in IIS W3C and HTTP.sys HTTPERR logs. |
| [`queries/`](queries) | Microsoft Sentinel, Splunk | The high-confidence log rule as KQL and SPL. |

## Host check

Run elevated on each IIS server. Windows PowerShell 4.0+ or PowerShell 7, read-only, no modules needed.

```powershell
.\Check-NemesIIS.ps1
```

It compares every `System.Web.dll` (Framework folders and GAC) with the fixed build Microsoft lists for that OS build, finds the version loaded in running `w3wp.exe` workers, and lists each site and application with its app pool, CLR, bitness and `targetFramework`. Output is one JSON object.

`IisFixCVE2026105519` reports the separate IIS out-of-band update for [CVE-2026-105519](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519) (10 December 2026) from the OS build and installed KBs: `INSTALLED`, `MISSING`, `NO_FIX_LISTED`, or `REVIEW` when the build lies in the hotpatch band, where it cannot tell a hotpatched host from an unpatched one. It does not affect `Verdict` or the exit code.

| Verdict | Exit | Meaning |
|---|---|---|
| `PATCHED` | 0 | Every `System.Web.dll` is at or above the fixed build and no worker holds an older copy. |
| `NOT_AFFECTED_PLATFORM` | 0 | No IIS, or IIS without ASP.NET. |
| `VULNERABLE_UNPATCHED` | 1 | A `System.Web.dll` is below the fixed build. |
| `NO_FIX_AVAILABLE_REVIEW` | 2 | Microsoft lists no fix for this OS build, e.g. Windows Server 2012 R2. |
| `UNKNOWN` | 3 | Required data was unreadable, usually because the script was not run elevated. |
| `PATCHED_PENDING_RESTART` | 4 | Patched on disk, but a reboot is pending or a worker still has the old version loaded. |

Across a fleet (remote exit codes are lost, so read `Verdict`):

```powershell
Invoke-Command -ComputerName (Get-Content hosts.txt) -FilePath .\Check-NemesIIS.ps1 |
    ConvertFrom-Json | Select-Object Host, Verdict, OS, InstalledFixKBs |
    Export-Csv nemesiis.csv -NoTypeInformation
```

## External exposure scan

Both Python tools need Python 3.9+ and only the standard library.

```sh
python3 nemesiis_exposure.py https://www.example.com http://198.51.100.7:8080/app/
python3 nemesiis_exposure.py -f targets.txt -w 32 -o results
python3 nemesiis_exposure.py https://intranet.example.com --resolve intranet.example.com:443:192.0.2.10
```

Each target gets six benign GET requests, plus up to three for same-host redirects; off-host redirects are not followed. Results go to the `-o` directory (default `evidence/scan`): `index_<timestamp>.csv` plus per-target JSON and raw HTTP evidence with UTC timestamps.

| Verdict | Meaning |
|---|---|
| `LIKELY_EXPOSED` | ASP.NET Framework handles requests here. Run the host check. |
| `POSSIBLE_ASPNET` | Only one signal (an ASP.NET-style 400 on `:` in the path), with no IIS evidence. Could be a WAF or proxy. |
| `ASPNET_CORE` | ASP.NET Core at this URL. Not affected, but other sites on the same server may be. |
| `IIS_ONLY` | IIS without ASP.NET at this URL. Other sites on the same server may still be exposed. |
| `NOT_DETECTED` / `UNREACHABLE` / `TLS_LEGACY_UNSUPPORTED` / `ERROR` | As named. Rescan legacy TLS hosts from a machine whose OpenSSL still allows those ciphers. |

Exit code 1 if anything is `LIKELY_EXPOSED` or `POSSIBLE_ASPNET`, else 3 if anything is `ERROR` or `TLS_LEGACY_UNSUPPORTED`, else 0 (`UNREACHABLE` included). The scan cannot see patch level; only the host check can.

## Log hunt

```powershell
python hunt_iis_logs.py C:\inetpub\logs\LogFiles C:\Windows\System32\LogFiles\HTTPERR --summary clients.json
```

```sh
python3 hunt_iis_logs.py ./logs --since 2026-11-01 --min-severity MEDIUM -o findings.jsonl
python3 hunt_iis_logs.py frontdoor.jsonl --json-field properties.requestUri --json-client properties.clientIp
```

**Always include HTTPERR.** HTTP.sys rejects most breakout attempts with a 400 before IIS sees them, so they never reach the W3C logs. In our tests, 12 of 19 attempts appeared only in HTTPERR.

| Severity | Based on |
|---|---|
| HIGH | Microsoft's Azure WAF rules for this CVE (8 December and v5.0), Corelight's code-injection signatures, ET Open 2072931–2072932, the CERT-FR log regex |
| MEDIUM | Corelight's suspicious-path signatures, ET Open 2072933–2072934 and 2072956–2072957 (cookieless path traversal, CVE-2026-105519), 2072954–2072955 (cookieless Unicode punctuation); Azure matches that need `+` read as a space |
| LOW | Single weak indicators: unusual dot segments, Unicode quotes, `WinSxS`, VB keywords, backslash traversal, cookieless tokens (ET Open 2072935–2072936) |

Each finding lists its `cves`. The ET path-traversal rules are labelled CVE-2026-105519, as ET Open does since 14 December. Probes for the `web.config` short name (ET Open 2072941) are reported as MEDIUM `IIS2Bleed:` findings for [CVE-2026-145705](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705), an HTTP.sys flaw that can leak `web.config` and is fixed by the December Windows update. Its HTTP/2 Range probes (2072942–2072943) are not logged by IIS.

Reads plain, `.gz`, `.bz2` and `.zip` logs, mid-file `#Fields` changes and central W3C logs. Exit code 1 on any HIGH, 3 if coverage was incomplete. On the host, also look for `w3wp.exe` spawning `vbc.exe` or shells, and new files under `Temporary ASP.NET Files`.

The [KQL](queries/nemesiis_high.kql) (`W3CIISLog`) and [SPL](queries/nemesiis_high.spl) queries implement the HIGH tier for W3C logs, except the full-chain and ET traversal rules, whose markers IIS strips from the logged path, and the byte-level Application Gateway v5 rule. They do not cover HTTPERR.

## Fixed builds

From the [MSRC update guide](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748) and the KB file lists.

| Windows | .NET Framework | Update | Fixed `System.Web.dll` |
|---|---|---|---|
| Server 2025, 11 24H2/25H2 | 3.5, 4.8.1 | KB5137282 | 2.0.50727.9192, 4.8.9366.0 |
| Server 2022 | 3.5, 4.8.1 | KB5137284 | 2.0.50727.9192, 4.8.9366.0 |
| Server 2022 | 3.5, 4.8 | KB5137287 | 2.0.50727.9192, 4.8.4813.0 |
| Server 2019, 10 1809 | 3.5, 4.8 | KB5137289 | 2.0.50727.9077, 4.8.4813.0 |
| Server 2019, 10 1809 | 3.5, 4.6.2–4.7.2 | KB5137290 | 2.0.50727.9077, 4.7.4152.0 |
| Server 2016, 10 1607 | 4.8 | KB5137295 | 4.8.4813.0 |
| Server 2016, 10 1607 | 3.5, 4.6.2–4.7.2 | KB5134786 | 2.0.50727.8990, 4.7.4152.0 |
| 10 21H2/22H2 | 3.5, 4.8.1 / 4.8 | KB5137285 / KB5137288 | 2.0.50727.9192, 4.8.9366.0 / 4.8.4813.0 |
| 11 26H2 | 3.5, 4.8.1 | KB5137299 | 2.0.50727.9192, 4.8.10011.0 |
| 11 26H1 | 4.8.1 / 3.5 | KB5137297 / KB5138063 | 4.8.9366.0 / 2.0.50727.9192 |
| Server 2012, 2012 R2, 11 23H2 | – | none listed | – |

MSRC lists no workaround. Exchange Server needs this update too ([Exchange Team](https://techcommunity.microsoft.com/blog/exchange/released-december-2026-exchange-server-security-updates/4579442)). Interim WAF rules: [Azure WAF](https://techcommunity.microsoft.com/blog/azurenetworksecurityblog/addressing-cve-2026-142748-upgrade-guidance-and-azure-waf-mitigations/4580359), [Akamai](https://www.akamai.com/blog/security-research/cve-2026-142748-unauthenticated-rce-nemesiis) rule 3000993, [Cloudflare](https://developers.cloudflare.com/changelog/post/2026-12-09-emergency-waf-release/) managed rules, [ET Open](https://rules.emergingthreats.net/open/suricata-7.0.3/emerging-all.rules) 2072931–2072938 and 2072954–2072957, [CrowdSec](https://app.crowdsec.net/hub/author/crowdsecurity/waf-rules/vpatch-CVE-2026-142748) rule `crowdsecurity/vpatch-CVE-2026-142748`.

This update does not fix CVE-2026-105519 (IIS, out-of-band update of 10 December 2026) or CVE-2026-145705 (HTTP.sys, December Windows update); patch both separately and reboot. Replace ASP.NET machine keys if compromise is possible: patching does not revoke keys an attacker already read ([Microsoft](https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/)).

## Tests

```sh
python3 tests/scanner/test_nemesiis_exposure.py
python3 tests/hunter/test_hunt_iis_logs.py
pwsh -c "Invoke-Pester tests/ps1"   # Pester 5 or 6
```

Every tool was also tested in a lab with Windows Server 2025 and IIS 10, plus containers for the non-IIS cases: default, hardened, SNI-only, sub-path and static sites, ASP.NET Core, reverse proxies and WAFs, legacy TLS, non-admin and 32-bit workers, Windows PowerShell 5.1 and PowerShell 7.

## References

- Searchlight Cyber: [NemesIIS](https://www.slcyber.io/research/nemesiis) (disclosure, Adam Kues)
- Corelight: [cve-2026-142748](https://github.com/corelight/cve-2026-142748) (Zeek and Suricata detection)
- CERT-FR: [CERTFR-2026-ALE-020](https://cert.cyber.gouv.fr/alerte/CERTFR-2026-ALE-020) (IIS log regex)
- Guides: [nemesiis.org](https://nemesiis.org) (technical reference and patch checker), [nemesiis.eu](https://nemesiis.eu) (response guide for European organisations)

## About

Built by [OffSeq Cybersecurity](https://offseq.com). For incident response, compromise assessment or help with an IIS estate, contact [offseq.com](https://offseq.com/en/contact/). Report security issues in this repository to `security@offseq.com` (see [SECURITY.md](SECURITY.md)).

Only scan and inspect systems you are authorised to test.

[MIT](LICENSE) © 2026 OffSeq

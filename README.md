# 🛡️ AI SOC Analyst Co-Pilot

An AI-powered security triage tool built for SOC analysts. Paste a raw security alert, extract IOCs automatically, enrich them via VirusTotal and AbuseIPDB, and generate a structured analyst recommendation with MITRE ATT&CK mapping — in seconds.

---

## What It Does

- **IOC Extraction** — automatically parses IP addresses, domains, and file hashes from any raw alert or log entry
- **Threat Enrichment** — queries VirusTotal and AbuseIPDB for reputation data on each extracted IOC
- **Private IP Handling** — detects and excludes RFC1918/loopback/link-local addresses from enrichment automatically
- **Threat Level Classification** — color-codes each IOC as Malicious, Suspicious, Clean, or Unknown based on enrichment thresholds
- **AI Triage Recommendation** — sends enrichment context to Claude (Anthropic) and returns a structured close note including severity, findings, MITRE ATT&CK technique mapping, specific next steps, and confidence assessment
- **OSINT-Only Mode** — toggle off AI to run enrichment only, no API tokens consumed

---

## Screenshots

<table><tr><td>
<img width="1200" alt="Input Screen" src="https://github.com/user-attachments/assets/71249eb4-611b-44c3-8d5e-2c49e7cc0064" />
</td></tr></table>

<table><tr><td>
<img width="1200" alt="Extracted IOCs" src="https://github.com/user-attachments/assets/100df811-3716-4c9a-9de7-9aec0c29240e" />
</td></tr></table>

<table><tr><td>
<img width="1200" alt="Enrichment Results" src="https://github.com/user-attachments/assets/692bb231-f90d-4389-adf5-c7781d791f47" />
</td></tr></table>

<table><tr><td>
<img width="1200" alt="AI Triage Output" src="https://github.com/user-attachments/assets/8b7a13ae-d6ad-4c07-8ddd-9e70dfe8e7c5" />
</td></tr></table>

<details>
<summary>📋 Example AI Triage Output (click to expand)</summary> <br>

SUMMARY: A critical malware execution event was detected on LAPTOP-9XK44B where user mreyes executed a file from a temp directory via cmd.exe that communicated with a known Tor exit node, with the file hash confirmed malicious by 65 VirusTotal engines.

SEVERITY: Critical

FINDINGS:

**File Hash (275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f):**
This hash is unambiguously malicious. With 65/67 VirusTotal engine detections and zero harmless verdicts, this is a confirmed malware sample with no realistic false positive explanation. Detection breadth of this magnitude (65 engines) is characteristic of well-known, catalogued malware families — this is not novel or borderline. Analysts should query VT for the malware family label to determine if this is ransomware, an infostealer, RAT, or loader. The execution path from a temp directory is a textbook malware delivery pattern, consistent with a dropped payload following a phishing, drive-by, or staged execution chain.

**IP Address (185.220.101.45):**
All signals align here — there are no conflicting indicators. AbuseIPDB returns a maximum confidence score of 100 with 137 community abuse reports, and the ISP is explicitly identified as a Tor exit node operator based in Germany. VirusTotal corroborates this with 16 malicious and 3 suspicious verdicts against only 43 harmless (likely from researchers or infrastructure scanners familiar with Tor exit ranges). Communication from an infected endpoint to a Tor exit node strongly suggests the malware is using Tor for C2 obfuscation, data exfiltration routing, or to anonymize operator commands. This is a deliberate evasion technique, not incidental traffic. No false positive indicators are present for this IP.

**Signal Conflicts:** None. Both IOCs are independently confirmed malicious across all data sources. The combination of a 65-engine-detected binary executing from a temp directory and calling out to a Tor exit node represents a fully corroborated, high-confidence malicious event.

MITRE:
- **T1059.003 – Windows Command Shell:** cmd.exe was the executing process for the malicious file.
- **T1204.002 – Malicious File (User Execution):** A malicious file was executed, likely via user-initiated or socially engineered action.
- **T1566 – Phishing:** Likely initial access vector given the temp directory staging pattern (attachment or download execution).
- **T1036.005 – Match Legitimate Name or Location:** Execution from a temp directory is consistent with masquerading or staging techniques.
- **T1071.001 – Application Layer Protocol / Web Protocols (via Tor):** C2 communication routed through Tor exit infrastructure to obscure operator identity and destination.
- **T1090.003 – Multi-hop Proxy (Tor):** Use of a Tor exit node as a network relay for C2 or exfiltration traffic.
- **T1041 – Exfiltration Over C2 Channel:** Data exfiltration over the same Tor-routed C2 channel is a realistic concurrent threat.
- **T1082 / T1083 – System Information / File and Directory Discovery:** Standard post-exploitation enumeration should be assumed given the confirmed C2 callback.

RECOMMENDATION:

**Immediate Containment (do now, in parallel with investigation):**
1. **Isolate LAPTOP-9XK44B immediately** from the network via EDR agent network containment or VLAN quarantine. Do not allow the user to continue working on the device.
2. **Disable the mreyes account** in Active Directory pending investigation to prevent lateral movement using potentially harvested credentials.
3. **Block 185.220.101.45** at the perimeter firewall and proxy. Also implement a broader block on known Tor exit node ranges if not already enforced — query the Tor Project's published exit node list for additional IPs to block.
4. **Preserve the endpoint** — do not reimage until forensic acquisition is complete. Capture a memory dump (Volatility-compatible) and disk image immediately.

**Escalation:**
Escalate immediately to the **Incident Response (IR) team** with the following evidence package:
- EDR alert with process tree showing cmd.exe → malicious file execution
- Full file path and name from the temp directory
- Network connection logs showing outbound traffic to 185.220.101.45 (timestamps, byte counts, duration)
- The confirmed SHA256 hash and VT malware family classification
- mreyes account activity logs from AD and any VPN/remote access logs for the past 72 hours

**IR Investigation Priorities:**
- Determine how the file arrived in the temp directory (browser downloads, email attachments, scripts, or lateral movement from another host)
- Review mreyes's email and browser history for phishing indicators
- Check for lateral movement: query EDR/SIEM for any connections FROM 10.0.0.23 to other internal hosts after the 14:22 UTC timestamp
- Audit for credential dumping artifacts (LSASS access, registry hive reads)
- Determine if any data left the network before containment — check proxy and firewall logs for data volume to the destination IP

**Notify:** Depending on data sensitivity and jurisdiction, legal/compliance should be informed — Tor-routed exfiltration may have data breach notification implications.

CONFIDENCE: **High — this is almost certainly a true positive.**

Both IOCs are independently confirmed across multiple data sources with no conflicting signals and no indicators that would support a false positive interpretation. A 65-engine VT detection leaves no meaningful uncertainty about the file, and a Tor exit node with an AbuseIPDB score of 100 and 137 reports is definitively malicious infrastructure. The behavioral context (temp directory execution via cmd.exe, outbound Tor C2) is fully consistent with an active malware infection. The only open investigative questions are the malware family, the extent of compromise, and whether exfiltration or lateral movement has already occurred — not whether this is malicious.

</summary>
</details>

---

## Tech Stack

- Python 3.14
- Streamlit
- Anthropic Claude API (claude-sonnet-4-6)
- VirusTotal API
- AbuseIPDB API
- python-dotenv

---

## Setup

### 1. Clone the repository
```bash
git clone https://github.com/SeanJabri/ai-soc-copilot.git
cd ai-soc-copilot
```

### 2. Install dependencies
```bash
pip install -r requirements.txt
```

### 3. Create a `.env` file in the project root
```
ANTHROPIC_API_KEY=your_key_here
VIRUSTOTAL_API_KEY=your_key_here
ABUSEIPDB_API_KEY=your_key_here
```

### 4. Run the app
```bash
streamlit run app.py
```

---

## AI Triage Output Format

Each analysis returns five structured sections:

| Section | Description |
|---|---|
| **Summary** | One-sentence description of the event |
| **Severity** | Critical / High / Medium / Low |
| **Findings** | Per-IOC enrichment analysis with conflict flagging and false positive assessment |
| **MITRE ATT&CK** | Mapped techniques with IDs and descriptions |
| **Recommendation** | Specific next steps including containment, escalation path, and evidence package |
| **Confidence** | True positive vs false positive likelihood with reasoning |

---

## Roadmap

- **v3 (planned)** — Detection logic generation: produce Sigma rules and SIEM query suggestions based on MITRE techniques identified during triage

---

## Author

Sean Jabri — SOC Analyst | Security Engineer
<br>[github.com/SeanJabri](https://github.com/SeanJabri)
<br>[linkedin.com/in/seanjabri](https://www.linkedin.com/in/seanjabri)

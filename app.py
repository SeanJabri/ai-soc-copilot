import streamlit as st
import anthropic
import requests
import re
import os
import datetime
from dotenv import load_dotenv

load_dotenv()

ANTHROPIC_API_KEY = os.getenv("ANTHROPIC_API_KEY")
VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY")
ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY")

PRIMARY = "#334155"
ACCENT = "#64748B"
DANGER = "#DC2626"
WARNING = "#D97706"
CLEAN = "#16A34A"
UNKNOWN = "#6B7280"
BG = "#FFFFFF"
SURFACE = "#F8FAFC"
BORDER = "#E2E8F0"
TEXT = "#0F172A"

def extract_iocs(text):
    ips = re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', text)
    domains = re.findall(r'\b(?:[a-zA-Z0-9-]+\.)+(?:com|net|org|io|gov|edu|co|uk|ru|cn)\b', text)
    hashes = re.findall(r'\b[a-fA-F0-9]{32}\b|\b[a-fA-F0-9]{40}\b|\b[a-fA-F0-9]{64}\b', text)
    return {
        "ips": list(set(ips)),
        "domains": list(set(domains)),
        "hashes": list(set(hashes))
    }

def is_private_ip(ip):
    parts = ip.split(".")
    if len(parts) != 4:
        return False
    try:
        a, b = int(parts[0]), int(parts[1])
    except ValueError:
        return False
    if a == 10:
        return True
    if a == 172 and 16 <= b <= 31:
        return True
    if a == 192 and b == 168:
        return True
    if a == 127:
        return True
    if a == 169 and b == 254:
        return True
    return False

def check_virustotal(ioc, ioc_type):
    headers = {"x-apikey": VIRUSTOTAL_API_KEY}
    if ioc_type == "ip":
        url = f"https://www.virustotal.com/api/v3/ip_addresses/{ioc}"
    elif ioc_type == "domain":
        url = f"https://www.virustotal.com/api/v3/domains/{ioc}"
    elif ioc_type == "hash":
        url = f"https://www.virustotal.com/api/v3/files/{ioc}"
    response = requests.get(url, headers=headers)
    if response.status_code == 200:
        data = response.json()
        attrs = data["data"]["attributes"]
        stats = attrs.get("last_analysis_stats", {})
        result = {
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "undetected": stats.get("undetected", 0),
        }
        if ioc_type == "domain":
            result["creation_date"] = attrs.get("creation_date", None)
        return result
    else:
        return {"error": f"VT lookup failed with status {response.status_code}"}

def check_abuseipdb(ip):
    if is_private_ip(ip):
        return {
            "abuse_confidence_score": "N/A",
            "total_reports": "N/A",
            "country": "N/A",
            "isp": "Private IP — no external abuse data"
        }
    headers = {"Key": ABUSEIPDB_API_KEY, "Accept": "application/json"}
    params = {"ipAddress": ip, "maxAgeInDays": 90}
    response = requests.get(
        "https://api.abuseipdb.com/api/v2/check",
        headers=headers,
        params=params
    )
    if response.status_code == 200:
        data = response.json()["data"]
        return {
            "abuse_confidence_score": data.get("abuseConfidenceScore", 0),
            "total_reports": data.get("totalReports", 0),
            "country": data.get("countryCode") or "Not available",
            "isp": data.get("isp") or "Not available"
        }
    else:
        return {"error": f"AbuseIPDB lookup failed with status {response.status_code}"}

def get_threat_level(vt_data, abuse_data=None):
    if "error" in vt_data:
        return "unknown"
    malicious = vt_data.get("malicious", 0)
    suspicious = vt_data.get("suspicious", 0)
    raw_score = abuse_data.get("abuse_confidence_score", 0) if abuse_data and "error" not in abuse_data else 0
    abuse_score = raw_score if isinstance(raw_score, int) else 0
    if malicious >= 5 or abuse_score >= 50:
        return "malicious"
    elif malicious >= 1 or suspicious >= 1 or abuse_score >= 10:
        return "suspicious"
    else:
        return "clean"

def threat_border(level):
    colors = {"malicious": DANGER, "suspicious": WARNING, "clean": CLEAN, "unknown": UNKNOWN}
    color = colors.get(level, UNKNOWN)
    return f"border: 3px solid {color}; border-radius: 8px;"

def threat_badge(level):
    configs = {
        "malicious": (DANGER, "⛔ MALICIOUS"),
        "suspicious": (WARNING, "⚠️ SUSPICIOUS"),
        "clean": (CLEAN, "✅ CLEAN"),
        "unknown": (UNKNOWN, "❓ UNKNOWN")
    }
    color, label = configs.get(level, (UNKNOWN, "UNKNOWN"))
    return f"""<span style='
        color: {color};
        border: 1.5px solid {color};
        padding: 2px 10px;
        border-radius: 12px;
        font-size: 0.72rem;
        font-weight: 700;
        letter-spacing: 0.04em;
        background-color: {BG};
    '>{label}</span>"""

def get_triage_recommendation(alert_text, iocs, enrichment_data):
    client = anthropic.Anthropic(api_key=ANTHROPIC_API_KEY)
    enrichment_summary = ""
    for hash_val in iocs.get("hashes", []):
        vt = enrichment_data.get(f"vt_hash_{hash_val}", {})
        enrichment_summary += f"\nFile Hash: {hash_val}\n  VirusTotal: {vt}\n"
    for domain in iocs.get("domains", []):
        vt = enrichment_data.get(f"vt_domain_{domain}", {})
        enrichment_summary += f"\nDomain: {domain}\n  VirusTotal: {vt}\n"
    for ip in iocs.get("ips", []):
        if not is_private_ip(ip):
            vt = enrichment_data.get(f"vt_ip_{ip}", {})
            abuse = enrichment_data.get(f"abuse_{ip}", {})
            enrichment_summary += f"\nIP: {ip}\n  VirusTotal: {vt}\n  AbuseIPDB: {abuse}\n"

    prompt = f"""You are assisting a professional SOC analyst. Analyze the following security alert and enrichment data, then provide a triage recommendation written as a professional analyst close note.

Use the following thresholds when interpreting enrichment data:
- AbuseIPDB score 0-10: likely clean, 11-49: suspicious, 50-100: high confidence malicious
- VirusTotal detections 0: clean, 1-4: suspicious (possible false positive), 5-14: likely malicious, 15+: confirmed malicious
- When signals conflict (e.g. VT clean but AbuseIPDB high, or vice versa), explicitly flag the conflict and explain what it may indicate.
- Always consider the possibility of false positives, especially for low detection counts or newly registered infrastructure.

Write your response in the following format:
SUMMARY: A one sentence description of what happened.
SEVERITY: Critical / High / Medium / Low
FINDINGS: What the enrichment data tells us about each IOC. Flag any conflicting signals between data sources. Note any indicators that could suggest a false positive.
MITRE: List any relevant MITRE ATT&CK techniques that match the alert and IOC patterns. Include the technique ID and name (e.g. T1059.001 - PowerShell).
RECOMMENDATION: Provide specific next steps. Do not just say escalate — if escalation is warranted, explain what team to escalate to, what evidence to include, and what immediate containment actions should happen in parallel. If closing as false positive, explain why the evidence supports that conclusion. If monitoring, specify what to watch for and over what timeframe.
CONFIDENCE: High / Medium / Low. Explain your reasoning and explicitly state the likelihood this is a true positive versus a false positive.

ALERT:
{alert_text}

IOC ENRICHMENT RESULTS:
{enrichment_summary}
"""
    message = client.messages.create(
        model="claude-sonnet-4-6",
        max_tokens=4096,
        messages=[{"role": "user", "content": prompt}]
    )
    return message.content[0].text

def parse_recommendation(text):
    sections = {"SUMMARY": "", "SEVERITY": "", "FINDINGS": "", "MITRE": "", "RECOMMENDATION": "", "CONFIDENCE": ""}
    current = None
    buffer = []
    for line in text.splitlines():
        for key in sections:
            if line.strip().startswith(key + ":"):
                if current:
                    sections[current] = "\n".join(buffer).strip()
                current = key
                buffer = [line.strip()[len(key)+1:].strip()]
                break
        else:
            if current:
                buffer.append(line)
    if current:
        sections[current] = "\n".join(buffer).strip()
    return sections

def get_severity_color(severity):
    s = severity.upper()
    if "CRITICAL" in s: return DANGER
    if "HIGH" in s: return WARNING
    if "MEDIUM" in s: return "#CA8A04"
    if "LOW" in s: return CLEAN
    return UNKNOWN

# --- PAGE CONFIG ---
st.set_page_config(page_title="AI SOC Analyst Co-Pilot", layout="wide", initial_sidebar_state="collapsed")

st.markdown(f"""
<style>
    html, body, [data-testid="stAppViewContainer"], [data-testid="stApp"] {{
        background-color: {BG} !important;
        color: {TEXT} !important;
    }}
    [data-testid="stHeader"] {{
        background-color: {BG} !important;
    }}
    .stButton > button {{
        background-color: {PRIMARY} !important;
        color: white !important;
        border: none !important;
        border-radius: 6px !important;
        font-weight: 600 !important;
        font-size: 0.9rem !important;
        padding: 0.5rem 1.5rem !important;
        transition: opacity 0.15s;
    }}
    .stButton > button:hover {{
        opacity: 0.85 !important;
        color: white !important;
    }}
    [data-testid="stToggle"] span[aria-checked="true"] {{
        background-color: {PRIMARY} !important;
    }}
    .stTextArea textarea {{
        background-color: {SURFACE} !important;
        border: 1px solid {BORDER} !important;
        border-radius: 6px !important;
        color: {TEXT} !important;
        font-size: 0.88rem !important;
    }}
    .stTextArea textarea:focus {{
        border-color: {PRIMARY} !important;
        box-shadow: 0 0 0 1px {PRIMARY} !important;
    }}
    .section-header {{
        font-size: 0.68rem;
        font-weight: 700;
        text-transform: uppercase;
        letter-spacing: 0.08em;
        color: {ACCENT};
        margin-bottom: 0.5rem;
    }}
    .ioc-pill {{
        font-family: monospace;
        font-size: 0.85rem;
        padding: 0.4rem 0.75rem;
        border-radius: 4px;
        border: 1px solid {BORDER};
        background-color: {SURFACE};
        margin-bottom: 0.4rem;
        display: block;
        color: {TEXT};
    }}
    .ioc-pill-empty {{
        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
        font-size: 0.85rem;
        padding: 0.4rem 0.75rem;
        border-radius: 4px;
        border: 1px dashed {BORDER};
        background-color: {BG};
        margin-bottom: 0.4rem;
        display: block;
        color: {ACCENT};
    }}
    .enrichment-card {{
        padding: 0.75rem 1rem;
        margin-bottom: 1rem;
        background-color: {BG};
    }}
    .card-header {{
        display: flex;
        justify-content: space-between;
        align-items: center;
        margin-bottom: 0.25rem;
    }}
    .card-ioc {{
        font-family: monospace;
        font-size: 0.9rem;
        font-weight: 700;
        color: {TEXT};
    }}
    .card-divider {{
        border: none;
        border-top: 1px solid {BORDER};
        margin: 0.15rem 0 0.4rem 0;
    }}
    .source-label {{
        font-size: 0.68rem;
        font-weight: 700;
        text-transform: uppercase;
        letter-spacing: 0.07em;
        color: {ACCENT};
        margin-bottom: 0.5rem;
    }}
    .metric-grid {{
        display: flex;
        gap: 2rem;
        flex-wrap: wrap;
        margin-bottom: 0.5rem;
    }}
    .metric-item {{
        display: flex;
        flex-direction: column;
        min-width: 60px;
    }}
    .metric-label {{
        font-size: 0.65rem;
        text-transform: uppercase;
        letter-spacing: 0.05em;
        color: {ACCENT};
        margin-bottom: 0.15rem;
    }}
    .metric-value {{
        font-size: 1.05rem;
        font-weight: 700;
        color: {TEXT};
    }}
    .metric-value.danger {{ color: {DANGER}; }}
    .metric-value.warning {{ color: {WARNING}; }}
    .source-divider {{
        border: none;
        border-top: 1px solid {BORDER};
        margin: 0.75rem 0;
    }}
    .section-divider {{
        border: none;
        border-top: 1px solid {BORDER};
        margin: 1.5rem 0 1rem 0;
    }}
    .section-title {{
        font-size: 1rem;
        font-weight: 700;
        color: {PRIMARY};
        margin-bottom: 0.75rem;
    }}
</style>
""", unsafe_allow_html=True)

# --- HEADER ---
st.markdown(f"""
<div style="padding: 1.25rem 0 0.75rem 0;">
    <h1 style="font-size: 1.75rem; font-weight: 800; color: {PRIMARY}; margin: 0; letter-spacing: -0.02em;">
        🛡️ AI SOC Analyst Co-Pilot
    </h1>
</div>
""", unsafe_allow_html=True)

# --- INPUT ---
alert_input = st.text_area(
    "Paste Alert",
    height=200,
    placeholder="Paste your raw alert, log entry, or incident description here...",
    label_visibility="collapsed"
)

col_button, col_toggle, col_spacer = st.columns([0.6, 2.5, 4], vertical_alignment="center")
with col_button:
    analyze = st.button("Analyze Alert")
with col_toggle:
    use_ai = st.toggle("Generate AI Triage Recommendation", value=False)

if analyze:
    if not alert_input.strip():
        st.warning("Please paste an alert before analyzing.")
    else:
        with st.spinner("Extracting IOCs..."):
            iocs = extract_iocs(alert_input)

        private_ips = [ip for ip in iocs["ips"] if is_private_ip(ip)]
        public_ips = [ip for ip in iocs["ips"] if not is_private_ip(ip)]

        st.markdown(f"<hr class='section-divider'>", unsafe_allow_html=True)
        st.markdown(f"<p class='section-title'>📌 Extracted IOCs</p>", unsafe_allow_html=True)

        col1, col2, col3 = st.columns(3)
        with col1:
            st.markdown("<div class='section-header'>#️⃣ File Hashes</div>", unsafe_allow_html=True)
            if iocs["hashes"]:
                for h in iocs["hashes"]:
                    st.markdown(f"<div class='ioc-pill'>{h}</div>", unsafe_allow_html=True)
            else:
                st.markdown("<div class='ioc-pill-empty'>None found</div>", unsafe_allow_html=True)

        with col2:
            st.markdown("<div class='section-header'>🔗 Domains</div>", unsafe_allow_html=True)
            if iocs["domains"]:
                for domain in iocs["domains"]:
                    st.markdown(f"<div class='ioc-pill'>{domain}</div>", unsafe_allow_html=True)
            else:
                st.markdown("<div class='ioc-pill-empty'>None found</div>", unsafe_allow_html=True)

        with col3:
            st.markdown("<div class='section-header'>🌐 IP Addresses</div>", unsafe_allow_html=True)
            if iocs["ips"]:
                for ip in public_ips:
                    st.markdown(f"<div class='ioc-pill'>{ip}</div>", unsafe_allow_html=True)
                for ip in private_ips:
                    st.markdown(f"<div class='ioc-pill'>{ip} <span style='font-size:0.75rem; color:{ACCENT}; font-family:sans-serif;'>🔒 Private</span></div>", unsafe_allow_html=True)
            else:
                st.markdown("<div class='ioc-pill-empty'>None found</div>", unsafe_allow_html=True)

        enrichment_data = {}
        with st.spinner("Enriching IOCs via VirusTotal & AbuseIPDB..."):
            for ip in public_ips:
                enrichment_data[f"vt_ip_{ip}"] = check_virustotal(ip, "ip")
                enrichment_data[f"abuse_{ip}"] = check_abuseipdb(ip)
            for domain in iocs["domains"]:
                enrichment_data[f"vt_domain_{domain}"] = check_virustotal(domain, "domain")
            for hash_val in iocs["hashes"]:
                enrichment_data[f"vt_hash_{hash_val}"] = check_virustotal(hash_val, "hash")

        st.markdown(f"<hr class='section-divider'>", unsafe_allow_html=True)
        st.markdown(f"<p class='section-title'>🔍 Enrichment Results</p>", unsafe_allow_html=True)

        for hash_val in iocs["hashes"]:
            vt = enrichment_data.get(f"vt_hash_{hash_val}", {})
            level = get_threat_level(vt)
            border = threat_border(level)
            badge = threat_badge(level)
            mal = vt.get("malicious", 0)
            total = sum([vt.get("malicious",0), vt.get("suspicious",0), vt.get("harmless",0), vt.get("undetected",0)])
            ratio = f"{mal}/{total}" if total > 0 else "Not available"
            mal_class = "danger" if mal >= 5 else "warning" if mal >= 1 else ""

            st.markdown(f"""
            <div class="enrichment-card" style="{border}">
                <div class="card-header">
                    <span class="card-ioc">#️⃣ {hash_val}</span>
                    {badge}
                </div>
                <hr class="card-divider">
                <div class="source-label">VirusTotal</div>
                <div class="metric-grid">
                    <div class="metric-item"><span class="metric-label">Detection Ratio</span><span class="metric-value {mal_class}">{ratio}</span></div>
                    <div class="metric-item"><span class="metric-label">Malicious</span><span class="metric-value {mal_class}">{mal}</span></div>
                    <div class="metric-item"><span class="metric-label">Suspicious</span><span class="metric-value">{vt.get("suspicious","N/A")}</span></div>
                    <div class="metric-item"><span class="metric-label">Harmless</span><span class="metric-value">{vt.get("harmless","N/A")}</span></div>
                </div>
            </div>
            """, unsafe_allow_html=True)

        for domain in iocs["domains"]:
            vt = enrichment_data.get(f"vt_domain_{domain}", {})
            level = get_threat_level(vt)
            border = threat_border(level)
            badge = threat_badge(level)
            total = sum([vt.get("malicious",0), vt.get("suspicious",0), vt.get("harmless",0), vt.get("undetected",0)])
            creation_date = vt.get("creation_date")
            domain_age = f"{(datetime.datetime.utcnow() - datetime.datetime.utcfromtimestamp(creation_date)).days} days" if creation_date else "Not available"

            st.markdown(f"""
            <div class="enrichment-card" style="{border}">
                <div class="card-header">
                    <span class="card-ioc">🔗 {domain}</span>
                    {badge}
                </div>
                <hr class="card-divider">
                <div class="source-label">VirusTotal</div>
                <div class="metric-grid">
                    <div class="metric-item"><span class="metric-label">Malicious</span><span class="metric-value">{vt.get("malicious","N/A")}</span></div>
                    <div class="metric-item"><span class="metric-label">Suspicious</span><span class="metric-value">{vt.get("suspicious","N/A")}</span></div>
                    <div class="metric-item"><span class="metric-label">Harmless</span><span class="metric-value">{vt.get("harmless","N/A")}</span></div>
                    <div class="metric-item"><span class="metric-label">Total Engines</span><span class="metric-value">{total if total > 0 else "N/A"}</span></div>
                    <div class="metric-item"><span class="metric-label">Domain Age</span><span class="metric-value">{domain_age}</span></div>
                </div>
            </div>
            """, unsafe_allow_html=True)

        for ip in public_ips:
            vt = enrichment_data.get(f"vt_ip_{ip}", {})
            abuse = enrichment_data.get(f"abuse_{ip}", {})
            level = get_threat_level(vt, abuse)
            border = threat_border(level)
            badge = threat_badge(level)
            total = sum([vt.get("malicious",0), vt.get("suspicious",0), vt.get("harmless",0), vt.get("undetected",0)])
            mal = vt.get("malicious", 0)
            sus = vt.get("suspicious", 0)
            mal_class = "danger" if mal >= 5 else "warning" if mal >= 1 else ""
            abuse_score = abuse.get("abuse_confidence_score", 0) if "error" not in abuse else "N/A"
            abuse_class = "danger" if isinstance(abuse_score, int) and abuse_score >= 50 else "warning" if isinstance(abuse_score, int) and abuse_score >= 10 else ""

            st.markdown(f"""
            <div class="enrichment-card" style="{border}">
                <div class="card-header">
                    <span class="card-ioc">🌐 {ip}</span>
                    {badge}
                </div>
                <hr class="card-divider">
                <div class="source-label">VirusTotal</div>
                <div class="metric-grid">
                    <div class="metric-item"><span class="metric-label">Malicious</span><span class="metric-value {mal_class}">{mal}</span></div>
                    <div class="metric-item"><span class="metric-label">Suspicious</span><span class="metric-value">{sus}</span></div>
                    <div class="metric-item"><span class="metric-label">Harmless</span><span class="metric-value">{vt.get("harmless","N/A")}</span></div>
                    <div class="metric-item"><span class="metric-label">Total Engines</span><span class="metric-value">{total if total > 0 else "N/A"}</span></div>
                </div>
                <hr class="source-divider">
                <div class="source-label">AbuseIPDB</div>
                <div class="metric-grid">
                    <div class="metric-item"><span class="metric-label">Abuse Score</span><span class="metric-value {abuse_class}">{abuse_score}/100</span></div>
                    <div class="metric-item"><span class="metric-label">Total Reports</span><span class="metric-value">{abuse.get("total_reports","N/A")}</span></div>
                    <div class="metric-item"><span class="metric-label">Country</span><span class="metric-value">{abuse.get("country","Not available")}</span></div>
                    <div class="metric-item"><span class="metric-label">ISP</span><span class="metric-value">{abuse.get("isp","Not available")}</span></div>
                </div>
            </div>
            """, unsafe_allow_html=True)

        for ip in private_ips:
            st.markdown(f"""
            <div style="border: 1px dashed {BORDER}; border-radius: 8px; padding: 0.75rem 1.25rem; margin-bottom: 1rem; color: {ACCENT}; font-size: 0.88rem;">
                🔒 <strong style="font-family:monospace;">{ip}</strong> — Private IP — Enrichment is not applicable.
            </div>
            """, unsafe_allow_html=True)

        if use_ai:
            st.markdown(f"<hr class='section-divider'>", unsafe_allow_html=True)
            st.markdown(f"<p class='section-title'>🤖 AI Triage Recommendation</p>", unsafe_allow_html=True)

            with st.spinner("Generating AI triage recommendation..."):
                recommendation = get_triage_recommendation(alert_input, iocs, enrichment_data)

            parsed = parse_recommendation(recommendation)
            severity_color = get_severity_color(parsed["SEVERITY"])

            st.markdown(f"""
            <div style="border: 2px solid {severity_color}; border-radius: 8px; padding: 1rem 1.25rem; margin-bottom: 1rem; background-color: {BG};">
                <div style="font-size:0.72rem; font-weight:700; text-transform:uppercase; letter-spacing:0.06em; color:{severity_color}; margin-bottom:0.25rem;">
                    ⚠️ Severity: {parsed["SEVERITY"]}
                </div>
                <div style="font-size:0.95rem; color:{TEXT};">{parsed["SUMMARY"]}</div>
            </div>
            """, unsafe_allow_html=True)

            with st.expander("📋 Findings", expanded=True):
                st.markdown(parsed["FINDINGS"])
            with st.expander("🎯 MITRE ATT&CK", expanded=True):
                st.markdown(parsed["MITRE"])
            with st.expander("✅ Recommendation", expanded=True):
                st.markdown(parsed["RECOMMENDATION"])
            with st.expander("⚖️ Confidence", expanded=True):
                st.markdown(parsed["CONFIDENCE"])

            st.markdown(f"<hr class='section-divider'>", unsafe_allow_html=True)
            st.markdown(f"<p class='section-title'>📋 Copy Full Recommendation</p>", unsafe_allow_html=True)
            st.code(recommendation, language=None)
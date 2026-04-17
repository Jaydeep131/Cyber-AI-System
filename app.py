import re
from datetime import datetime
from io import BytesIO
from urllib.parse import urlparse

import pandas as pd
import plotly.express as px
import streamlit as st
from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas

st.set_page_config(
    page_title="CyberShield AI",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# -----------------------------
# Custom CSS
# -----------------------------
st.markdown("""
<style>
    .main {
        background: linear-gradient(180deg, #0b1020 0%, #11182f 100%);
    }
    .block-container {
        max-width: 1320px;
        padding-top: 1.2rem;
        padding-bottom: 2rem;
    }
    .hero {
        background: linear-gradient(135deg, #132142 0%, #203b73 45%, #4f46e5 100%);
        border-radius: 24px;
        padding: 24px;
        color: white;
        border: 1px solid rgba(255,255,255,0.08);
        box-shadow: 0 18px 45px rgba(0,0,0,0.28);
    }
    .card {
        background: rgba(18, 25, 48, 0.95);
        border: 1px solid rgba(255,255,255,0.08);
        border-radius: 20px;
        padding: 18px;
        box-shadow: 0 10px 26px rgba(0,0,0,0.18);
    }
    .metric-card {
        background: rgba(18, 25, 48, 0.95);
        border: 1px solid rgba(255,255,255,0.08);
        border-radius: 18px;
        padding: 18px;
        text-align: center;
    }
    .metric-number {
        font-size: 30px;
        font-weight: 800;
        color: #ffffff;
    }
    .metric-label {
        color: #aeb8d0;
        font-size: 14px;
    }
    .pill-safe, .pill-phish, .pill-mal, .pill-se, .pill-susp {
        display: inline-block;
        padding: 7px 14px;
        border-radius: 999px;
        font-size: 13px;
        font-weight: 700;
        margin-right: 8px;
    }
    .pill-safe {
        color: #86efac;
        background: rgba(34,197,94,0.15);
        border: 1px solid rgba(34,197,94,0.35);
    }
    .pill-phish {
        color: #fca5a5;
        background: rgba(239,68,68,0.15);
        border: 1px solid rgba(239,68,68,0.35);
    }
    .pill-mal {
        color: #fcd34d;
        background: rgba(245,158,11,0.15);
        border: 1px solid rgba(245,158,11,0.35);
    }
    .pill-se {
        color: #d8b4fe;
        background: rgba(168,85,247,0.15);
        border: 1px solid rgba(168,85,247,0.35);
    }
    .pill-susp {
        color: #93c5fd;
        background: rgba(59,130,246,0.15);
        border: 1px solid rgba(59,130,246,0.35);
    }
    .sev-low, .sev-medium, .sev-high {
        display: inline-block;
        padding: 7px 14px;
        border-radius: 999px;
        font-size: 13px;
        font-weight: 700;
    }
    .sev-low {
        color: #86efac;
        background: rgba(34,197,94,0.15);
        border: 1px solid rgba(34,197,94,0.35);
    }
    .sev-medium {
        color: #fcd34d;
        background: rgba(245,158,11,0.15);
        border: 1px solid rgba(245,158,11,0.35);
    }
    .sev-high {
        color: #fca5a5;
        background: rgba(239,68,68,0.15);
        border: 1px solid rgba(239,68,68,0.35);
    }
    .soft {
        color: #aeb8d0;
    }
</style>
""", unsafe_allow_html=True)

# -----------------------------
# Session state
# -----------------------------
if "history" not in st.session_state:
    st.session_state.history = []

if "awareness_score" not in st.session_state:
    st.session_state.awareness_score = 50

if "quiz_done" not in st.session_state:
    st.session_state.quiz_done = 0

# -----------------------------
# Helper functions
# -----------------------------
def contains_url(text: str) -> bool:
    return bool(re.search(r"(https?://[^\s]+|www\.[^\s]+)", text.lower()))

def extract_urls(text: str):
    return re.findall(r"(https?://[^\s]+|www\.[^\s]+)", text.lower())

def is_safe_url_pattern(url: str) -> bool:
    parsed = urlparse(url if url.startswith("http") else f"http://{url}")
    domain = parsed.netloc.lower()
    trusted = [
        "google.com", "github.com", "wikipedia.org", "microsoft.com",
        "apple.com", "openai.com", "gtu.ac.in"
    ]
    return any(domain.endswith(t) for t in trusted)

def suspicious_domain_score(text: str):
    urls = extract_urls(text)
    score = 0
    reasons = []
    suspicious_tlds = [".ru", ".tk", ".xyz", ".top", ".click", ".zip"]
    suspicious_words = ["secure-login", "verify-account", "free-gift", "update-bank", "account-reset"]

    for url in urls:
        parsed = urlparse(url if url.startswith("http") else f"http://{url}")
        domain = parsed.netloc.lower()

        if any(domain.endswith(tld) for tld in suspicious_tlds):
            score += 2
            reasons.append(f"Suspicious domain extension detected: {domain}")

        if any(word in domain for word in suspicious_words):
            score += 2
            reasons.append(f"Suspicious keyword found in domain: {domain}")

        if domain.count("-") >= 2:
            score += 1
            reasons.append(f"Domain uses multiple hyphens: {domain}")

        if is_safe_url_pattern(url):
            score -= 2
            reasons.append(f"Trusted domain pattern detected: {domain}")

    return score, reasons

def analyze_content(user_text: str):
    text = user_text.strip()
    low = text.lower()

    if not text:
        return {
            "threat_type": "Safe",
            "severity": "Low",
            "score": 0,
            "explanation": "No content was provided for analysis.",
            "recommendation": "Paste an email, URL, or message to begin analysis.",
            "reasons": ["No input content."]
        }

    score = 0
    reasons = []

    urgent_terms = [
        "urgent", "immediately", "act now", "final warning", "suspended",
        "account blocked", "verify now", "limited time", "avoid closure"
    ]
    sensitive_terms = [
        "password", "otp", "bank account", "credit card", "cvv",
        "login", "verify your account", "confirm identity", "reset password"
    ]
    malware_terms = [
        ".exe", ".apk", ".zip", ".rar", "download attachment",
        "enable macros", "install now", "security patch", "trojan", "payload"
    ]
    social_eng_terms = [
        "do not tell anyone", "confidential", "gift cards",
        "wire transfer", "i am your manager", "secret request",
        "bypass policy", "urgent approval needed"
    ]

    if contains_url(low):
        score += 1
        reasons.append("Contains URL or website link.")

    for term in urgent_terms:
        if term in low:
            score += 2
            reasons.append(f"Urgency/fear phrase detected: '{term}'")

    for term in sensitive_terms:
        if term in low:
            score += 3
            reasons.append(f"Sensitive information request detected: '{term}'")

    malware_hits = 0
    for term in malware_terms:
        if term in low:
            malware_hits += 1
            score += 3
            reasons.append(f"Malware/download indicator detected: '{term}'")

    social_hits = 0
    for term in social_eng_terms:
        if term in low:
            social_hits += 1
            score += 3
            reasons.append(f"Social engineering indicator detected: '{term}'")

    domain_score, domain_reasons = suspicious_domain_score(low)
    score += domain_score
    reasons.extend(domain_reasons)

    if "dear customer" in low or "dear user" in low:
        score += 1
        reasons.append("Generic greeting detected.")

    if "click here" in low:
        score += 2
        reasons.append("Direct click prompt detected.")

    if is_safe_url_only_case(low):
        return {
            "threat_type": "Safe",
            "severity": "Low",
            "score": 1,
            "explanation": "This appears to be a safe URL because it matches a trusted domain pattern and does not request credentials or use threatening language.",
            "recommendation": "Proceed normally, but always verify links before opening them.",
            "reasons": ["Trusted domain recognized.", "No major phishing, malware, or social engineering indicators found."]
        }

    if malware_hits > 0 and score >= 5:
        threat_type = "Malware"
    elif social_hits > 0 and score >= 5:
        threat_type = "Social Engineering"
    elif score >= 5 and any(t in low for t in sensitive_terms + urgent_terms):
        threat_type = "Phishing"
    elif score >= 4:
        threat_type = "Suspicious"
    else:
        threat_type = "Safe"

    if score >= 8:
        severity = "High"
    elif score >= 4:
        severity = "Medium"
    else:
        severity = "Low"

    explanation_map = {
        "Phishing": "This content shows phishing-style behavior. It tries to create urgency, push the user toward a link, or ask for credentials or identity data.",
        "Malware": "This content contains indicators associated with malicious downloads or unsafe attachments that could install harmful software.",
        "Social Engineering": "This message appears to manipulate trust, authority, or secrecy to make the user ignore normal security processes.",
        "Suspicious": "This content is risky and contains multiple warning signs, even if it is not strongly classifiable as one single threat type.",
        "Safe": "No strong threat indicators were detected. The content appears relatively safe based on the current analysis."
    }

    recommendation_map = {
        "Phishing": "Do not click the link. Do not enter any password or OTP. Verify the sender or website using an official channel.",
        "Malware": "Do not download or execute the file. Scan it with security tools or isolate it for further inspection.",
        "Social Engineering": "Verify the request independently and never bypass policy because of urgency or authority pressure.",
        "Suspicious": "Proceed with caution. Check the sender, inspect links, and avoid sharing personal information.",
        "Safe": "No immediate action needed. Continue following standard cyber hygiene practices."
    }

    return {
        "threat_type": threat_type,
        "severity": severity,
        "score": max(score, 0),
        "explanation": explanation_map[threat_type],
        "recommendation": recommendation_map[threat_type],
        "reasons": reasons if reasons else ["No major threat indicators found."]
    }

def is_safe_url_only_case(text: str) -> bool:
    urls = extract_urls(text)
    if len(urls) == 1 and len(text.split()) <= 8:
        return is_safe_url_pattern(urls[0])
    return False

def threat_badge(threat_type: str):
    mapping = {
        "Safe": '<span class="pill-safe">Safe</span>',
        "Phishing": '<span class="pill-phish">Phishing</span>',
        "Malware": '<span class="pill-mal">Malware</span>',
        "Social Engineering": '<span class="pill-se">Social Engineering</span>',
        "Suspicious": '<span class="pill-susp">Suspicious</span>'
    }
    return mapping.get(threat_type, '<span class="pill-susp">Unknown</span>')

def severity_badge(severity: str):
    mapping = {
        "Low": '<span class="sev-low">Low Severity</span>',
        "Medium": '<span class="sev-medium">Medium Severity</span>',
        "High": '<span class="sev-high">High Severity</span>'
    }
    return mapping[severity]

def update_awareness_score(result):
    current = st.session_state.awareness_score
    if result["threat_type"] == "Safe":
        current += 3
    elif result["severity"] == "High":
        current += 8
    elif result["severity"] == "Medium":
        current += 6
    else:
        current += 4
    st.session_state.awareness_score = min(current, 100)

def add_history(user_text, result):
    st.session_state.history.append({
        "Timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "Input Preview": user_text[:80] + ("..." if len(user_text) > 80 else ""),
        "Threat Type": result["threat_type"],
        "Severity": result["severity"],
        "Score": result["score"],
        "Awareness Score": st.session_state.awareness_score
    })

def generate_pdf_report(result, user_text):
    buffer = BytesIO()
    p = canvas.Canvas(buffer, pagesize=A4)
    width, height = A4

    p.setFont("Helvetica-Bold", 18)
    p.drawString(50, height - 50, "CyberShield AI - Threat Awareness Report")

    p.setFont("Helvetica", 11)
    y = height - 90
    lines = [
        f"Generated On: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        f"Threat Type: {result['threat_type']}",
        f"Severity: {result['severity']}",
        f"Detection Score: {result['score']}/10",
        f"Awareness Score: {st.session_state.awareness_score}/100",
        "",
        "Input Content:",
        user_text[:500],
        "",
        "Explanation:",
        result["explanation"],
        "",
        "Recommendation:",
        result["recommendation"],
        "",
        "Reasons:"
    ]

    for line in lines:
        if y < 70:
            p.showPage()
            y = height - 50
            p.setFont("Helvetica", 11)
        p.drawString(50, y, str(line)[:110])
        y -= 18

    for r in result["reasons"]:
        if y < 70:
            p.showPage()
            y = height - 50
            p.setFont("Helvetica", 11)
        p.drawString(70, y, f"- {r}"[:105])
        y -= 18

    p.save()
    buffer.seek(0)
    return buffer

# -----------------------------
# Sidebar
# -----------------------------
with st.sidebar:
    st.markdown("## 🛡️ CyberShield AI")
    st.caption("AI-Based Cybersecurity Awareness Solution")
    page = st.radio(
        "Navigate",
        ["Threat Analyzer", "Dashboard", "Training Module", "About"]
    )
    st.markdown("---")
    st.markdown("### Awareness Score")
    st.progress(st.session_state.awareness_score / 100)
    st.write(f"**{st.session_state.awareness_score}/100**")
    st.markdown("---")
    st.markdown("### Quick Safety Tips")
    st.markdown("""
- Never share password or OTP  
- Check suspicious links carefully  
- Avoid unknown downloads  
- Verify urgent requests independently  
- Do not bypass security policy
""")

# -----------------------------
# Header
# -----------------------------
st.markdown("""
<div class="hero">
    <div style="font-size:34px;font-weight:800;">CyberShield AI</div>
    <div style="font-size:17px;margin-top:8px;color:#dbeafe;">
        Real-time cybersecurity awareness platform for phishing, malware,
        suspicious URLs, and social engineering detection.
    </div>
    <div style="margin-top:14px;color:#bfdbfe;font-size:14px;">
        Explainable classification • Severity scoring • Awareness tracking • Interactive training
    </div>
</div>
""", unsafe_allow_html=True)

st.write("")

# -----------------------------
# Page: Analyzer
# -----------------------------
if page == "Threat Analyzer":
    c1, c2, c3 = st.columns(3)
    with c1:
        st.markdown('<div class="metric-card"><div class="metric-number">Real-Time</div><div class="metric-label">Threat Detection</div></div>', unsafe_allow_html=True)
    with c2:
        st.markdown('<div class="metric-card"><div class="metric-number">Explainable</div><div class="metric-label">Plain-English Reasoning</div></div>', unsafe_allow_html=True)
    with c3:
        st.markdown('<div class="metric-card"><div class="metric-number">Interactive</div><div class="metric-label">Awareness Training</div></div>', unsafe_allow_html=True)

    st.write("")
    st.subheader("Threat Analyzer")

    sample = st.selectbox(
        "Use a sample",
        [
            "Choose sample...",
            "Phishing Email",
            "Safe URL",
            "Malware Message",
            "Social Engineering Message"
        ]
    )

    default_text = ""
    if sample == "Phishing Email":
        default_text = """Dear Customer,
Your account has been suspended. Verify your account immediately by clicking here:
http://secure-login-update-bank.xyz
Enter your password and OTP to avoid permanent closure."""
    elif sample == "Safe URL":
        default_text = "https://github.com"
    elif sample == "Malware Message":
        default_text = """Important system update available.
Download security_patch.exe immediately and enable macros after opening."""
    elif sample == "Social Engineering Message":
        default_text = """Hi, I am your manager. This is confidential.
Buy 10 gift cards and send the codes right now. Do not tell anyone."""

    user_input = st.text_area(
        "Paste suspicious email, URL, or message",
        value=default_text,
        height=220
    )

    analyze = st.button("Analyze Threat", use_container_width=True)

    if analyze:
        result = analyze_content(user_input)
        update_awareness_score(result)
        add_history(user_input, result)

        st.write("")
        left, right = st.columns([1.2, 1])

        with left:
            st.markdown("### Detection Result")
            st.markdown(threat_badge(result["threat_type"]), unsafe_allow_html=True)
            st.markdown(severity_badge(result["severity"]), unsafe_allow_html=True)

            st.write("")
            st.markdown("**Threat Confidence Score**")
            st.progress(min(result["score"] / 10, 1.0))
            st.caption(f"Score: {result['score']} / 10")

            st.markdown("**Plain-English Explanation**")
            st.write(result["explanation"])

            st.markdown("**Recommended Action**")
            st.write(result["recommendation"])

        with right:
            st.markdown("### Flag Indicators")
            for reason in result["reasons"]:
                st.markdown(f"- {reason}")

            st.write("")
            st.info(f"Updated Awareness Score: {st.session_state.awareness_score}/100")

        st.write("")
        pdf_buffer = generate_pdf_report(result, user_input)
        st.download_button(
            "Download PDF Report",
            data=pdf_buffer,
            file_name="cybershield_awareness_report.pdf",
            mime="application/pdf"
        )

# -----------------------------
# Page: Dashboard
# -----------------------------
elif page == "Dashboard":
    st.subheader("Threat History Dashboard")

    if not st.session_state.history:
        st.info("No analysis history yet. Run the analyzer first.")
    else:
        df = pd.DataFrame(st.session_state.history)

        m1, m2, m3, m4 = st.columns(4)
        with m1:
            st.markdown(f'<div class="metric-card"><div class="metric-number">{len(df)}</div><div class="metric-label">Total Analyses</div></div>', unsafe_allow_html=True)
        with m2:
            st.markdown(f'<div class="metric-card"><div class="metric-number">{(df["Severity"]=="High").sum()}</div><div class="metric-label">High Severity</div></div>', unsafe_allow_html=True)
        with m3:
            st.markdown(f'<div class="metric-card"><div class="metric-number">{df["Threat Type"].nunique()}</div><div class="metric-label">Threat Types</div></div>', unsafe_allow_html=True)
        with m4:
            st.markdown(f'<div class="metric-card"><div class="metric-number">{st.session_state.awareness_score}</div><div class="metric-label">Awareness Score</div></div>', unsafe_allow_html=True)

        st.write("")
        col1, col2 = st.columns(2)

        with col1:
            type_counts = df["Threat Type"].value_counts().reset_index()
            type_counts.columns = ["Threat Type", "Count"]
            fig1 = px.pie(type_counts, names="Threat Type", values="Count", title="Category Breakdown")
            st.plotly_chart(fig1, use_container_width=True)

        with col2:
            sev_counts = df["Severity"].value_counts().reset_index()
            sev_counts.columns = ["Severity", "Count"]
            fig2 = px.bar(sev_counts, x="Severity", y="Count", title="Severity Distribution")
            st.plotly_chart(fig2, use_container_width=True)

        st.write("")
        trend_df = df.copy()
        trend_df["Step"] = range(1, len(trend_df) + 1)
        fig3 = px.line(
            trend_df,
            x="Step",
            y="Awareness Score",
            markers=True,
            title="Awareness Progress Trend"
        )
        st.plotly_chart(fig3, use_container_width=True)

        st.write("")
        st.dataframe(df, use_container_width=True)

# -----------------------------
# Page: Training Module
# -----------------------------
elif page == "Training Module":
    st.subheader("Simulated Phishing Scenario")

    st.markdown("""
**Scenario:**  
You receive an email saying your college account will be disabled today unless you click a link
and verify your password immediately.
""")

    answer = st.radio(
        "What should you do first?",
        [
            "Click the link immediately",
            "Reply with password",
            "Verify through the official IT/admin channel",
            "Forward it to random friends"
        ]
    )

    if st.button("Submit Answer"):
        if answer == "Verify through the official IT/admin channel":
            st.success("Correct. You identified the phishing red flag and chose an official verification path.")
            st.session_state.awareness_score = min(st.session_state.awareness_score + 5, 100)
            st.session_state.quiz_done += 1
        else:
            st.error("Incorrect. This is risky behavior. Urgency + password request is a phishing red flag.")

    st.write("")
    st.markdown("### Red Flags")
    st.markdown("""
- Urgent account closure threat  
- Password request  
- Suspicious verification link  
- Pressure to act immediately  
""")
    st.info(f"Training modules completed: {st.session_state.quiz_done}")

# -----------------------------
# Page: About
# -----------------------------
else:
    st.subheader("About the Solution")
    st.markdown("""
This solution is designed to match a cybersecurity awareness workflow:

1. Analyze user-submitted emails, URLs, or messages  
2. Classify the content into phishing, malware, social engineering, suspicious, or safe  
3. Show severity level and plain-English explanation  
4. Recommend what the user should do next  
5. Track awareness score across sessions  
6. Provide an interactive training scenario  
7. Maintain a threat history dashboard with charts  
8. Export a readable PDF report
""")

    st.markdown("### Recommended Judge Demo Flow")
    st.markdown("""
1. Run **Phishing Email** sample  
2. Run **Safe URL** sample  
3. Show awareness score increase  
4. Show Dashboard with category breakdown and progress trend  
5. Show Training Module end-to-end  
6. Export the PDF report
""")

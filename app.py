import streamlit as st
import pandas as pd
import requests
import random
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer
from reportlab.lib.styles import getSampleStyleSheet

st.set_page_config(page_title="Cyber AI System", layout="wide")

# ---------- UI STYLE ----------
st.markdown("""
<style>
.stButton button {
    width: 100%;
    border-radius: 10px;
    height: 3em;
}
</style>
""", unsafe_allow_html=True)

st.markdown("<h1 style='text-align:center;'>🛡️ Cyber AI System</h1>", unsafe_allow_html=True)

# ---------- SESSION ----------
if "score" not in st.session_state:
    st.session_state.score = 0
if "history" not in st.session_state:
    st.session_state.history = []

# ---------- AI ----------
def ask_ai(prompt):
    try:
        API_KEY = st.secrets["OPENROUTER_API_KEY"]
        res = requests.post(
            "https://openrouter.ai/api/v1/chat/completions",
            headers={
                "Authorization": f"Bearer {API_KEY}",
                "Content-Type": "application/json"
            },
            json={
                "model": "mistralai/mistral-7b-instruct",
                "messages": [{"role": "user", "content": prompt}]
            }
        )
        return res.json()["choices"][0]["message"]["content"]
    except:
        return "⚠️ AI Error"

# ---------- DETECTION ----------
def detect(text, t):
    text = text.lower()

    if t == "Email" and ("bank" in text or "verify" in text):
        return "Phishing Email", "High"
    if t == "URL":
        if "https://" in text:
            return "Safe URL", "Low"
        else:
            return "Suspicious URL", "Medium"
    if t == "Document" and ("exe" in text or "install" in text):
        return "Malware Document", "High"
    if any(x in text for x in ["otp","password"]):
        return "Phishing Message", "High"
    if "urgent" in text:
        return "Social Engineering", "Medium"

    return "Safe", "Low"

# ---------- PDF ----------
def generate_pdf():
    doc = SimpleDocTemplate("Cyber_Report.pdf")
    styles = getSampleStyleSheet()
    content = []

    content.append(Paragraph("Cybersecurity Report", styles['Title']))
    content.append(Spacer(1,10))
    content.append(Paragraph(f"Score: {st.session_state.score}", styles['Normal']))

    for item in st.session_state.history:
        content.append(Spacer(1,10))
        content.append(Paragraph(str(item), styles['Normal']))

    doc.build(content)

# ---------- NAV ----------
page = st.sidebar.radio("Navigation", ["Detection", "Dashboard", "Training"])

# ---------- DETECTION ----------
if page == "Detection":

    st.subheader("🔍 Multi Input Detection")

    t = st.selectbox("Input Type", ["Message","Email","URL","Document"])

    if t != "Document":
        user_input = st.text_area("Enter content")
    else:
        file = st.file_uploader("Upload .txt file")
        user_input = file.read().decode("utf-8") if file else ""

    if st.button("Analyze"):

        cat, sev = detect(user_input, t)

        prompt = f"Explain why this is {cat} and give safety tips.\n{user_input}"
        ai = ask_ai(prompt)

        st.markdown("## 🔍 Result")

        if "Phishing" in cat or "Malware" in cat:
            st.error(cat)
            st.session_state.score += 1
        elif "Safe" in cat:
            st.success(cat)
        else:
            st.warning(cat)

        st.write(f"Severity: {sev}")
        st.info(ai)

        st.session_state.history.append({
            "Type": t,
            "Category": cat,
            "Severity": sev
        })

# ---------- DASHBOARD ----------
elif page == "Dashboard":

    st.subheader("📊 Dashboard")

    st.metric("Score", st.session_state.score)
    st.metric("Checks", len(st.session_state.history))

    if st.session_state.history:
        df = pd.DataFrame(st.session_state.history)
        st.dataframe(df)
        st.bar_chart(df["Category"].value_counts())

    if st.button("Export PDF"):
        generate_pdf()
        st.success("PDF Generated")

# ---------- TRAINING ----------
elif page == "Training":

    st.subheader("🎓 Training")

    qs = [
        {"q":"Win ₹10 lakh now!","a":"Phishing"},
        {"q":"https://google.com","a":"Safe"},
        {"q":"Install apk now","a":"Malware"},
        {"q":"Verify OTP","a":"Phishing"},
    ]

    if "q" not in st.session_state:
        st.session_state.q = random.choice(qs)
    if "ans" not in st.session_state:
        st.session_state.ans = False

    st.warning(st.session_state.q["q"])

    choice = st.radio("Answer", ["Safe","Phishing","Malware"])

    if st.button("Submit") and not st.session_state.ans:
        if choice == st.session_state.q["a"]:
            st.success("Correct")
            st.session_state.score += 1
        else:
            st.error("Wrong")

        st.session_state.ans = True

    if st.session_state.ans:
        if st.button("Next"):
            st.session_state.q = random.choice(qs)
            st.session_state.ans = False
            st.rerun()

# ---------- FOOTER ----------
st.markdown("---")
st.markdown("🏆 Final Hackathon Project")
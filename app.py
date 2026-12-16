"""Streamlit dashboard:  streamlit run app.py"""
import glob
import os
import re

import pandas as pd
import streamlit as st

from analyzer import DEFAULT_TRUSTED, analyze_email
from report import build_markdown

st.set_page_config(page_title="Phishing Email Investigator", page_icon="🎣", layout="wide")
st.title("🎣 Phishing Email Investigator")
st.caption("Static analysis only: links are never opened and attachments are never run.")

BASE = os.path.dirname(os.path.abspath(__file__))
sample_names = sorted(os.path.basename(p) for p in glob.glob(os.path.join(BASE, "samples", "*.eml")))

st.sidebar.header("1. Choose an email")
mode = st.sidebar.radio("Source", ["Sample email", "Upload .eml file", "Paste raw email / headers"], key="mode")
raw, name = None, ""
if mode == "Sample email" and sample_names:
    name = st.sidebar.selectbox("Sample", sample_names, key="sample")
    with open(os.path.join(BASE, "samples", name), "rb") as f:
        raw = f.read()
elif mode.startswith("Upload"):
    up = st.sidebar.file_uploader("Upload .eml", type=["eml", "txt"], key="upload")
    if up:
        raw, name = up.getvalue(), up.name
else:
    pasted = st.sidebar.text_area("Paste here", height=250, key="paste")
    if pasted.strip():
        raw, name = pasted.replace("\r\n", "\n").encode("utf-8"), "pasted_email.eml"

st.sidebar.header("2. Trusted domains")
st.sidebar.caption("Brands you want to protect. Look-alikes of these domains are flagged.")
trusted_text = st.sidebar.text_area("One per line", value="\n".join(DEFAULT_TRUSTED), key="trusted")
trusted = [d.strip().lower() for d in re.split(r"[,\n]", trusted_text) if d.strip()]

if raw is None:
    st.info("Choose a sample, upload an .eml file, or paste an email in the sidebar.")
    st.stop()

r = analyze_email(raw, trusted, name)

banner = {"Low": st.success, "Medium": st.warning, "High": st.error, "Critical": st.error}[r["level"]]
banner(f"**{r['level']} risk ({r['score']}/100)** - {r['verdict']}")
st.progress(r["score"] / 100)

tabs = st.tabs(["📋 Summary", "🔎 Header viewer", "🔐 Authentication", "🔗 Links", "📎 Attachments", "📝 Incident report"])

with tabs[0]:
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Risk score", f"{r['score']}/100")
    c2.metric("Indicators", len(r["indicators"]))
    c3.metric("Links", len(r["links"]))
    c4.metric("Attachments", len(r["attachments"]))
    st.subheader("Why this score?")
    if r["indicators"]:
        st.dataframe(pd.DataFrame(r["indicators"]).sort_values("points", ascending=False))
    else:
        st.success("No risk indicators found.")
    st.subheader("MITRE ATT&CK")
    if r["mitre"]:
        st.dataframe(pd.DataFrame(r["mitre"], columns=["ID", "Technique"]))
    else:
        st.write("Not applicable (low risk).")
    st.subheader("Recommended actions")
    for i, a in enumerate(r["actions"], 1):
        st.write(f"{i}. {a}")

with tabs[1]:
    st.subheader("Who is this from?")
    st.dataframe(pd.DataFrame([
        ["Subject", r["subject"]], ["Date", r["date"]], ["To", r["to"]],
        ["From (display name)", r["from_name"]], ["From (address)", r["from_addr"]],
        ["Reply-To", r["reply_to"] or "(none)"], ["Return-Path", r["return_path"] or "(none)"],
        ["Message-ID", r["message_id"]], ["X-Mailer", r["x_mailer"] or "(none)"],
    ], columns=["Field", "Value"]))
    st.subheader("Path the email travelled (oldest hop first)")
    if r["hops"]:
        st.dataframe(pd.DataFrame(r["hops"])[["hop", "from", "by", "ip", "internal", "time", "delay_s"]])
        st.write(f"First public sending IP: **{r['first_public_ip'] or 'not found'}**")
    else:
        st.info("No Received headers found.")
    with st.expander("All raw headers"):
        st.dataframe(pd.DataFrame(r["headers"], columns=["Header", "Value"]))

with tabs[2]:
    icons = {"pass": "✅", "fail": "❌", "softfail": "⚠️", "none": "❔", "unknown": "❔"}
    cols = st.columns(3)
    for col, proto in zip(cols, ("spf", "dkim", "dmarc")):
        res = r["auth"][proto]
        col.metric(proto.upper(), f"{icons.get(res, '❔')} {res}")
    st.caption("SPF = is the server allowed to send for this domain?  DKIM = is the message signed and unchanged?  "
               "DMARC = does the domain's policy agree?  A pass does not prove an email is safe.")

with tabs[3]:
    st.warning("Links are shown defanged (hxxp, [.]) so you cannot click them by accident.")
    if r["links"]:
        st.dataframe(pd.DataFrame([{"link": l["defanged"], "text shown": l["display_text"],
                                    "findings": "; ".join(l["reasons"]) or "no issues"} for l in r["links"]]))
    else:
        st.info("No links found.")

with tabs[4]:
    if r["attachments"]:
        st.error("Never open an attachment from an email you are investigating.")
        st.dataframe(pd.DataFrame(r["attachments"]))
    else:
        st.info("No attachments.")

with tabs[5]:
    notes = st.text_area("Your analyst notes (added to the report)", key="notes", height=120)
    md = build_markdown(r, notes)
    st.download_button("⬇️ Download report (.md)", md, file_name=os.path.splitext(r["file"])[0] + "_report.md", key="dl")
    st.markdown(md)

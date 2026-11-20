"""Analyst questions over stored intelligence."""

from __future__ import annotations

import base64

import streamlit as st

from common import APIError, api, download_button, header, show_frame

EXAMPLES = [
    "Show all threats against Starbucks in the last 30 days",
    "Show dark web mentions of Boots",
    "Show all ransomware victims in UAE",
    "Show phishing domains related to H&M",
    "Show all Alshaya brands mentioned this month",
    "Generate Sentinel watchlist for today's IOCs",
    "Show critical CVEs affecting hospitality",
    "Show threat actors targeting retail",
    "Show all leaked credentials for monitored brands",
    "What is the current risk score for Starbucks?",
    "IOCs for LockBit",
    "CVEs affecting Java",
    "which of our applications are affected by CVE-2024-21762",
    "export last 7 days as Excel",
]


def _apply_example() -> None:
    st.session_state["chat_question"] = st.session_state["chat_example"]


def render() -> None:
    header("Analyst chat", "Questions run as database searches. Rows are not invented by the language model.")
    st.selectbox("Examples", EXAMPLES, key="chat_example", on_change=_apply_example)
    if "chat_question" not in st.session_state:
        st.session_state["chat_question"] = EXAMPLES[0]
    with st.form("analyst_question"):
        question = st.text_input("Question", key="chat_question")
        submitted = st.form_submit_button("Ask", type="primary")
    if submitted and question:
        try:
            result = api("POST", "/api/v1/chat", json={"question": question})
        except APIError as exc:
            st.error(str(exc))
            return
        st.write(result["answer"])
        show_frame(result.get("records") or [])
        if result.get("excel_base64"):
            st.download_button(
                "Download Excel",
                data=base64.b64decode(result["excel_base64"]),
                file_name=result.get("filename") or "analyst_report.xlsx",
                mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            )
        if result.get("download") and st.session_state.get("role") in {"admin", "analyst", "executive"}:
            name = "intelligence_report.xlsx" if "excel" in result["download"] else "sentinel_watchlist.csv"
            download_button("Download linked file", result["download"], name)

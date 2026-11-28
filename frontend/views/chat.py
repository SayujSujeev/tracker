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
    header("Analyst chat", "Answers come from platform data. If a language-model provider is allowed, it may only call read-only tools. General knowledge is labelled as such.")
    if "messages" not in st.session_state:
        st.session_state["messages"] = []
    st.selectbox("Examples", EXAMPLES, key="chat_example", on_change=_apply_example)
    for message in st.session_state["messages"]:
        with st.chat_message(message["role"]):
            st.write(message["content"])
            if message.get("records"):
                show_frame(message["records"])
    question = st.chat_input("Ask about CVEs, news, brands, or an application")
    if st.button("Clear conversation"):
        st.session_state["messages"] = []
        st.rerun()
    pending = st.session_state.pop("chat_question", None) if not question else None
    question = question or pending
    if not question:
        return
    st.session_state["messages"].append({"role": "user", "content": question})
    try:
        result = api("POST", "/api/v1/chat", json={"question": question})
    except APIError as exc:
        st.error(str(exc))
        return
    answer = result.get("answer") or ""
    with st.chat_message("assistant"):
        st.write_stream(iter(piece + " " for piece in answer.split(" ")))
        if result.get("citations"):
            st.caption("Tools: " + ", ".join(str(item) for item in result["citations"]))
        show_frame(result.get("records") or [])
    st.session_state["messages"].append({"role": "assistant", "content": answer, "records": result.get("records") or []})
    if result.get("excel_base64"):
        st.download_button(
            "Export this answer to Excel",
            data=base64.b64decode(result["excel_base64"]),
            file_name=result.get("filename") or "analyst_report.xlsx",
            mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        )
    if result.get("download") and st.session_state.get("role") in {"admin", "analyst", "executive"}:
        name = "intelligence_report.xlsx" if "excel" in result["download"] else "sentinel_watchlist.csv"
        download_button("Download linked file", result["download"], name)

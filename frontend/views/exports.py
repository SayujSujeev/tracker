"""Review-before-enforcement exports."""

from __future__ import annotations

import streamlit as st

from common import APIError, api, header

FILES = [
    ("Sentinel watchlist CSV", "/api/v1/exports/sentinel", "sentinel_watchlist.csv"),
    ("Defender indicator CSV", "/api/v1/exports/defender", "defender_iocs.csv"),
    ("CrowdStrike indicator CSV", "/api/v1/exports/crowdstrike", "crowdstrike_iocs.csv"),
    ("WatchGuard list", "/api/v1/exports/watchguard", "watchguard_iocs.csv"),
    ("Palo Alto EDL zip", "/api/v1/exports/paloalto", "paloalto_edl.zip"),
    ("Fortinet list", "/api/v1/exports/fortinet", "fortinet_iocs.txt"),
    ("Executive PDF", "/api/v1/exports/pdf", "executive_report.pdf"),
    ("Excel report", "/api/v1/exports/excel", "intelligence_report.xlsx"),
    ("JSON package", "/api/v1/exports/json", "intelligence_package.json"),
]


def render() -> None:
    header("Exports", "Firewall and EDR files use alert or detect actions. Block only after an analyst review.")
    since = st.selectbox("Indicator window", ["all", "today"])
    include_demo = st.checkbox("Include sample indicators (ignored in production)", value=False)
    for label, path, filename in FILES:
        query = ""
        if path.rsplit("/", 1)[-1] in {"sentinel", "defender", "crowdstrike", "watchguard", "paloalto", "fortinet"}:
            query = f"?since={since}&include_demo={'true' if include_demo else 'false'}"
        if st.button(label, key=filename):
            try:
                st.session_state["export_" + filename] = api("GET", path + query, timeout=120)
            except APIError as exc:
                st.error(str(exc))
        content = st.session_state.get("export_" + filename)
        if content:
            st.download_button("Save " + filename, data=content, file_name=filename, key="save-" + filename)

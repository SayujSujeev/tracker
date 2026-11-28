"""Application inventory, matches, and tier controls."""

from __future__ import annotations

import streamlit as st

from common import APIError, api, filters, header, show_frame


def render() -> None:
    header("Applications", "Endpoint inventory matched to CVEs, news, and indicators. Versions are unverified.")
    params = filters()
    params["page_size"] = 100
    try:
        payload = api("GET", "/api/v1/applications", params=params)
        report = api("GET", "/api/v1/applications/import-report")
    except APIError as exc:
        st.error(str(exc))
        return
    if report.get("report"):
        with st.expander("Latest import report", expanded=False):
            st.json(report["report"])
    st.caption(f"{payload.get('total', 0)} applications")
    show_frame(payload.get("items") or [], params)
    role = st.session_state.get("role")
    if role in {"admin", "analyst"}:
        upload = st.file_uploader("Inventory CSV or Excel", type=["csv", "xlsx"])
        if upload is not None and st.button("Import inventory"):
            try:
                result = api("POST", "/api/v1/applications/import", files={"file": (upload.name, upload.getvalue(), "text/csv")}, timeout=300)
                st.success(f"Merged {result.get('merged')} applications.")
                st.json(result)
            except APIError as exc:
                st.error(str(exc))
        items = payload.get("items") or []
        if items:
            selected = st.selectbox("Application", [f"{item['id']}: {item['name']}" for item in items])
            application_id = int(selected.split(":", 1)[0])
            tier = st.selectbox("Tier", ["monitored", "low_priority", "ignored"])
            mute = st.checkbox("Mute as false positive")
            if st.button("Save tier"):
                try:
                    api("PATCH", f"/api/v1/applications/{application_id}", json={"tier": tier, "muted": mute})
                    st.success("Tier updated.")
                except APIError as exc:
                    st.error(str(exc))
            if st.button("Open detail"):
                st.session_state["application_detail"] = application_id
    detail_id = st.session_state.get("application_detail")
    if not detail_id:
        return
    try:
        detail = api("GET", f"/api/v1/applications/{detail_id}")
    except APIError as exc:
        st.error(str(exc))
        return
    st.subheader(detail["name"])
    st.write(f"{detail['vendor']} · {detail['tier']} · {detail['total_endpoints']} endpoints · risk {detail['risk_score']} ({detail['risk_level']})")
    st.json(detail.get("explanation") or {})
    cves, news, iocs = st.tabs(["CVEs", "News", "IOCs"])
    with cves:
        show_frame(detail.get("cves") or [], params)
    with news:
        show_frame(detail.get("articles") or [], params)
    with iocs:
        show_frame(detail.get("iocs") or [], params)

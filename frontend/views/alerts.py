"""Alert center."""

from __future__ import annotations

import streamlit as st

from common import APIError, api, header, show_frame


def render() -> None:
    header("Alerts", "New KEV matches, high CVEs, ransomware claims, lookalikes, and stale collection. Delivery uses the Teams webhook and optional SMTP.")
    try:
        payload = api("GET", "/api/v1/alerts")
    except APIError as exc:
        st.error(str(exc))
        return
    st.metric("New alerts", payload.get("new") or 0)
    show_frame(payload.get("items") or [])
    role = st.session_state.get("role")
    items = payload.get("items") or []
    if role in {"admin", "analyst"} and items:
        choice = st.selectbox("Alert", [f"{item['id']}: {item['title']}" for item in items])
        alert_id = int(choice.split(":", 1)[0])
        status = st.selectbox("Set status", ["acknowledged", "resolved", "new"])
        if st.button("Update alert"):
            try:
                api("POST", f"/api/v1/alerts/{alert_id}/status", json={"status": status})
                st.success("Updated.")
            except APIError as exc:
                st.error(str(exc))
    if role == "admin" and st.button("Send test alert"):
        try:
            st.json(api("POST", "/api/v1/alerts/send-test"))
        except APIError as exc:
            st.error(str(exc))

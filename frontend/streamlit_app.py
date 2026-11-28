"""Alshaya Threat Intelligence dashboard."""

from __future__ import annotations

import streamlit as st

from common import login_screen
from common import render_sidebar_filters
from views import admin, alerts, applications, chat, dashboard, explore, exports, jobs

st.set_page_config(page_title="Alshaya TIP", page_icon="A", layout="wide")

if "token" not in st.session_state:
    login_screen()
    st.stop()

role = st.session_state.get("role", "viewer")
pages = [
    st.Page(dashboard.render, title="Executive dashboard", url_path="dashboard", default=True),
    st.Page(applications.render, title="Applications", url_path="applications"),
    st.Page(explore.news, title="Threat news", url_path="news"),
    st.Page(explore.iocs, title="Indicators", url_path="indicators"),
    st.Page(explore.cves, title="Vulnerabilities", url_path="cves"),
    st.Page(explore.brands, title="Brands", url_path="brands"),
    st.Page(explore.darkweb, title="Dark web", url_path="darkweb"),
    st.Page(explore.phishing, title="Impersonation", url_path="phishing"),
    st.Page(explore.actors, title="Threat actors", url_path="actors"),
    st.Page(chat.render, title="Analyst chat", url_path="chat"),
    st.Page(alerts.render, title="Alerts", url_path="alerts"),
]
if role in {"admin", "analyst", "executive"}:
    pages.append(st.Page(exports.render, title="Exports", url_path="exports"))
if role in {"admin", "analyst"}:
    pages.append(st.Page(jobs.render, title="Collection jobs", url_path="jobs"))
if role == "admin":
    pages.append(st.Page(admin.render, title="Administration", url_path="admin"))

with st.sidebar:
    st.markdown("**Alshaya TIP**")
    st.caption(st.session_state.get("email", ""))
    st.caption(role)
    render_sidebar_filters()
    if st.button("Sign out"):
        for key in ("token", "role", "email"):
            st.session_state.pop(key, None)
        st.rerun()

try:
    st.navigation(pages).run()
except Exception:
    import logging
    import uuid

    log_id = uuid.uuid4().hex[:12]
    logging.getLogger("frontend").exception("Page failed %s", log_id)
    st.error(f"This page could not be displayed. Reference {log_id}. The detail is in the server log, not on this screen.")

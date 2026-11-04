"""Users, API keys, feeds, and the audit log."""

from __future__ import annotations

import streamlit as st

from common import APIError, api, header, show_frame


def render() -> None:
    header("Administration", "Keys are shown once. Store them outside the database.")
    tab_users, tab_keys, tab_feeds, tab_audit = st.tabs(["Users", "API keys", "Feeds", "Audit"])
    with tab_users:
        try:
            show_frame(api("GET", "/api/v1/auth/users")["items"])
        except APIError as exc:
            st.error(str(exc))
        with st.form("user"):
            email = st.text_input("Email")
            name = st.text_input("Name")
            password = st.text_input("Password", type="password")
            role = st.selectbox("Role", ["analyst", "viewer", "executive", "admin"])
            if st.form_submit_button("Create user"):
                try:
                    api("POST", "/api/v1/auth/users", json={"email": email, "full_name": name, "password": password, "role": role})
                    st.success("User created.")
                except APIError as exc:
                    st.error(str(exc))
    with tab_keys:
        try:
            show_frame(api("GET", "/api/v1/auth/api-keys")["items"])
        except APIError as exc:
            st.error(str(exc))
        with st.form("key"):
            key_name = st.text_input("Key name")
            key_role = st.selectbox("Key role", ["analyst", "viewer", "executive", "admin"])
            if st.form_submit_button("Create API key"):
                try:
                    created = api("POST", "/api/v1/auth/api-keys", json={"name": key_name, "role": key_role})
                    st.code(created["api_key"])
                except APIError as exc:
                    st.error(str(exc))
    with tab_feeds:
        try:
            feeds = api("GET", "/api/v1/feeds")["items"]
        except APIError as exc:
            st.error(str(exc))
            feeds = []
        show_frame(feeds)
        if feeds:
            selected = st.selectbox("Feed", [item["name"] for item in feeds])
            current = next(item for item in feeds if item["name"] == selected)
            url = st.text_input("URL", value=current["url"])
            enabled = st.checkbox("Enabled", value=current["enabled"])
            if st.button("Save feed"):
                try:
                    api("PATCH", f"/api/v1/feeds/{current['id']}", json={"url": url, "enabled": enabled})
                    st.success("Feed updated.")
                except APIError as exc:
                    st.error(str(exc))
    with tab_audit:
        try:
            show_frame(api("GET", "/api/v1/audit")["items"])
        except APIError as exc:
            st.error(str(exc))

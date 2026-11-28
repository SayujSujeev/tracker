"""Shared Streamlit API client and layout helpers."""

from __future__ import annotations

import os

import pandas as pd
import streamlit as st

API_URL = os.environ.get("TIP_API_URL", "http://127.0.0.1:8000")


class APIError(Exception):
    def __init__(self, status: int, detail: str) -> None:
        super().__init__(detail)
        self.status = status


def _detail(response) -> str:
    try:
        body = response.json()
    except Exception:
        return response.text
    detail = body.get("detail", body) if isinstance(body, dict) else body
    if isinstance(detail, list):
        parts = []
        for item in detail:
            if isinstance(item, dict):
                parts.append(str(item.get("msg", item)))
            else:
                parts.append(str(item))
        return "; ".join(parts)
    return str(detail)


def api(method: str, path: str, **kwargs):
    import httpx

    headers = kwargs.pop("headers", {})
    token = st.session_state.get("token")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    timeout = kwargs.pop("timeout", 60)
    with httpx.Client(base_url=st.session_state.get("api_url", API_URL), timeout=timeout) as client:
        response = client.request(method, path, headers=headers, **kwargs)
    if response.status_code == 401:
        st.session_state.pop("token", None)
        raise APIError(401, "Session expired. Sign in again.")
    if response.status_code >= 400:
        raise APIError(response.status_code, _detail(response))
    if "application/json" in response.headers.get("content-type", ""):
        return response.json()
    return response.content


def login_screen() -> None:
    st.markdown("## Alshaya Threat Intelligence")
    st.caption("Defensive monitoring for Alshaya brands. Sample data is labeled and is not a confirmed incident.")
    with st.form("login"):
        api_url = st.text_input("API URL", value=st.session_state.get("api_url", API_URL))
        email = st.text_input("Email")
        password = st.text_input("Password", type="password")
        submitted = st.form_submit_button("Sign in", type="primary")
    if submitted:
        st.session_state["api_url"] = api_url.rstrip("/")
        try:
            import httpx

            response = httpx.post(
                f"{st.session_state['api_url']}/api/v1/auth/login",
                json={"email": email.strip(), "password": password},
                timeout=30,
            )
            if response.status_code != 200:
                st.error(_detail(response))
                return
            body = response.json()
            st.session_state["token"] = body["access_token"]
            st.session_state["role"] = body["role"]
            st.session_state["email"] = body["email"]
            st.rerun()
        except Exception as exc:
            st.error(f"Could not reach the API. {exc}")


def header(title: str, text: str) -> None:
    st.title(title)
    st.caption(text)
    try:
        health = api("GET", "/health/collection")
    except Exception:
        return
    if health.get("as_of"):
        st.caption(f"Data as of {health['as_of']}")
    if health.get("stale"):
        st.warning(health.get("message") or "Collection is stale.")


def show_frame(records: list[dict], params: dict | None = None) -> None:
    if not records:
        named = ", ".join(f"{key}={value}" for key, value in (params or {}).items() if value not in ("", None, False) and key not in {"page", "page_size"})
        if named:
            st.info(f"No records match the active filters ({named}).")
        else:
            st.info("No records for this filter.")
        return
    frame = pd.DataFrame(records)
    st.dataframe(frame, width="stretch", hide_index=True)


def download_button(label: str, path: str, filename: str) -> None:
    try:
        content = api("GET", path, timeout=120)
    except APIError as exc:
        st.error(str(exc))
        return
    st.download_button(label, data=content, file_name=filename)


def _options() -> dict:
    if "filter_options" not in st.session_state:
        try:
            st.session_state["filter_options"] = api("GET", "/api/v1/filters/options")
        except APIError:
            st.session_state["filter_options"] = {}
    return st.session_state.get("filter_options") or {}


def _choice(label: str, options: list[str], key: str) -> str:
    values = [""] + [item for item in options if item]
    return st.selectbox(label, values, key=key)


WINDOWS = ["Last 4 hours", "Last 24 hours", "Last 7 days", "Last 30 days", "Last 90 days", "All time"]
WINDOW_VALUES = {
    "Last 4 hours": "4h",
    "Last 24 hours": "24h",
    "Last 7 days": "7d",
    "Last 30 days": "30d",
    "Last 90 days": "90d",
    "All time": "all",
}


def render_sidebar_filters() -> None:
    options = _options()
    st.markdown("**Filters**")
    if "filter_window" not in st.session_state:
        st.session_state["filter_window"] = st.query_params.get("window_label", "Last 30 days")
    window_label = st.selectbox("Time window", WINDOWS, key="filter_window")
    query = st.text_input("Search", key="filter_q")
    brand = _choice("Brand", options.get("brands") or [], "filter_brand")
    application = _choice("Application", options.get("applications") or [], "filter_application")
    country = _choice("Country", options.get("countries") or [], "filter_country")
    industry = _choice("Industry", options.get("industries") or [], "filter_industry")
    severity = _choice("Severity", options.get("severities") or [], "filter_severity")
    source = _choice("Source", options.get("sources") or [], "filter_source")
    kev_only = st.checkbox("KEV only", key="filter_kev")
    use_dates = st.checkbox("Apply date range", key="filter_dates")
    date_from = st.date_input("From", key="filter_from", disabled=not use_dates)
    date_to = st.date_input("To", key="filter_to", disabled=not use_dates)
    include_older = st.checkbox("Include older unpatched CVEs", key="filter_older")
    if st.button("Reset filters"):
        for key in list(st.session_state):
            if str(key).startswith("filter_"):
                st.session_state.pop(key, None)
        st.query_params.clear()
        st.rerun()
    if st.button("Refresh filters"):
        st.session_state.pop("filter_options", None)
        st.rerun()
    params = {"window": WINDOW_VALUES.get(window_label, "30d")}
    st.query_params["window_label"] = window_label
    if include_older:
        params["include_older"] = True
    if query:
        params["q"] = query
    if brand:
        params["brand"] = brand
    if application:
        params["application"] = application
    if country:
        params["country"] = country
    if industry:
        params["industry"] = industry
    if severity:
        params["severity"] = severity
    if source:
        params["source"] = source
    if kev_only:
        params["kev_only"] = True
    if use_dates and date_from:
        params["date_from"] = f"{date_from.isoformat()}T00:00:00"
    if use_dates and date_to:
        params["date_to"] = f"{date_to.isoformat()}T23:59:59"
    st.session_state["active_filters"] = params


def filters() -> dict:
    return dict(st.session_state.get("active_filters") or {})

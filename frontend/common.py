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


def show_frame(records: list[dict]) -> None:
    if not records:
        st.info("No records for this filter.")
        return
    frame = pd.DataFrame(records)
    st.dataframe(frame, use_container_width=True, hide_index=True)


def download_button(label: str, path: str, filename: str) -> None:
    try:
        content = api("GET", path, timeout=120)
    except APIError as exc:
        st.error(str(exc))
        return
    st.download_button(label, data=content, file_name=filename)


def filters() -> dict:
    with st.expander("Filters", expanded=False):
        brand = st.text_input("Brand")
        country = st.text_input("Country")
        industry = st.text_input("Industry")
        source = st.text_input("Source")
        date_from = st.text_input("From (YYYY-MM-DD)")
        date_to = st.text_input("To (YYYY-MM-DD)")
    params = {}
    if brand:
        params["brand"] = brand
    if country:
        params["country"] = country
    if industry:
        params["industry"] = industry
    if source:
        params["source"] = source
    if date_from:
        params["date_from"] = f"{date_from}T00:00:00Z"
    if date_to:
        params["date_to"] = f"{date_to}T23:59:59Z"
    return params

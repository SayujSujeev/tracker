"""List pages for the intelligence collections."""

from __future__ import annotations

import streamlit as st

from common import APIError, api, filters, header, show_frame


def _page(title: str, text: str, path: str, extra: dict | None = None) -> None:
    header(title, text)
    params = filters()
    params.update(extra or {})
    params["page_size"] = 100
    try:
        payload = api("GET", path, params=params)
    except APIError as exc:
        st.error(str(exc))
        return
    st.caption(f"{payload.get('total', len(payload.get('items', [])))} records")
    show_frame(payload.get("items", []), params)


def news() -> None:
    _page("Threat news", "Public reporting collected from configured feeds.", "/api/v1/articles")


def iocs() -> None:
    _page("Indicator repository", "Deduplicated indicators with first-seen and last-seen dates.", "/api/v1/iocs")


def cves() -> None:
    _page(
        "Vulnerabilities",
        "NVD and CISA KEV. Mitigation text is vendor guidance, not exploit procedure.",
        "/api/v1/cves",
        {"critical_only": "true"},
    )


def brands() -> None:
    header("Brands", "Alshaya registry plus analyst-added and discovered brands.")
    params = filters()
    params["page_size"] = 200
    try:
        payload = api("GET", "/api/v1/brands", params=params)
    except APIError as exc:
        st.error(str(exc))
        return
    show_frame(payload["items"])
    if st.session_state.get("role") in {"admin", "analyst"}:
        with st.form("brand"):
            st.subheader("Add a brand")
            name = st.text_input("Name")
            sector = st.selectbox(
                "Sector",
                ["fashion", "food", "health_beauty", "pharmacy", "hospitality", "leisure", "retail", "corporate"],
            )
            domains = st.text_input("Official domains, comma separated")
            keywords = st.text_input("Keywords, comma separated")
            if st.form_submit_button("Save brand"):
                body = {
                    "name": name,
                    "sector": sector,
                    "official_domains": [item.strip() for item in domains.split(",") if item.strip()],
                    "keywords": [item.strip() for item in keywords.split(",") if item.strip()],
                }
                try:
                    api("POST", "/api/v1/brands", json=body)
                    st.success(f"{name} is now monitored.")
                except APIError as exc:
                    st.error(str(exc))


def darkweb() -> None:
    _page(
        "Dark web",
        "Unverified public claims. Sources stay disabled until an administrator enables them. Passwords are not stored.",
        "/api/v1/darkweb",
    )


def phishing() -> None:
    _page(
        "Phishing and lookalikes",
        "Suspicious and malicious are review states. Legitimate rows are official domains.",
        "/api/v1/phishing",
    )


def actors() -> None:
    _page("Threat actors", "Publicly reported groups, with ATT&CK technique labels for tracking.", "/api/v1/actors")

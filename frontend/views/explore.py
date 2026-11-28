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
    header("Threat news", "Newest public reporting first. Each item is kept once, by GUID or canonical URL.")
    params = filters()
    params["page_size"] = 25
    if "news_seen" in st.session_state:
        params["since"] = st.session_state["news_seen"]
    try:
        payload = api("GET", "/api/v1/articles", params=params)
        feeds = api("GET", "/api/v1/feeds")["items"]
    except APIError as exc:
        st.error(str(exc))
        return
    new_count = payload.get("new_since") or 0
    if new_count:
        st.success(f"{new_count} new since last refresh")
    st.caption(f"{payload.get('total', 0)} items in this window. Data as of the latest fetch on each card.")
    if st.session_state.get("role") in {"admin", "analyst"} and st.button("Fetch news now"):
        try:
            started = api("POST", "/api/v1/jobs/news", timeout=30)
            st.info(f"News collection queued. Run {started.get('run_id')}.")
        except APIError as exc:
            st.error(str(exc))
    with st.expander("Feed health"):
        show_frame(
            [
                {"feed": item.get("name"), "status": item.get("last_status"), "new": item.get("last_new_count"), "polled": item.get("last_polled_at"), "error": item.get("last_error")}
                for item in feeds
            ]
        )
    items = payload.get("items") or []
    if not items:
        named = ", ".join(f"{key}={value}" for key, value in params.items() if key not in {"page", "page_size"})
        st.info(f"No articles in this window. Active filters: {named or 'none'}.")
    for item in items:
        published = item.get("published_at") or "unknown"
        fetched = item.get("fetched_at") or ""
        when = f"published {published}"
        if item.get("date_missing"):
            when = f"published date missing, fetched {fetched}"
        st.markdown(f"### [{item.get('title') or 'Untitled'}]({item.get('url')})")
        st.caption(f"{item.get('source') or 'Unknown source'} · {when}")
        tags = []
        tags.extend(item.get("brands") or [])
        tags.extend(item.get("countries") or [])
        if item.get("risk_level"):
            tags.append(item["risk_level"])
        if tags:
            st.write(" ".join(f"`{tag}`" for tag in tags[:8]))
        if item.get("summary"):
            st.write(item["summary"])
    st.session_state["news_seen"] = payload.get("items", [{}])[0].get("fetched_at") if items else st.session_state.get("news_seen")


def iocs() -> None:
    _page("Indicator repository", "Deduplicated indicators with first-seen and last-seen dates.", "/api/v1/iocs")


def cves() -> None:
    header("Vulnerabilities", "Newest and recently modified first. A score of N/A is not critical. KEV means the CVE is in the CISA catalogue.")
    params = filters()
    params.setdefault("window", "30d")
    params["page_size"] = 50
    published, updated = st.tabs(["Newly published", "Recently updated"])
    for tab, view in ((published, "published"), (updated, "updated")):
        with tab:
            query = dict(params)
            query["cve_view"] = view
            try:
                payload = api("GET", "/api/v1/cves", params=query)
            except APIError as exc:
                st.error(str(exc))
                continue
            st.caption(f"{payload.get('total', 0)} CVEs in {query.get('window')}. Sorted by last modified, then KEV date, then published.")
            rows = payload.get("items") or []
            if not rows:
                named = ", ".join(f"{key}={value}" for key, value in query.items() if key not in {"page", "page_size"})
                st.info(f"No CVEs in this tab. Active filters: {named}. Choose All time or Include older unpatched CVEs if an old unpatched issue still matters.")
            else:
                show_frame(rows, query)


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
    header("Dark web", "Unverified public claims. Every source ships disabled. Passwords and leak files are not collected.")
    params = filters()
    params["page_size"] = 50
    role = st.session_state.get("role")
    try:
        payload = api("GET", "/api/v1/darkweb", params=params)
        sources = api("GET", "/api/v1/sources")["items"] if role == "admin" else []
    except APIError as exc:
        st.error(str(exc))
        return
    if sources:
        st.subheader("Sources")
        show_frame(
            [
                {
                    "id": item["id"],
                    "name": item["name"],
                    "type": item["kind"],
                    "enabled": item["enabled"],
                    "last_status": item["last_status"],
                    "last_success": item.get("last_success_at"),
                    "last_error": item.get("last_error"),
                    "records": item.get("items_stored"),
                }
                for item in sources
            ]
        )
        choice = st.selectbox("Source", [f"{item['id']}: {item['name']}" for item in sources])
        source_id = int(choice.split(":", 1)[0])
        selected = next(item for item in sources if item["id"] == source_id)
        confirm = False
        if selected["kind"] == "tor":
            confirm = st.checkbox("I have read docs/DARKWEB_AND_TOR.md and accept the limits for this Tor source")
        column1, column2, column3 = st.columns(3)
        if column1.button("Enable"):
            try:
                api("PATCH", f"/api/v1/sources/{source_id}", json={"enabled": True, "confirm_tor": confirm})
                st.success("Source enabled.")
            except APIError as exc:
                st.error(str(exc))
        if column2.button("Disable"):
            try:
                api("PATCH", f"/api/v1/sources/{source_id}", json={"enabled": False})
                st.success("Source disabled.")
            except APIError as exc:
                st.error(str(exc))
        if column3.button("Test source"):
            try:
                st.json(api("POST", f"/api/v1/sources/{source_id}/test", params={"confirm_tor": confirm}))
            except APIError as exc:
                st.error(str(exc))
        if st.button("Run dark web collection now"):
            try:
                st.info(api("POST", "/api/v1/jobs/darkweb", timeout=30))
            except APIError as exc:
                st.error(str(exc))
    elif role != "admin":
        st.info("Source controls are on the administrator account. Nothing is collected until an administrator enables a clearnet source.")
    reason = payload.get("empty_reason")
    items = payload.get("items") or []
    if not items:
        st.info(reason or "No records match the active filters.")
        return
    st.caption(f"{payload.get('total', 0)} claims. Links are defanged and claims are unverified.")
    show_frame(items, params)


def phishing() -> None:
    _page(
        "Phishing and lookalikes",
        "Suspicious and malicious are review states. Legitimate rows are official domains.",
        "/api/v1/phishing",
    )


def actors() -> None:
    _page("Threat actors", "Publicly reported groups, with ATT&CK technique labels for tracking.", "/api/v1/actors")

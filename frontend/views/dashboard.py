"""Executive dashboard."""

from __future__ import annotations

import os
from datetime import timedelta

import pandas as pd
import plotly.express as px
import streamlit as st

from common import APIError, api, filters, header


def _chart(fig):
    fig.update_layout(
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font_color="#F2F4F8",
        margin=dict(l=10, r=10, t=40, b=10),
        height=320,
    )
    return fig


def _empty(params: dict, message: str) -> None:
    named = ", ".join(f"{key}={value}" for key, value in params.items() if key not in {"page", "page_size"})
    if named:
        st.info(f"{message} Active filters: {named}.")
    else:
        st.info(message)


def _draw(frame: pd.DataFrame, x: str, y: str, title: str, mode: str) -> None:
    if frame.empty:
        return
    if mode == "bar" or len(frame) < 2:
        figure = px.bar(frame, x=x, y=y, title=title)
    else:
        figure = px.line(frame, x=x, y=y, title=title, markers=True)
    st.plotly_chart(_chart(figure), width="stretch")


def render() -> None:
    header("Executive dashboard", "Brand and application risk, KEV exposure, and collection health.")
    minutes = max(1, int(os.environ.get("DASHBOARD_REFRESH_MINUTES", "5")))
    if st.button("Refresh now"):
        st.rerun()

    @st.fragment(run_every=timedelta(minutes=minutes))
    def body() -> None:
        params = filters()
        try:
            data = api("GET", "/api/v1/dashboard/summary", params=params)
        except APIError as exc:
            st.error(str(exc))
            return
        st.caption(f"Last updated {data.get('generated_at') or 'just now'}. Auto-refresh every {minutes} minutes.")
        if data.get("demo_data"):
            st.warning("Sample intelligence is loaded. It is fictional walkthrough data and is excluded from production blocklists.")
        if data.get("total_articles", 0) == 0 and params:
            _empty(params, "No reporting matches this view.")
        columns = st.columns(6)
        columns[0].metric("Articles", data["total_articles"])
        columns[1].metric("Incidents", data["total_incidents"])
        columns[2].metric("Indicators", data["total_iocs"])
        columns[3].metric("Critical CVEs", data["critical_cves"])
        columns[4].metric("KEV", data.get("kev_count", 0))
        columns[5].metric("MENA ransomware claims", data.get("ransomware_mena", 0))
        left, right = st.columns(2)
        with left:
            st.subheader("Brand risk")
            risk = pd.DataFrame(data["brand_risk"])
            if risk.empty:
                _empty(params, "No brand scores for this view.")
            else:
                figure = px.bar(risk, x="name", y="risk_score", color="risk_level", title="Score out of 100")
                st.plotly_chart(_chart(figure), width="stretch")
        with right:
            st.subheader("Risk trend")
            trend = pd.DataFrame(data.get("risk_trend") or [])
            if trend.empty:
                _empty(params, "No risk trend for this view.")
            else:
                mode = data.get("trend_mode") or "bar"
                if "kind" in trend.columns and trend["kind"].nunique() > 1:
                    figure = px.bar(trend, x="name", y="score", color="kind", title="Brand and application risk")
                    st.plotly_chart(_chart(figure), width="stretch")
                else:
                    _draw(trend, "name" if mode == "bar" else "day", "score", "Risk", mode)
        left, right = st.columns(2)
        with left:
            st.subheader("Geography")
            geo = pd.DataFrame(data["geographic"])
            if geo.empty:
                _empty(params, "No country tags in the current filter.")
            else:
                st.plotly_chart(_chart(px.bar(geo, x="country", y="count", title="Tagged reporting")), width="stretch")
        with right:
            st.subheader("Indicator trend")
            ioc_trend = pd.DataFrame(data["ioc_trend"])
            if ioc_trend.empty:
                _empty(params, "No indicator sightings for this view.")
            else:
                _draw(ioc_trend, "day", "count", "Sightings", "line" if len(ioc_trend) > 1 else "bar")
        st.subheader("New or updated critical CVEs affecting monitored applications (last 7 days)")
        app_cves = data.get("application_critical_cves") or []
        if not app_cves:
            _empty(params, "No critical application CVEs for this view.")
        else:
            st.dataframe(pd.DataFrame(app_cves), width="stretch", hide_index=True)
        left, right = st.columns(2)
        with left:
            st.subheader("Threat actors")
            actors = pd.DataFrame(data["threat_actors"])
            if actors.empty:
                _empty(params, "No threat actors for this view.")
            else:
                st.dataframe(actors, width="stretch", hide_index=True)
        with right:
            st.subheader("Lookalike domains by brand")
            lookalikes = pd.DataFrame(data.get("lookalikes_by_brand") or [])
            if lookalikes.empty:
                _empty(params, "No lookalike domains for this view.")
            else:
                st.plotly_chart(_chart(px.bar(lookalikes, x="brand", y="count", title="Lookalikes")), width="stretch")
        st.subheader("Latest articles")
        latest = data.get("latest_articles") or []
        if not latest:
            _empty(params, "No articles for this view.")
        else:
            st.dataframe(pd.DataFrame(latest)[["title", "source", "published_at", "risk_level"]], width="stretch", hide_index=True)
        st.subheader("Collection health")
        health = pd.DataFrame(data.get("collection_health") or [])
        if health.empty:
            st.info("No collection runs yet.")
        else:
            st.dataframe(health[["name", "schedule", "last_status", "last_finished", "next_run", "failure"]], width="stretch", hide_index=True)

    body()

"""Executive dashboard."""

from __future__ import annotations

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


def render() -> None:
    header("Executive dashboard", "Brand risk, regional relevance, and collection totals. Review indicators before enforcement.")
    params = filters()
    try:
        data = api("GET", "/api/v1/dashboard/summary", params=params)
    except APIError as exc:
        st.error(str(exc))
        return
    if data.get("demo_data"):
        st.warning("Sample intelligence is loaded. It is fictional walkthrough data and is excluded from production blocklists.")
    columns = st.columns(5)
    columns[0].metric("Articles", data["total_articles"])
    columns[1].metric("Incidents", data["total_incidents"])
    columns[2].metric("Indicators", data["total_iocs"])
    columns[3].metric("Critical CVEs", data["critical_cves"])
    columns[4].metric("Dark-web alerts", data["darkweb_mentions"])
    left, right = st.columns(2)
    with left:
        st.subheader("Brand risk")
        risk = pd.DataFrame(data["brand_risk"])
        if risk.empty:
            st.info("No brand scores yet.")
        else:
            figure = px.bar(risk, x="name", y="risk_score", color="risk_level", title="Score out of 100")
            st.plotly_chart(_chart(figure), use_container_width=True)
    with right:
        st.subheader("Geography")
        geo = pd.DataFrame(data["geographic"])
        if geo.empty:
            st.info("No country tags in the current filter.")
        else:
            st.plotly_chart(_chart(px.bar(geo, x="country", y="count", title="Tagged reporting")), use_container_width=True)
    left, right = st.columns(2)
    with left:
        st.subheader("Indicator trend")
        trend = pd.DataFrame(data["ioc_trend"])
        if trend.empty:
            st.info("No indicator sightings in the last 30 days.")
        else:
            st.plotly_chart(_chart(px.line(trend, x="day", y="count", title="Sightings")), use_container_width=True)
    with right:
        st.subheader("Monthly reporting")
        monthly = pd.DataFrame(data["monthly_trends"])
        if monthly.empty:
            st.info("No articles in the current filter.")
        else:
            st.plotly_chart(_chart(px.bar(monthly, x="month", y="count", title="Articles")), use_container_width=True)
    st.subheader("Threat actor activity")
    st.dataframe(pd.DataFrame(data["threat_actors"]), use_container_width=True, hide_index=True)
    st.subheader("Phishing classification")
    st.json(data["phishing"])

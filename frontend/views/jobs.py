"""Manual collection controls."""

from __future__ import annotations

import streamlit as st

from common import APIError, api, header


def render() -> None:
    header("Collection jobs", "News runs hourly on the scheduler. Use these controls for an immediate pass.")
    try:
        payload = api("GET", "/api/v1/jobs")
    except APIError as exc:
        st.error(str(exc))
        return
    for job in payload["jobs"]:
        last = job["last_run"]
        st.write(f"**{job['name']}** — {last['status'] if last else 'never run'}")
        if st.button(f"Run {job['name']}", key=job["name"]):
            with st.spinner(job["name"]):
                try:
                    result = api("POST", f"/api/v1/jobs/{job['name']}", timeout=180)
                    st.json(result)
                except APIError as exc:
                    st.error(str(exc))

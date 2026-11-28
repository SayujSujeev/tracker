"""Manual collection controls. Run now queues a job and the page polls it."""

from __future__ import annotations

import streamlit as st

from common import APIError, api, header


def render() -> None:
    header("Collection jobs", "Run now returns immediately. This page polls the run until it finishes. The scheduler catches up when it starts if the last success is older than the interval.")
    try:
        payload = api("GET", "/api/v1/jobs")
    except APIError as exc:
        st.error(str(exc))
        return
    for job in payload["jobs"]:
        last = job["last_run"]
        schedule = job.get("schedule") or ""
        nxt = job.get("next_run") or "not scheduled"
        st.write(f"**{job['name']}** — {last['status'] if last else 'never run'} · {schedule} · next {nxt}")
        if st.button(f"Run {job['name']}", key=job["name"]):
            try:
                result = api("POST", f"/api/v1/jobs/{job['name']}", timeout=30)
            except APIError as exc:
                st.error(str(exc))
                continue
            st.session_state["job_run_id"] = result.get("run_id")
            st.session_state["job_run_name"] = job["name"]
    run_id = st.session_state.get("job_run_id")
    if not run_id:
        return
    try:
        status = api("GET", f"/api/v1/jobs/runs/{run_id}")
    except APIError as exc:
        st.error(str(exc))
        return
    st.subheader(f"{st.session_state.get('job_run_name')} run {run_id}")
    st.write(f"Status: {status.get('status')}")
    if status.get("error_text"):
        st.warning(status["error_text"])
    st.json(status)
    if status.get("status") in {"queued", "running"}:
        st.caption("Waiting for the worker. The page refreshes while the run is open.")
        import time

        time.sleep(2)
        st.rerun()

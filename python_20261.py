"""HR Employee Attrition Risk Dashboard — Streamlit + Security Hardening."""
import streamlit as st
import pandas as pd

import auth
import audit
import security
from data_engine import (
    load_data, compute_risk_score, department_summary,
    tenure_attrition_trend, high_risk_employees, apply_filters,
)
import charts

st.set_page_config(page_title="HR Attrition Dashboard", page_icon="🛡️", layout="wide")

if "authenticated" not in st.session_state:
    st.session_state.authenticated = False
if "username" not in st.session_state:
    st.session_state.username = ""
if "role" not in st.session_state:
    st.session_state.role = ""


# ---------- Login page ----------
def login_page():
    auth.ensure_default_users()
    st.title("🛡️ HR Attrition Risk Dashboard")
    st.caption("Secure HR analytics — login required")

    with st.form("login_form"):
        username = st.text_input("Username")
        password = st.text_input("Password", type="password")
        submitted = st.form_submit_button("Sign in")

    if submitted:
        if audit.failed_login_count(username) >= 5:
            st.error("Account temporarily locked due to repeated failed logins.")
            return
        ok, role = auth.verify_user(username, password)
        if ok:
            st.session_state.authenticated = True
            st.session_state.username = username
            st.session_state.role = role
            audit.log_event(username, "LOGIN_SUCCESS", f"role={role}")
            st.rerun()
        else:
            audit.log_event(username, "LOGIN_FAILED", "invalid credentials")
            st.error("Invalid username or password.")

    st.info(
        "Demo accounts:\n\n"
        "- **admin / Admin@123** — full access (unmasked data, export)\n"
        "- **hrviewer / Viewer@123** — masked data only"
    )


# ---------- Dashboard ----------
def dashboard_page():
    st.title("📊 HR Employee Attrition Risk Dashboard")
    st.caption(f"Signed in as **{st.session_state.username}** ({st.session_state.role})")

    is_admin = st.session_state.role == "admin"

    if st.sidebar.button("Log out"):
        audit.log_event(st.session_state.username, "LOGOUT")
        st.session_state.authenticated = False
        st.session_state.username = ""
        st.session_state.role = ""
        st.rerun()

    # ---------- Data upload ----------
    st.sidebar.header("Data source")
    uploaded = st.sidebar.file_uploader("Upload employee CSV", type=["csv"])
    if uploaded is not None:
        try:
            df = pd.read_csv(uploaded)
            valid, errors = security.validate_upload(df)
            if not valid:
                for e in errors:
                    st.sidebar.error(e)
                st.stop()
            audit.log_event(st.session_state.username, "DATA_UPLOAD", uploaded.name)
        except Exception as exc:
            st.sidebar.error(f"Failed to parse CSV: {exc}")
            st.stop()
    else:
        df = load_data()

    df = compute_risk_score(df)

    # ---------- Sidebar filters ----------
    st.sidebar.header("Filters")
    depts = st.sidebar.multiselect(
        "Department", sorted(df["department"].unique()),
        default=sorted(df["department"].unique()),
    )
    risks = st.sidebar.multiselect(
        "Risk level", ["Low", "Medium", "High"],
        default=["Low", "Medium", "High"],
    )
    tenure_range = st.sidebar.slider("Tenure (years)", 0.0, 20.0, (0.0, 20.0))

    filtered = apply_filters(df, depts, risks, tenure_range)
    if filtered.empty:
        st.warning("No employees match the current filters.")
        return

    audit.log_event(
        st.session_state.username, "VIEW_DASHBOARD",
        f"rows={len(filtered)} depts={depts}",
    )

    # ---------- KPI cards ----------
    col1, col2, col3, col4 = st.columns(4)
    col1.metric("Employees", f"{len(filtered):,}")
    col2.metric("Attrition Rate", f"{(filtered['attrition']=='Yes').mean()*100:.1f}%")
    col3.metric("High Risk", f"{(filtered['risk_level']=='High').sum():,}")
    col4.metric("Avg Risk Score", f"{filtered['risk_score'].mean():.1f}")

    # ---------- Charts ----------
    st.divider()
    c1, c2 = st.columns(2)
    c1.plotly_chart(charts.risk_distribution(filtered), use_container_width=True)
    c2.plotly_chart(
        charts.dept_attrition_bar(department_summary(filtered)),
        use_container_width=True,
    )

    c3, c4 = st.columns(2)
    c3.plotly_chart(charts.salary_distribution(filtered), use_container_width=True)
    c4.plotly_chart(charts.satisfaction_vs_attrition(filtered), use_container_width=True)

    st.plotly_chart(
        charts.tenure_trend(tenure_attrition_trend(filtered)),
        use_container_width=True,
    )

    # ---------- High-risk table (with masking) ----------
    st.divider()
    st.subheader("🔥 High-Risk Employees (Top 20)")
    hr = high_risk_employees(filtered)
    display = hr.copy()
    if not is_admin:
        display["name"] = display["name"].apply(security.mask_name)
        display["employee_id"] = display["employee_id"].apply(security.mask_id)
        display["salary"] = display["salary"].apply(security.mask_salary)

    st.dataframe(display, use_container_width=True, hide_index=True)

    if is_admin:
        csv_bytes = filtered.to_csv(index=False).encode()
        st.download_button(
            "⬇️ Export full dataset (CSV)",
            data=csv_bytes,
            file_name="hr_attrition_full_export.csv",
            mime="text/csv",
        )
        if st.button("Record export in audit log"):
            audit.log_event(
                st.session_state.username, "DATA_EXPORT", f"rows={len(filtered)}"
            )
            st.success("Export recorded.")
    else:
        st.caption("🔒 Dataset export and unmasked PII are restricted to admin accounts.")

    # ---------- Security panel ----------
    with st.expander("🛡️ Security & Audit Panel"):
        st.markdown("#### Recent audit events")
        events = audit.recent_events(50)
        if events:
            ev_df = pd.DataFrame(
                events, columns=["timestamp", "username", "action", "detail"]
            )
            st.dataframe(ev_df, use_container_width=True, hide_index=True)
        else:
            st.write("No audit events yet.")

        st.markdown("#### Demo encryption")
        st.caption("Type text to see Fernet symmetric encryption round-trip.")
        plain = st.text_input("Text to encrypt", key="enc_input")
        if plain:
            token = security.encrypt_text(plain)
            st.code(
                f"ciphertext: {token}\n\ndecrypted: {security.decrypt_text(token)}"
            )

        st.markdown("#### Password strength checker")
        pw = st.text_input("Test a password", type="password", key="pw_check")
        if pw:
            score, label = security.password_strength(pw)
            st.progress(score / 4)
            st.write(f"Strength: **{label}** ({score}/4)")


# ---------- Router ----------
if st.session_state.authenticated:
    dashboard_page()
else:
    login_page()
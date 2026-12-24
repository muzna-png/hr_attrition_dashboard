"""
HR Employee Attrition Risk Dashboard — Single-file build
========================================================
Streamlit + Plotly dashboard with security hardening:
  - Salted password hashing (PBKDF2-HMAC-SHA256)
  - Audit logging (SQLite)
  - Role-based PII masking (admin vs viewer)
  - CSV upload validation
  - Fernet symmetric encryption demo
  - Brute-force lockout

Run locally:
    pip install streamlit pandas numpy plotly cryptography scikit-learn
    streamlit run app.py

Demo accounts (auto-created on first run):
    admin    / Admin@123   (full access)
    hrviewer / Viewer@123  (masked data)
"""

import hashlib
import hmac
import os
import re
import sqlite3
from datetime import datetime
from pathlib import Path

import numpy as np
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st
from cryptography.fernet import Fernet

# =====================================================================
# Paths (all runtime data lives in ./data, created on first run)
# =====================================================================
DATA_DIR = Path("data")
DB_PATH = DATA_DIR / "security.db"
KEY_FILE = DATA_DIR / ".fernet_key"
CSV_PATH = DATA_DIR / "employees.csv"


# =====================================================================
# Sample data generator (runs automatically if data/employees.csv missing)
# =====================================================================
def generate_sample_data(path: Path = CSV_PATH, n: int = 1200) -> None:
    rng = np.random.default_rng(42)
    departments = ["Sales", "Engineering", "HR", "Finance", "Marketing", "Support"]
    dept_probs = [0.22, 0.28, 0.08, 0.12, 0.14, 0.16]

    df = pd.DataFrame({
        "employee_id": [f"EMP{10000 + i}" for i in range(n)],
        "name": [f"Employee {i:04d}" for i in range(n)],
        "department": rng.choice(departments, n, p=dept_probs),
        "age": rng.integers(22, 60, n),
        "tenure_years": np.round(rng.uniform(0.2, 20, n), 1),
        "salary": rng.integers(35000, 180000, n),
        "job_satisfaction": rng.integers(1, 5, n),
        "overtime": rng.choice(["Yes", "No"], n, p=[0.3, 0.7]),
        "promotion_last_year": rng.choice(["Yes", "No"], n, p=[0.15, 0.85]),
        "training_hours": rng.integers(0, 80, n),
        "attrition": rng.choice(["Yes", "No"], n, p=[0.16, 0.84]),
    })

    risk = (
        (df["job_satisfaction"] <= 2).astype(int) * 0.35
        + (df["overtime"] == "Yes").astype(int) * 0.25
        + (df["tenure_years"] < 2).astype(int) * 0.20
        + (df["promotion_last_year"] == "No").astype(int) * 0.15
        + (df["salary"] < 50000).astype(int) * 0.10
    )
    df["attrition"] = np.where(rng.uniform(0, 1, n) < risk.clip(0, 1) * 0.8, "Yes", "No")

    path.parent.mkdir(exist_ok=True)
    df.to_csv(path, index=False)


def load_data(path: Path = CSV_PATH) -> pd.DataFrame:
    if not path.exists():
        generate_sample_data(path)
    return pd.read_csv(path)


# =====================================================================
# Security utilities
# =====================================================================
def _get_or_create_key() -> bytes:
    DATA_DIR.mkdir(exist_ok=True)
    if KEY_FILE.exists():
        return KEY_FILE.read_bytes()
    key = Fernet.generate_key()
    KEY_FILE.write_bytes(key)
    return key


def encrypt_text(plain: str) -> str:
    return Fernet(_get_or_create_key()).encrypt(plain.encode()).decode()


def decrypt_text(token: str) -> str:
    return Fernet(_get_or_create_key()).decrypt(token.encode()).decode()


def mask_name(name: str) -> str:
    if not name:
        return ""
    parts = str(name).split()
    return " ".join(p[0] + "***" if p else "" for p in parts)


def mask_id(emp_id: str) -> str:
    emp_id = str(emp_id)
    if len(emp_id) <= 4:
        return emp_id[0] + "***"
    return emp_id[:4] + "***" + emp_id[-1]


def mask_salary(salary) -> str:
    salary = float(salary)
    if salary < 50000:
        return "< 50k"
    if salary < 80000:
        return "50k-80k"
    if salary < 120000:
        return "80k-120k"
    return "120k+"


REQUIRED_COLUMNS = {
    "employee_id", "name", "department", "age", "tenure_years",
    "salary", "job_satisfaction", "overtime",
    "promotion_last_year", "training_hours", "attrition",
}
ALLOWED_DEPARTMENTS = {
    "Sales", "Engineering", "HR", "Finance", "Marketing", "Support",
}


def validate_upload(df: pd.DataFrame):
    errors = []
    missing = REQUIRED_COLUMNS - set(df.columns)
    if missing:
        return False, [f"Missing columns: {sorted(missing)}"]

    if df.isnull().any().any():
        errors.append("Dataset contains null values; please clean before upload.")
    if not df["age"].between(18, 70).all():
        errors.append("Age values out of range (18-70).")
    if not df["salary"].between(0, 1_000_000).all():
        errors.append("Salary values out of range.")
    bad = set(df["department"].unique()) - ALLOWED_DEPARTMENTS
    if bad:
        errors.append(f"Unknown departments: {sorted(bad)}")
    if not df["employee_id"].astype(str).str.match(r"^EMP\d+$").all():
        errors.append("employee_id must match pattern EMP<digits>.")
    return len(errors) == 0, errors


def password_strength(pw: str):
    score = 0
    if len(pw) >= 8:
        score += 1
    if re.search(r"[A-Z]", pw):
        score += 1
    if re.search(r"[0-9]", pw):
        score += 1
    if re.search(r"[^A-Za-z0-9]", pw):
        score += 1
    labels = ["Very weak", "Weak", "Fair", "Good", "Strong"]
    return score, labels[score]


# =====================================================================
# Auth (salted PBKDF2 password hashing)
# =====================================================================
def _db():
    DATA_DIR.mkdir(exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        """CREATE TABLE IF NOT EXISTS users (
            username TEXT PRIMARY KEY,
            salt TEXT NOT NULL,
            pwhash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'viewer'
        )"""
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts TEXT NOT NULL,
            username TEXT,
            action TEXT NOT NULL,
            detail TEXT
        )"""
    )
    conn.commit()
    return conn


def _hash(password: str, salt: str) -> str:
    return hashlib.pbkdf2_hmac(
        "sha256", password.encode(), bytes.fromhex(salt), 200_000
    ).hex()


def create_user(username: str, password: str, role: str = "viewer") -> bool:
    salt = os.urandom(16).hex()
    pwhash = _hash(password, salt)
    with _db() as c:
        try:
            c.execute(
                "INSERT INTO users (username, salt, pwhash, role) VALUES (?,?,?,?)",
                (username, salt, pwhash, role),
            )
            return True
        except sqlite3.IntegrityError:
            return False


def verify_user(username: str, password: str):
    with _db() as c:
        row = c.execute(
            "SELECT salt, pwhash, role FROM users WHERE username=?", (username,)
        ).fetchone()
    if not row:
        return False, ""
    salt, stored, role = row
    if hmac.compare_digest(_hash(password, salt), stored):
        return True, role
    return False, ""


def ensure_default_users():
    with _db() as c:
        count = c.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    if count == 0:
        create_user("admin", "Admin@123", role="admin")
        create_user("hrviewer", "Viewer@123", role="viewer")


# =====================================================================
# Audit log
# =====================================================================
def log_event(username: str, action: str, detail: str = ""):
    with _db() as c:
        c.execute(
            "INSERT INTO audit_log (ts, username, action, detail) VALUES (?,?,?,?)",
            (datetime.now().isoformat(timespec="seconds"), username, action, detail),
        )


def recent_events(limit: int = 50):
    with _db() as c:
        return c.execute(
            "SELECT ts, username, action, detail FROM audit_log "
            "ORDER BY id DESC LIMIT ?", (limit,),
        ).fetchall()


def failed_login_count(username: str) -> int:
    with _db() as c:
        row = c.execute(
            "SELECT COUNT(*) FROM audit_log WHERE username=? AND action='LOGIN_FAILED'",
            (username,),
        ).fetchone()
    return row[0] if row else 0


# =====================================================================
# Analytics engine
# =====================================================================
def compute_risk_score(df: pd.DataFrame) -> pd.DataFrame:
    df = df.copy()
    score = np.zeros(len(df))
    score += np.where(df["job_satisfaction"] <= 2, 25, 0)
    score += np.where(df["overtime"] == "Yes", 20, 0)
    score += np.where(df["tenure_years"] < 2, 15, 0)
    score += np.where(df["promotion_last_year"] == "No", 10, 0)
    score += np.where(df["salary"] < 50000, 10, 0)
    score += np.where(df["age"] < 28, 8, 0)
    score += np.where(df["training_hours"] < 10, 7, 0)
    score += np.where(df["age"] > 55, 5, 0)
    df["risk_score"] = np.clip(score, 0, 100).astype(int)
    df["risk_level"] = pd.cut(
        df["risk_score"], bins=[-1, 30, 60, 100],
        labels=["Low", "Medium", "High"],
    )
    return df


def department_summary(df: pd.DataFrame) -> pd.DataFrame:
    return (
        df.groupby("department")
        .agg(
            headcount=("employee_id", "count"),
            attrition_rate=("attrition", lambda s: (s == "Yes").mean() * 100),
            avg_salary=("salary", "mean"),
            avg_risk=("risk_score", "mean"),
        )
        .round(1).reset_index()
        .sort_values("attrition_rate", ascending=False)
    )


def tenure_attrition_trend(df: pd.DataFrame) -> pd.DataFrame:
    bins = [0, 2, 5, 10, 15, 30]
    labels = ["0-2y", "2-5y", "5-10y", "10-15y", "15y+"]
    df = df.copy()
    df["tenure_band"] = pd.cut(df["tenure_years"], bins=bins, labels=labels)
    return (
        df.groupby("tenure_band", observed=True)
        .agg(
            employees=("employee_id", "count"),
            attrition_rate=("attrition", lambda s: (s == "Yes").mean() * 100),
            avg_risk=("risk_score", "mean"),
        )
        .round(1).reset_index()
    )


def high_risk_employees(df: pd.DataFrame, top_n: int = 20) -> pd.DataFrame:
    return (
        df[df["risk_level"] == "High"]
        .sort_values("risk_score", ascending=False)
        .head(top_n)
        [["employee_id", "name", "department", "tenure_years",
          "salary", "job_satisfaction", "overtime", "risk_score"]]
        .reset_index(drop=True)
    )


def apply_filters(df, departments, risk_levels, tenure_range):
    out = df[df["department"].isin(departments)]
    out = out[out["risk_level"].astype(str).isin(risk_levels)]
    out = out[out["tenure_years"].between(*tenure_range)]
    return out


# =====================================================================
# Charts
# =====================================================================
COLOR_RISK = {"Low": "#2ecc71", "Medium": "#f39c12", "High": "#e74c3c"}


def chart_risk_distribution(df):
    fig = px.pie(
        df, names="risk_level", hole=0.45,
        color="risk_level", color_discrete_map=COLOR_RISK,
        title="Attrition Risk Distribution",
    )
    fig.update_traces(textposition="inside", textinfo="percent+label")
    fig.update_layout(height=380)
    return fig


def chart_dept_attrition(summary):
    fig = px.bar(
        summary, x="department", y="attrition_rate",
        color="attrition_rate", color_continuous_scale="Reds",
        title="Attrition Rate by Department (%)", text="attrition_rate",
    )
    fig.update_traces(texttemplate="%{text}%", textposition="outside")
    fig.update_layout(height=380, coloraxis_showscale=False)
    return fig


def chart_salary_distribution(df):
    fig = px.histogram(
        df, x="salary", nbins=40, color="risk_level",
        color_discrete_map=COLOR_RISK,
        title="Salary Distribution by Risk Level",
    )
    fig.update_layout(height=380, bargap=0.05)
    return fig


def chart_tenure_trend(trend_df):
    fig = go.Figure()
    fig.add_trace(go.Scatter(
        x=trend_df["tenure_band"], y=trend_df["attrition_rate"],
        mode="lines+markers", name="Attrition %",
        line=dict(color="#e74c3c", width=3),
    ))
    fig.add_trace(go.Bar(
        x=trend_df["tenure_band"], y=trend_df["avg_risk"],
        name="Avg Risk Score", yaxis="y2",
        marker_color="rgba(52,152,219,0.4)",
    ))
    fig.update_layout(
        title="Tenure vs Attrition & Risk", height=380,
        yaxis=dict(title="Attrition %"),
        yaxis2=dict(title="Avg Risk", overlaying="y", side="right"),
        legend=dict(orientation="h", y=1.1),
    )
    return fig


def chart_satisfaction_vs_attrition(df):
    grp = df.groupby(["job_satisfaction", "attrition"]).size().reset_index(name="count")
    fig = px.bar(
        grp, x="job_satisfaction", y="count", color="attrition",
        barmode="group",
        color_discrete_map={"Yes": "#e74c3c", "No": "#3498db"},
        title="Job Satisfaction vs Attrition",
    )
    fig.update_layout(height=380)
    return fig


# =====================================================================
# Streamlit UI
# =====================================================================
st.set_page_config(page_title="HR Attrition Dashboard", page_icon="🛡️", layout="wide")

for key, default in [("authenticated", False), ("username", ""), ("role", "")]:
    if key not in st.session_state:
        st.session_state[key] = default


def login_page():
    ensure_default_users()
    st.title("🛡️ HR Attrition Risk Dashboard")
    st.caption("Secure HR analytics — login required")

    with st.form("login_form"):
        username = st.text_input("Username")
        password = st.text_input("Password", type="password")
        submitted = st.form_submit_button("Sign in")

    if submitted:
        if failed_login_count(username) >= 5:
            st.error("Account temporarily locked due to repeated failed logins.")
            return
        ok, role = verify_user(username, password)
        if ok:
            st.session_state.authenticated = True
            st.session_state.username = username
            st.session_state.role = role
            log_event(username, "LOGIN_SUCCESS", f"role={role}")
            st.rerun()
        else:
            log_event(username, "LOGIN_FAILED", "invalid credentials")
            st.error("Invalid username or password.")

    st.info(
        "Demo accounts:\n\n"
        "- **admin / Admin@123** — full access (unmasked data, export)\n"
        "- **hrviewer / Viewer@123** — masked data only"
    )


def dashboard_page():
    st.title("📊 HR Employee Attrition Risk Dashboard")
    st.caption(f"Signed in as **{st.session_state.username}** ({st.session_state.role})")
    is_admin = st.session_state.role == "admin"

    if st.sidebar.button("Log out"):
        log_event(st.session_state.username, "LOGOUT")
        st.session_state.authenticated = False
        st.session_state.username = ""
        st.session_state.role = ""
        st.rerun()

    # Data source
    st.sidebar.header("Data source")
    uploaded = st.sidebar.file_uploader("Upload employee CSV", type=["csv"])
    if uploaded is not None:
        try:
            df = pd.read_csv(uploaded)
            valid, errors = validate_upload(df)
            if not valid:
                for e in errors:
                    st.sidebar.error(e)
                st.stop()
            log_event(st.session_state.username, "DATA_UPLOAD", uploaded.name)
        except Exception as exc:
            st.sidebar.error(f"Failed to parse CSV: {exc}")
            st.stop()
    else:
        df = load_data()

    df = compute_risk_score(df)

    # Filters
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

    log_event(
        st.session_state.username, "VIEW_DASHBOARD",
        f"rows={len(filtered)} depts={depts}",
    )

    # KPI cards
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Employees", f"{len(filtered):,}")
    c2.metric("Attrition Rate", f"{(filtered['attrition']=='Yes').mean()*100:.1f}%")
    c3.metric("High Risk", f"{(filtered['risk_level']=='High').sum():,}")
    c4.metric("Avg Risk Score", f"{filtered['risk_score'].mean():.1f}")

    st.divider()

    # Charts
    a, b = st.columns(2)
    a.plotly_chart(chart_risk_distribution(filtered), use_container_width=True)
    b.plotly_chart(chart_dept_attrition(department_summary(filtered)),
                   use_container_width=True)

    a, b = st.columns(2)
    a.plotly_chart(chart_salary_distribution(filtered), use_container_width=True)
    b.plotly_chart(chart_satisfaction_vs_attrition(filtered), use_container_width=True)

    st.plotly_chart(chart_tenure_trend(tenure_attrition_trend(filtered)),
                    use_container_width=True)

    # High-risk table (masked for non-admin)
    st.divider()
    st.subheader("🔥 High-Risk Employees (Top 20)")
    hr = high_risk_employees(filtered)
    display = hr.copy()
    if not is_admin:
        display["name"] = display["name"].apply(mask_name)
        display["employee_id"] = display["employee_id"].apply(mask_id)
        display["salary"] = display["salary"].apply(mask_salary)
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
            log_event(st.session_state.username, "DATA_EXPORT", f"rows={len(filtered)}")
            st.success("Export recorded.")
    else:
        st.caption("🔒 Dataset export and unmasked PII are restricted to admin accounts.")

    # Security panel
    with st.expander("🛡️ Security & Audit Panel"):
        st.markdown("#### Recent audit events")
        events = recent_events(50)
        if events:
            ev_df = pd.DataFrame(
                events, columns=["timestamp", "username", "action", "detail"]
            )
            st.dataframe(ev_df, use_container_width=True, hide_index=True)
        else:
            st.write("No audit events yet.")

        st.markdown("#### Demo encryption")
        plain = st.text_input("Text to encrypt", key="enc_input")
        if plain:
            token = encrypt_text(plain)
            st.code(f"ciphertext: {token}\n\ndecrypted: {decrypt_text(token)}")

        st.markdown("#### Password strength checker")
        pw = st.text_input("Test a password", type="password", key="pw_check")
        if pw:
            score, label = password_strength(pw)
            st.progress(score / 4)
            st.write(f"Strength: **{label}** ({score}/4)")


if st.session_state.authenticated:
    dashboard_page()
else:
    login_page()

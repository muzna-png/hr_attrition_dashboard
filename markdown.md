# 🛡️ HR Employee Attrition Risk Dashboard

An interactive HR analytics dashboard built with **Streamlit + Plotly**, hardened with
practical security controls (authentication, salted password hashing, audit logging,
role-based data masking, input validation, and encryption).

Built as a dual-purpose portfolio project for a **Cybersecurity degree** and an
**HR internship** — it demonstrates both business analytics and secure software design.

## ✨ Features

### HR Analytics
- Attrition-risk scoring (0–100 heuristic score, easy to swap for ML)
- Interactive Plotly charts: risk distribution, department attrition, salary bands,
  satisfaction vs attrition, tenure trend
- Sidebar filters (department, risk level, tenure range) that update all charts live
- High-risk employee table (top 20)

### Security Hardening
| Control | Implementation |
|---|---|
| Authentication | PBKDF2-HMAC-SHA256, 200k iterations, random 16-byte salt |
| Brute-force protection | Account lockout after 5 failed logins |
| Audit logging | SQLite log of logins, uploads, views, exports |
| Role-based masking | `admin` sees full PII; `viewer` sees masked name/ID/salary |
| Input validation | Uploaded CSV schema, range, and pattern checks |
| Encryption | Fernet symmetric encryption demo in the Security Panel |
| Password policy | Live strength meter |

## 🚀 Quick Start

```bash
git clone https://github.com/<your-username>/hr_attrition_dashboard.git
cd hr_attrition_dashboard

python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate

pip install -r requirements.txt
python generate_sample_data.py  # creates data/employees.csv
streamlit run app.py
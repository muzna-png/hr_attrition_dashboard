"""Security utilities: data masking, encryption, input validation."""
import re
from cryptography.fernet import Fernet
from pathlib import Path

KEY_FILE = Path("data/.fernet_key")


def _get_or_create_key() -> bytes:
    """Persist a Fernet key locally (demo only — use a secret manager in prod)."""
    Path("data").mkdir(exist_ok=True)
    if KEY_FILE.exists():
        return KEY_FILE.read_bytes()
    key = Fernet.generate_key()
    KEY_FILE.write_bytes(key)
    return key


def get_fernet() -> Fernet:
    return Fernet(_get_or_create_key())


def encrypt_text(plain: str) -> str:
    return get_fernet().encrypt(plain.encode()).decode()


def decrypt_text(token: str) -> str:
    return get_fernet().decrypt(token.encode()).decode()


def mask_name(name: str) -> str:
    """Mask a person's name: 'Zhang San' -> 'Z*** S***'."""
    if not name:
        return ""
    parts = str(name).split()
    return " ".join(p[0] + "***" if p else "" for p in parts)


def mask_id(emp_id: str) -> str:
    """Mask an employee ID: 'EMP10042' -> 'EMP1***2'."""
    emp_id = str(emp_id)
    if len(emp_id) <= 4:
        return emp_id[0] + "***"
    return emp_id[:4] + "***" + emp_id[-1]


def mask_salary(salary) -> str:
    """Return a salary band instead of the exact figure."""
    salary = float(salary)
    if salary < 50000:
        return "< 50k"
    if salary < 80000:
        return "50k-80k"
    if salary < 120000:
        return "80k-120k"
    return "120k+"


# --- Input validation for uploaded CSVs -------------------------------

REQUIRED_COLUMNS = {
    "employee_id", "name", "department", "age", "tenure_years",
    "salary", "job_satisfaction", "overtime",
    "promotion_last_year", "training_hours", "attrition",
}

ALLOWED_DEPARTMENTS = {
    "Sales", "Engineering", "HR", "Finance", "Marketing", "Support",
}


def validate_upload(df) -> tuple:
    """Return (is_valid, list_of_errors)."""
    errors = []
    missing = REQUIRED_COLUMNS - set(df.columns)
    if missing:
        errors.append(f"Missing columns: {sorted(missing)}")
        return False, errors

    if df.isnull().any().any():
        errors.append("Dataset contains null values; please clean before upload.")

    if not df["age"].between(18, 70).all():
        errors.append("Age values out of range (18-70).")

    if not df["salary"].between(0, 1_000_000).all():
        errors.append("Salary values out of range.")

    bad_depts = set(df["department"].unique()) - ALLOWED_DEPARTMENTS
    if bad_depts:
        errors.append(f"Unknown departments: {sorted(bad_depts)}")

    if not df["employee_id"].astype(str).str.match(r"^EMP\d+$").all():
        errors.append("employee_id must match pattern EMP<digits>.")

    return len(errors) == 0, errors


def password_strength(pw: str) -> tuple:
    """Simple strength meter: returns (score 0-4, label)."""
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
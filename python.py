"""Generate synthetic employee data for the HR dashboard.

Run once before launching the app:
    python generate_sample_data.py
"""
import numpy as np
import pandas as pd
from pathlib import Path

rng = np.random.default_rng(42)
N = 1200

departments = ["Sales", "Engineering", "HR", "Finance", "Marketing", "Support"]
dept_probs = [0.22, 0.28, 0.08, 0.12, 0.14, 0.16]

df = pd.DataFrame({
    "employee_id": [f"EMP{10000 + i}" for i in range(N)],
    "name": [f"Employee {i:04d}" for i in range(N)],
    "department": rng.choice(departments, N, p=dept_probs),
    "age": rng.integers(22, 60, N),
    "tenure_years": np.round(rng.uniform(0.2, 20, N), 1),
    "salary": rng.integers(35000, 180000, N),
    "job_satisfaction": rng.integers(1, 5, N),
    "overtime": rng.choice(["Yes", "No"], N, p=[0.3, 0.7]),
    "promotion_last_year": rng.choice(["Yes", "No"], N, p=[0.15, 0.85]),
    "training_hours": rng.integers(0, 80, N),
    "attrition": rng.choice(["Yes", "No"], N, p=[0.16, 0.84]),
})

risk = (
    (df["job_satisfaction"] <= 2).astype(int) * 0.35
    + (df["overtime"] == "Yes").astype(int) * 0.25
    + (df["tenure_years"] < 2).astype(int) * 0.20
    + (df["promotion_last_year"] == "No").astype(int) * 0.15
    + (df["salary"] < 50000).astype(int) * 0.10
)
df["attrition"] = np.where(rng.uniform(0, 1, N) < risk.clip(0, 1) * 0.8, "Yes", "No")

Path("data").mkdir(exist_ok=True)
df.to_csv("data/employees.csv", index=False)
print(f"Wrote data/employees.csv with {len(df)} rows")
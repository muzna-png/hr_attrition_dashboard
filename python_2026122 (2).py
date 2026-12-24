"""Core HR analytics engine: risk scoring + aggregations."""
import numpy as np
import pandas as pd


def load_data(path: str = "data/employees.csv") -> pd.DataFrame:
    return pd.read_csv(path)


def compute_risk_score(df: pd.DataFrame) -> pd.DataFrame:
    """Heuristic attrition-risk score (0-100)."""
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
        df["risk_score"],
        bins=[-1, 30, 60, 100],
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
        .round(1)
        .reset_index()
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
        .round(1)
        .reset_index()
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
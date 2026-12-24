"""Interactive Plotly chart builders."""
import plotly.express as px
import plotly.graph_objects as go

COLOR_RISK = {"Low": "#2ecc71", "Medium": "#f39c12", "High": "#e74c3c"}


def risk_distribution(df):
    fig = px.pie(
        df, names="risk_level", hole=0.45,
        color="risk_level", color_discrete_map=COLOR_RISK,
        title="Attrition Risk Distribution",
    )
    fig.update_traces(textposition="inside", textinfo="percent+label")
    fig.update_layout(height=380)
    return fig


def dept_attrition_bar(summary):
    fig = px.bar(
        summary, x="department", y="attrition_rate",
        color="attrition_rate", color_continuous_scale="Reds",
        title="Attrition Rate by Department (%)",
        text="attrition_rate",
    )
    fig.update_traces(texttemplate="%{text}%", textposition="outside")
    fig.update_layout(height=380, coloraxis_showscale=False)
    return fig


def salary_distribution(df):
    fig = px.histogram(
        df, x="salary", nbins=40, color="risk_level",
        color_discrete_map=COLOR_RISK,
        title="Salary Distribution by Risk Level",
    )
    fig.update_layout(height=380, bargap=0.05)
    return fig


def tenure_trend(trend_df):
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
        title="Tenure vs Attrition & Risk",
        height=380,
        yaxis=dict(title="Attrition %"),
        yaxis2=dict(title="Avg Risk", overlaying="y", side="right"),
        legend=dict(orientation="h", y=1.1),
    )
    return fig


def satisfaction_vs_attrition(df):
    grp = df.groupby(["job_satisfaction", "attrition"]).size().reset_index(name="count")
    fig = px.bar(
        grp, x="job_satisfaction", y="count", color="attrition",
        barmode="group", color_discrete_map={"Yes": "#e74c3c", "No": "#3498db"},
        title="Job Satisfaction vs Attrition",
    )
    fig.update_layout(height=380)
    return fig
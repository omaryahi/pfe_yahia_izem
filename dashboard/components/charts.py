"""
charts.py — Reusable Plotly chart factory functions (dark SOC theme)
"""

import plotly.graph_objects as go
import plotly.express as px
import pandas as pd
import numpy as np
from config import COLORS, SEVERITY_COLORS, PROTOCOL_COLORS

# ─── Base Layout ─────────────────────────────────────────────────────────────

BASE_LAYOUT = dict(
    paper_bgcolor="rgba(0,0,0,0)",
    plot_bgcolor="rgba(0,0,0,0)",
    font=dict(color=COLORS["text_primary"], family="Inter, sans-serif", size=12),
    margin=dict(l=20, r=20, t=40, b=20),
    legend=dict(
        bgcolor="rgba(13,27,46,0.8)",
        bordercolor=COLORS["border"],
        borderwidth=1,
    ),
)

GRID_STYLE = dict(
    gridcolor=COLORS["border"],
    gridwidth=0.5,
    showgrid=True,
    zeroline=False,
    linecolor=COLORS["border"],
)


def _apply_base(fig, title="", height=350):
    layout = dict(**BASE_LAYOUT, title=dict(
        text=title, font=dict(size=14, color=COLORS["accent_cyan"]),
        x=0.01,
    ), height=height)
    fig.update_layout(**layout)
    return fig


# ─── Traffic Timeline ─────────────────────────────────────────────────────────

def make_traffic_timeline(traffic_ts, height=300):
    if not traffic_ts:
        return go.Figure()
    ts_list, cnt_list = zip(*traffic_ts)
    fig = go.Figure()
    fig.add_trace(go.Scatter(
        x=list(ts_list), y=list(cnt_list),
        mode="lines", fill="tozeroy",
        line=dict(color=COLORS["accent_cyan"], width=2),
        fillcolor="rgba(0,212,255,0.1)",
        name="Packets/tick",
    ))
    fig.update_xaxes(**GRID_STYLE)
    fig.update_yaxes(**GRID_STYLE, title_text="Packets")
    return _apply_base(fig, "📡 Network Traffic Timeline", height)


# ─── Attack Timeline (multi-protocol) ─────────────────────────────────────────

def make_attack_timeline(attack_ts, height=300):
    if not attack_ts:
        return go.Figure()
    df = pd.DataFrame(attack_ts, columns=["timestamp", "protocol", "count"])
    fig = go.Figure()
    for proto in df["protocol"].unique():
        sub = df[df["protocol"] == proto]
        fig.add_trace(go.Scatter(
            x=sub["timestamp"], y=sub["count"],
            mode="lines+markers",
            name=proto,
            line=dict(color=PROTOCOL_COLORS.get(proto, "#fff"), width=2),
            marker=dict(size=4),
        ))
    fig.update_xaxes(**GRID_STYLE)
    fig.update_yaxes(**GRID_STYLE, title_text="Attacks")
    return _apply_base(fig, "⚔️ Attack Frequency by Protocol", height)


# ─── Pie Chart ────────────────────────────────────────────────────────────────

def make_pie_chart(labels, values, title="", height=320):
    colors = [PROTOCOL_COLORS.get(l, COLORS["accent_purple"]) for l in labels]
    fig = go.Figure(go.Pie(
        labels=labels, values=values,
        hole=0.55,
        marker=dict(colors=colors, line=dict(color=COLORS["bg_primary"], width=2)),
        textfont=dict(color=COLORS["text_primary"]),
        hovertemplate="%{label}: %{value} (%{percent})<extra></extra>",
    ))
    return _apply_base(fig, title, height)


# ─── Severity Bar ─────────────────────────────────────────────────────────────

def make_severity_bar(severity_counts: dict, height=280):
    labels = list(severity_counts.keys())
    values = list(severity_counts.values())
    colors = [SEVERITY_COLORS.get(l, "#888") for l in labels]
    fig = go.Figure(go.Bar(
        x=labels, y=values,
        marker_color=colors,
        text=values, textposition="outside",
        hovertemplate="%{x}: %{y}<extra></extra>",
    ))
    fig.update_xaxes(showgrid=False)
    fig.update_yaxes(**GRID_STYLE)
    return _apply_base(fig, "🎯 Attack Severity Distribution", height)


# ─── Histogram / Bar Chart ────────────────────────────────────────────────────

def make_bar_chart(x, y, title="", color=None, height=300, horizontal=False, text=None):
    if color is None:
        color = COLORS["accent_cyan"]
    if horizontal:
        fig = go.Figure(go.Bar(
            y=x, x=y, orientation="h",
            marker_color=color,
            text=text or y, textposition="outside",
        ))
        fig.update_xaxes(**GRID_STYLE)
        fig.update_yaxes(showgrid=False)
    else:
        fig = go.Figure(go.Bar(
            x=x, y=y,
            marker_color=color,
            text=text or y, textposition="outside",
        ))
        fig.update_xaxes(showgrid=False)
        fig.update_yaxes(**GRID_STYLE)
    return _apply_base(fig, title, height)


# ─── Heatmap ─────────────────────────────────────────────────────────────────

def make_heatmap(z, x, y, title="", height=350, colorscale="Blues"):
    fig = go.Figure(go.Heatmap(
        z=z, x=x, y=y,
        colorscale=colorscale,
        hovertemplate="X: %{x}<br>Y: %{y}<br>Count: %{z}<extra></extra>",
        colorbar=dict(
            bgcolor="rgba(0,0,0,0)",
            tickfont=dict(color=COLORS["text_secondary"]),
        ),
    ))
    fig.update_xaxes(showgrid=False)
    fig.update_yaxes(showgrid=False)
    return _apply_base(fig, title, height)


# ─── Gauge ────────────────────────────────────────────────────────────────────

def make_gauge(value, title="", min_val=0, max_val=100, color=None, height=250):
    if color is None:
        color = COLORS["accent_green"]
    fig = go.Figure(go.Indicator(
        mode="gauge+number",
        value=value,
        title=dict(text=title, font=dict(size=13, color=COLORS["text_secondary"])),
        number=dict(font=dict(color=COLORS["text_primary"], size=30)),
        gauge=dict(
            axis=dict(range=[min_val, max_val], tickcolor=COLORS["text_dim"]),
            bar=dict(color=color),
            bgcolor="rgba(0,0,0,0)",
            borderwidth=1,
            bordercolor=COLORS["border"],
            steps=[
                dict(range=[min_val, max_val * 0.5], color="rgba(0,255,136,0.05)"),
                dict(range=[max_val * 0.5, max_val * 0.75], color="rgba(249,115,22,0.1)"),
                dict(range=[max_val * 0.75, max_val], color="rgba(239,68,68,0.15)"),
            ],
        ),
    ))
    return _apply_base(fig, "", height)


# ─── Confusion Matrix ─────────────────────────────────────────────────────────

def make_confusion_matrix(labels, matrix, height=380):
    fig = go.Figure(go.Heatmap(
        z=matrix,
        x=[f"Pred: {l}" for l in labels],
        y=[f"True: {l}" for l in labels],
        colorscale=[[0, "rgba(0,0,0,0)"], [1, COLORS["accent_cyan"]]],
        showscale=False,
        text=matrix,
        texttemplate="%{text}",
        hovertemplate="True: %{y}<br>Pred: %{x}<br>Count: %{z}<extra></extra>",
    ))
    fig.update_xaxes(showgrid=False)
    fig.update_yaxes(showgrid=False)
    return _apply_base(fig, "🔢 Confusion Matrix", height)


# ─── Scatter (Sequence Anomaly) ───────────────────────────────────────────────

def make_scatter(df, x_col, y_col, color_col=None, title="", height=300, symbol_col=None):
    if df.empty:
        return go.Figure()
    color_map = SEVERITY_COLORS if color_col == "severity" else None
    kwargs = dict(
        data_frame=df, x=x_col, y=y_col,
        title=title, height=height,
    )
    if color_col:
        kwargs["color"] = color_col
        if color_map:
            kwargs["color_discrete_map"] = color_map
    if symbol_col:
        kwargs["symbol"] = symbol_col

    fig = px.scatter(**kwargs)
    fig.update_traces(marker=dict(size=6, opacity=0.7))
    fig.update_layout(**BASE_LAYOUT, height=height,
        title=dict(text=title, font=dict(size=14, color=COLORS["accent_cyan"]), x=0.01))
    fig.update_xaxes(**GRID_STYLE)
    fig.update_yaxes(**GRID_STYLE)
    return fig


# ─── Stacked Area ────────────────────────────────────────────────────────────

def _hex_to_rgba(hex_color: str, alpha: float = 0.3) -> str:
    if hex_color.startswith("#"):
        hex_color = hex_color.lstrip("#")
        try:
            r, g, b = int(hex_color[0:2], 16), int(hex_color[2:4], 16), int(hex_color[4:6], 16)
            return f"rgba({r},{g},{b},{alpha})"
        except ValueError:
            pass
    return hex_color


def make_stacked_area(df_pivot, title="", height=320):
    """df_pivot: index=timestamp, columns=categories, values=counts"""
    fig = go.Figure()
    proto_list = list(df_pivot.columns)
    colors = [PROTOCOL_COLORS.get(c, COLORS["accent_purple"]) for c in proto_list]
    for col, color in zip(proto_list, colors):
        fig.add_trace(go.Scatter(
            x=df_pivot.index, y=df_pivot[col],
            mode="lines", stackgroup="one",
            name=col,
            line=dict(width=0.5, color=color),
            fillcolor=_hex_to_rgba(color, 0.25),
        ))
    fig.update_xaxes(**GRID_STYLE)
    fig.update_yaxes(**GRID_STYLE)
    return _apply_base(fig, title, height)


# ─── Donut ───────────────────────────────────────────────────────────────────

def make_donut(labels, values, title="", height=300, colors=None):
    if colors is None:
        colors = [COLORS["accent_cyan"], COLORS["accent_orange"], COLORS["accent_purple"],
                  COLORS["accent_green"], COLORS["accent_red"]]
    fig = go.Figure(go.Pie(
        labels=labels, values=values, hole=0.6,
        marker=dict(colors=colors[:len(labels)],
                    line=dict(color=COLORS["bg_primary"], width=2)),
        textfont=dict(color=COLORS["text_primary"]),
    ))
    return _apply_base(fig, title, height)

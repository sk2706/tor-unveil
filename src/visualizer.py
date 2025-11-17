import plotly.graph_objects as go
import plotly.express as px
import pycountry

def draw_path(exit_ip, guards):
    """3-hop path visualization: Origin → Guard(s) → Exit"""

    fig = go.Figure()

    # Origin
    fig.add_trace(go.Scatter(
        x=[0], y=[0],
        mode="markers+text",
        text=["Unknown Origin"],
        textposition="bottom center",
        marker=dict(size=12, color="blue")
    ))

    # Guards
    xs, ys, texts = [], [], []
    for i, g in enumerate(guards):
        xs.append(1)
        ys.append(i)
        texts.append(f"{g['ip']} ({g['score']})")

    fig.add_trace(go.Scatter(
        x=xs, y=ys,
        mode="markers+text",
        text=texts,
        textposition="bottom center",
        marker=dict(size=12, color="green")
    ))

    # Exit Node
    fig.add_trace(go.Scatter(
        x=[2], y=[0],
        mode="markers+text",
        text=[exit_ip],
        textposition="bottom center",
        marker=dict(size=12, color="red")
    ))

    fig.update_layout(
        title="TOR Circuit Reconstruction (Simulated 3-hop Path)",
        xaxis=dict(visible=False),
        yaxis=dict(visible=False)
    )

    return fig


def bar_chart_scores(guard_dict):
    """Plot bar graph of final guard scores"""
    ips = list(guard_dict.keys())
    scores = list(guard_dict.values())

    fig = go.Figure(data=[
        go.Bar(x=ips, y=scores, text=scores, textposition='auto')
    ])

    fig.update_layout(
        title="Top Guard Node Confidence Scores",
        xaxis_title="Guard Node IP",
        yaxis_title="Confidence",
    )

    return fig


def world_map(guard_list):
    """Plot world map showing guard node distribution"""

    countries = []
    scores = []
    for g in guard_list:
        country_code = g.get("country", "??")
        if country_code and len(country_code) == 2:
            try:
                country = pycountry.countries.get(alpha_2=country_code)
                countries.append(country.name)
                scores.append(g["score"])
            except:
                continue

    if not countries:
        return go.Figure()

    fig = px.choropleth(
        locations=countries,
        locationmode="country names",
        color=scores,
        color_continuous_scale="Blues",
        title="Geographical Distribution of Probable Guard Nodes",
    )
    return fig

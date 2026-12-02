"""Visual layer for the dashboard: one stylesheet and a few HTML components.

Design system (from the ui-ux-pro-max skill, "Minimalism & Swiss Style", light variant for
projectors): navy ink on near-white, primary blue, amber for TriggerHunt's own results, red/green
only for verdicts, Inter + JetBrains Mono. Badges are text, never emoji (skill rule: no emoji icons).
"""

from __future__ import annotations

import html

import streamlit as st

INK, MUTED, LINE = "#0F172A", "#475569", "#E2E8F0"
BLUE, AMBER, RED, GREEN, ORANGE = "#1E40AF", "#B45309", "#B91C1C", "#15803D", "#C2410C"

CSS = f"""
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;600&display=swap');
html, body, [class*="css"], .stMarkdown, .stDataFrame, button, input, textarea, select {{
  font-family: 'Inter', system-ui, sans-serif !important;
}}
code, .mono {{ font-family: 'JetBrains Mono', ui-monospace, monospace !important; }}
#MainMenu, footer, [data-testid="stToolbar"], [data-testid="stDecoration"] {{ visibility: hidden; height: 0; }}
.block-container {{ padding-top: 3.6rem; padding-bottom: 3rem; max-width: 1400px; }}
h1 {{ font-weight: 800 !important; letter-spacing: -0.02em; color: {INK}; font-size: 2.4rem !important; }}
h2, h3 {{ font-weight: 700 !important; color: {INK}; letter-spacing: -0.01em; }}
p, li {{ font-size: 1.05rem; line-height: 1.6; }}
section[data-testid="stSidebar"] {{ background: #0F172A; }}
section[data-testid="stSidebar"] * {{ color: #E2E8F0 !important; }}
section[data-testid="stSidebar"] h1 {{ font-size: 1.5rem !important; color: #FFFFFF !important; }}
section[data-testid="stSidebar"] [data-baseweb="select"] *, section[data-testid="stSidebar"] input,
section[data-testid="stSidebar"] textarea {{ color: {INK} !important; }}
section[data-testid="stSidebar"] [role="radiogroup"] label {{ padding: 6px 8px; border-radius: 8px; }}
section[data-testid="stSidebar"] [role="radiogroup"] label:hover {{ background: rgba(255,255,255,0.06); }}
.stButton > button, .stDownloadButton > button {{ border-radius: 10px; font-weight: 600; min-height: 44px;
  transition: transform 150ms ease, box-shadow 150ms ease; cursor: pointer; }}
.stButton > button:hover {{ transform: translateY(-1px); box-shadow: 0 4px 14px rgba(30,64,175,0.18); }}
[data-testid="stMetric"] {{ background: #FFFFFF; border: 1px solid {LINE}; border-radius: 14px; padding: 16px 18px; }}
[data-testid="stTabs"] button p {{ font-size: 1rem; font-weight: 600; }}
[data-testid="stDataFrame"], [data-testid="stTable"] {{ border-radius: 12px; overflow: hidden; }}
.eyebrow {{ font-family: 'JetBrains Mono', monospace; font-size: .8rem; font-weight: 600; letter-spacing: .12em;
  color: {BLUE}; text-transform: uppercase; margin-bottom: .2rem; }}
.lede {{ font-size: 1.2rem; color: {MUTED}; max-width: 980px; line-height: 1.6; }}
.kpis {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 16px; margin: 18px 0 8px; }}
.kpi {{ background: #FFFFFF; border: 1px solid {LINE}; border-radius: 16px; padding: 20px 22px;
  box-shadow: 0 1px 2px rgba(15,23,42,.04); }}
.kpi.hero {{ background: {INK}; border-color: {INK}; }}
.kpi .num {{ font-size: 3rem; font-weight: 800; line-height: 1; color: {INK}; letter-spacing: -0.03em; }}
.kpi.hero .num {{ color: #FBBF24; }}
.kpi .lbl {{ margin-top: 10px; font-size: .98rem; font-weight: 600; color: {INK}; }}
.kpi .sub {{ margin-top: 4px; font-size: .88rem; color: {MUTED}; }}
.kpi.hero .lbl {{ color: #FFFFFF; }} .kpi.hero .sub {{ color: #CBD5E1; }}
.bar {{ height: 8px; border-radius: 99px; background: #E2E8F0; margin-top: 14px; overflow: hidden; }}
.bar > span {{ display: block; height: 100%; background: #94A3B8; border-radius: 99px; }}
.kpi.hero .bar {{ background: #1E293B; }} .kpi.hero .bar > span {{ background: #FBBF24; }}
.pill {{ display: inline-block; padding: 3px 10px; border-radius: 99px; font-size: .82rem; font-weight: 600;
  white-space: nowrap; border: 1px solid transparent; }}
.pill.red {{ background: #FEE2E2; color: {RED}; border-color: #FECACA; }}
.pill.green {{ background: #DCFCE7; color: {GREEN}; border-color: #BBF7D0; }}
.pill.amber {{ background: #FFEDD5; color: {ORANGE}; border-color: #FED7AA; }}
.pill.grey {{ background: #F1F5F9; color: {MUTED}; border-color: {LINE}; }}
.pill.blue {{ background: #DBEAFE; color: {BLUE}; border-color: #BFDBFE; }}
table.th {{ width: 100%; border-collapse: separate; border-spacing: 0; background: #FFFFFF; border: 1px solid {LINE};
  border-radius: 14px; overflow: hidden; font-size: .95rem; }}
table.th th {{ text-align: left; background: #F1F5F9; color: {MUTED}; font-weight: 600; font-size: .78rem;
  letter-spacing: .06em; text-transform: uppercase; padding: 12px 14px; border-bottom: 1px solid {LINE}; }}
table.th td {{ padding: 11px 14px; border-bottom: 1px solid #F1F5F9; color: {INK}; vertical-align: middle; }}
table.th tr:last-child td {{ border-bottom: none; }}
table.th tr.clean td {{ background: #FBFDFF; }}
table.th td.mono {{ font-family: 'JetBrains Mono', monospace; font-size: .88rem; }}
.note {{ background: #EFF6FF; border: 1px solid #BFDBFE; border-left: 4px solid {BLUE}; border-radius: 12px;
  padding: 14px 18px; color: {INK}; margin: 16px 0; }}
.alert {{ background: #FEF2F2; border: 1px solid #FECACA; border-left: 4px solid {RED}; border-radius: 12px;
  padding: 14px 18px; color: {INK}; margin: 16px 0; font-size: 1.05rem; }}
.steps {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; margin: 16px 0; }}
.step {{ background: #FFFFFF; border: 1px solid {LINE}; border-top: 4px solid {GREEN}; border-radius: 12px; padding: 14px 16px; }}
.step.fail {{ border-top-color: {RED}; }}
.step .n {{ font-family: 'JetBrains Mono', monospace; font-size: .78rem; color: {MUTED}; font-weight: 600; }}
.step .t {{ font-weight: 700; margin: 6px 0 8px; line-height: 1.3; color: {INK}; }}
.step .ms {{ font-family: 'JetBrains Mono', monospace; font-size: .82rem; color: {GREEN}; font-weight: 600; }}
.flow {{ display: flex; flex-wrap: wrap; align-items: center; gap: 8px; margin: 14px 0 6px; }}
.flow .box {{ background: #FFFFFF; border: 1px solid {LINE}; border-radius: 10px; padding: 10px 14px; font-weight: 600;
  font-size: .92rem; color: {INK}; }}
.flow .box.bad {{ background: #FEF2F2; border-color: #FECACA; color: {RED}; }}
.flow .box.act {{ background: {INK}; border-color: {INK}; color: #FFFFFF; }}
.flow .arrow {{ color: #94A3B8; font-weight: 700; }}
@media (prefers-reduced-motion: reduce) {{ .stButton > button {{ transition: none; }} }}
</style>
"""


def apply() -> None:
    st.markdown(CSS, unsafe_allow_html=True)
    st.markdown(NAV_CSS, unsafe_allow_html=True)


def esc(text: object) -> str:
    return html.escape(str(text))


def pill(text: str, kind: str) -> str:
    return f'<span class="pill {kind}">{esc(text)}</span>'


def header(eyebrow: str, title: str, lede: str = "") -> None:
    st.markdown(
        f'<div class="eyebrow">{esc(eyebrow)}</div><h1>{esc(title)}</h1>'
        + (f'<p class="lede">{lede}</p>' if lede else ""),
        unsafe_allow_html=True,
    )


def kpis(cards: list[dict]) -> None:
    """cards: {num, label, sub, frac (0-1, optional), hero (bool)}"""
    parts = []
    for c in cards:
        bar = (
            f'<div class="bar"><span style="width:{max(0.0, min(1.0, c["frac"])) * 100:.0f}%"></span></div>'
            if "frac" in c
            else ""
        )
        parts.append(
            f'<div class="kpi{" hero" if c.get("hero") else ""}"><div class="num">{esc(c["num"])}</div>'
            f'<div class="lbl">{esc(c["label"])}</div><div class="sub">{esc(c.get("sub", ""))}</div>{bar}</div>'
        )
    st.markdown(f'<div class="kpis">{"".join(parts)}</div>', unsafe_allow_html=True)


def table(
    columns: list[str],
    rows: list[list[str]],
    row_classes: list[str] | None = None,
    mono_cols: set[int] | None = None,
) -> None:
    """Cells are trusted HTML fragments (build them with esc() / pill())."""
    mono_cols = mono_cols or set()
    head = "".join(f"<th>{esc(c)}</th>" for c in columns)
    body = ""
    for i, r in enumerate(rows):
        cls = f' class="{row_classes[i]}"' if row_classes else ""
        tds = "".join(
            f'<td class="mono">{c}</td>' if j in mono_cols else f"<td>{c}</td>" for j, c in enumerate(r)
        )
        body += f"<tr{cls}>{tds}</tr>"
    st.markdown(
        f'<table class="th"><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>',
        unsafe_allow_html=True,
    )


def note(html_text: str, kind: str = "note") -> None:
    st.markdown(f'<div class="{kind}">{html_text}</div>', unsafe_allow_html=True)


NAV_CSS = """
<style>
section[data-testid="stSidebar"], [data-testid="collapsedControl"], [data-testid="stSidebarCollapsedControl"] { display: none !important; }
.brand { font-weight: 800; font-size: 1.35rem; letter-spacing: -0.02em; color: #0F172A; margin-bottom: 6px; }
div[role="radiogroup"][aria-label="Page"], .stRadio div[role="radiogroup"] { gap: 6px !important; flex-wrap: wrap; }
.stRadio div[role="radiogroup"] > label { background: #FFFFFF; border: 1px solid #E2E8F0; border-radius: 999px;
  padding: 8px 18px !important; margin: 0 !important; cursor: pointer; min-height: 44px; align-items: center;
  transition: background 150ms ease, border-color 150ms ease; }
.stRadio div[role="radiogroup"] > label:hover { border-color: #1E40AF; }
.stRadio div[role="radiogroup"] > label:has(input:checked) { background: #0F172A; border-color: #0F172A; }
.stRadio div[role="radiogroup"] > label:has(input:checked) p { color: #FFFFFF !important; }
.stRadio div[role="radiogroup"] > label > div:first-child { display: none; }
.stRadio div[role="radiogroup"] p { font-weight: 600; font-size: 1rem; }
.toolcard { background: #FFFFFF; border: 1px solid #E2E8F0; border-radius: 14px; padding: 16px 18px; margin: 8px 0; }
.toolcard .tname { font-weight: 600; color: #1E40AF; margin-bottom: 6px; }
.toolcard .tdesc { color: #0F172A; white-space: pre-wrap; }
.verdicts { margin: 10px 0 18px; font-weight: 600; color: #0F172A; }
.att { padding: 8px 12px; border-bottom: 1px solid #F1F5F9; display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }
.att .cond { color: #475569; font-size: .92rem; }
.brand { padding-top: 6px; }
.navline { height: 1px; background: #E2E8F0; margin: 6px 0 18px; }
.pipe { display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 12px; margin: 18px 0 26px; }
.pstep { background: #FFFFFF; border: 1px solid #E2E8F0; border-radius: 14px; padding: 16px; position: relative; }
.pstep .pn { width: 32px; height: 32px; border-radius: 50%; background: #0F172A; color: #FBBF24; font-weight: 800;
  display: flex; align-items: center; justify-content: center; margin-bottom: 10px; }
.pstep .pt { font-weight: 700; font-size: 1.05rem; color: #0F172A; }
.pstep .pd { color: #475569; font-size: .92rem; margin-top: 6px; line-height: 1.45; }
.foot { margin-top: 48px; color: #94A3B8; font-size: .85rem; }
.stButton > button[kind="primary"], .stDownloadButton > button[kind="primary"] { background: #1E40AF !important;
  border-color: #1E40AF !important; }
.stButton > button[kind="primary"] *, .stDownloadButton > button[kind="primary"] * { color: #FFFFFF !important; }
.stButton > button[kind="secondary"], .stDownloadButton > button[kind="secondary"] { background: #FFFFFF !important;
  border: 1px solid #CBD5E1 !important; }
.stButton > button[kind="secondary"] *, .stDownloadButton > button[kind="secondary"] * { color: #0F172A !important; }
.stButton > button[kind="secondary"]:hover { border-color: #1E40AF !important; }
.stButton > button p, .stDownloadButton > button p { font-weight: 600 !important; font-size: 1rem !important; }
</style>
"""


def apply_nav() -> None:
    st.markdown(NAV_CSS, unsafe_allow_html=True)

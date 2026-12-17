"""Visual layer for the dashboard: one stylesheet and a few HTML components.

Design system (from the ui-ux-pro-max skill, "Minimalism & Swiss Style", light variant for
projectors): navy ink on near-white, primary blue, amber for TriggerHunt's own results, red/green
only for verdicts, Inter + JetBrains Mono. Badges are text, never emoji (skill rule: no emoji icons).
"""

from __future__ import annotations

import html
import json
from pathlib import Path

import streamlit as st

INK, MUTED, LINE = "#F4F4F5", "#A1A1AA", "rgba(255,255,255,0.09)"
BG, BG2 = "#0B0E1C", "#11152A"
G1, G2, G3 = "#8B6CFF", "#22D3EE", "#5EEAD4"

CSS = f"""
<style>
@import url('https://fonts.googleapis.com/css2?family=Space+Grotesk:wght@500;600;700&family=Archivo:wght@400;500;600;700&family=JetBrains+Mono:wght@400;600&display=swap');
:root {{ --bg:{BG}; --bg-2:{BG2}; --g1:{G1}; --g2:{G2}; --g3:{G3}; --ink:{INK}; --ink-soft:{MUTED};
  --grad: linear-gradient(110deg, {G1}, {G2} 55%, {G3}); --glass: rgba(17,21,42,0.62); --line:{LINE}; }}
html, body {{ background: {BG} !important; }}
.stApp, [data-testid="stAppViewContainer"], [data-testid="stHeader"], [data-testid="stMain"] {{ background: transparent !important; }}
[data-testid="stAppViewContainer"] {{ position: relative; z-index: 1; }}
html, body, [class*="css"], .stMarkdown, button, input, textarea, select, p, li, label, span, div {{
  font-family: 'Archivo', system-ui, sans-serif; }}
code, .mono, pre {{ font-family: 'JetBrains Mono', ui-monospace, monospace !important; }}
#MainMenu, footer, [data-testid="stToolbar"], [data-testid="stDecoration"] {{ visibility: hidden; height: 0; }}
.block-container {{ padding-top: 2.6rem; padding-bottom: 3rem; max-width: 1400px; }}
h1, h2, h3, h4, h5 {{ font-family: 'Space Grotesk', sans-serif !important; color: {INK} !important; letter-spacing: -0.02em; }}
h1 {{ font-weight: 700 !important; font-size: 2.9rem !important; line-height: 1.08 !important; }}
h3, h4, h5 {{ font-weight: 600 !important; }}
p, li, .stMarkdown {{ color: {INK}; font-size: 1.05rem; line-height: 1.6; }}
.gradtext {{ background: var(--grad); -webkit-background-clip: text; background-clip: text; color: transparent !important; }}
.eyebrow {{ font-family: 'JetBrains Mono', monospace; font-size: .8rem; font-weight: 600; letter-spacing: .14em;
  color: {G2}; text-transform: uppercase; margin-bottom: .3rem; }}
.lede {{ font-size: 1.2rem; color: {MUTED} !important; max-width: 1000px; line-height: 1.65; }}
.lede b {{ color: {INK}; }}
/* buttons */
.stButton > button, .stDownloadButton > button {{ border-radius: 12px; min-height: 46px; cursor: pointer;
  transition: transform 160ms ease, box-shadow 160ms ease, border-color 160ms ease; }}
.stButton > button[kind="primary"], .stDownloadButton > button[kind="primary"] {{ background: var(--grad) !important;
  border: 0 !important; box-shadow: 0 8px 28px -10px rgba(139,108,255,.65); }}
.stButton > button[kind="primary"] *, .stDownloadButton > button[kind="primary"] * {{ color: #07101F !important; }}
.stButton > button[kind="secondary"], .stDownloadButton > button[kind="secondary"] {{ background: var(--glass) !important;
  border: 1px solid {LINE} !important; backdrop-filter: blur(10px); }}
.stButton > button[kind="secondary"] *, .stDownloadButton > button[kind="secondary"] * {{ color: {INK} !important; }}
.stButton > button:hover {{ transform: translateY(-1px); }}
.stButton > button[kind="secondary"]:hover {{ border-color: {G2} !important; box-shadow: 0 0 0 1px {G2}55, 0 8px 24px -12px {G2}; }}
.stButton > button p, .stDownloadButton > button p {{ font-weight: 600 !important; font-size: 1rem !important; }}
/* inputs, expanders, code */
[data-baseweb="select"] > div, .stTextInput input {{ background: var(--glass) !important; border-color: {LINE} !important;
  color: {INK} !important; border-radius: 12px !important; backdrop-filter: blur(10px); }}
[data-baseweb="select"] * {{ color: {INK} !important; }}
[data-baseweb="popover"] ul {{ background: {BG2} !important; }}
[data-testid="stExpander"] {{ background: var(--glass); border: 1px solid {LINE} !important; border-radius: 14px; backdrop-filter: blur(10px); }}
[data-testid="stExpander"] summary * {{ color: {INK} !important; }}
[data-testid="stCode"] pre, .stCode pre {{ background: rgba(7,10,22,.78) !important; border: 1px solid {LINE}; border-radius: 12px; }}
[data-testid="stCaptionContainer"], .stCaption {{ color: {MUTED} !important; }}
[data-testid="stProgress"] > div > div > div > div {{ background: var(--grad) !important; }}
[data-testid="stAlert"] {{ background: var(--glass) !important; border: 1px solid {LINE}; backdrop-filter: blur(10px); }}
[data-testid="stAlert"] * {{ color: {INK} !important; }}
/* cards */
.kpis {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 16px; margin: 20px 0 10px; }}
.kpi {{ background: var(--glass); border: 1px solid {LINE}; border-radius: 18px; padding: 22px 24px;
  backdrop-filter: blur(14px); -webkit-backdrop-filter: blur(14px); transition: border-color 200ms ease, transform 200ms ease; }}
.kpi:hover {{ border-color: rgba(34,211,238,.35); transform: translateY(-2px); }}
.kpi .num {{ font-family: 'Space Grotesk', sans-serif; font-size: 3rem; font-weight: 700; line-height: 1; color: {INK}; letter-spacing: -0.03em; }}
.kpi .lbl {{ margin-top: 10px; font-size: 1rem; font-weight: 600; color: {INK}; }}
.kpi .sub {{ margin-top: 4px; font-size: .9rem; color: {MUTED}; }}
.kpi.hero {{ position: relative; border: 1px solid transparent; background:
  linear-gradient({BG2}, {BG2}) padding-box, conic-gradient(from var(--ang, 0deg), {G1}, {G2}, {G3}, {G1}) border-box;
  animation: shine 6s linear infinite; box-shadow: 0 20px 60px -30px rgba(34,211,238,.6); }}
.kpi.hero .num {{ background: var(--grad); -webkit-background-clip: text; background-clip: text; color: transparent; }}
@property --ang {{ syntax: '<angle>'; inherits: false; initial-value: 0deg; }}
@keyframes shine {{ to {{ --ang: 360deg; }} }}
.bar {{ height: 8px; border-radius: 99px; background: rgba(255,255,255,.08); margin-top: 14px; overflow: hidden; }}
.bar > span {{ display: block; height: 100%; background: rgba(161,161,170,.6); border-radius: 99px; }}
.kpi.hero .bar > span {{ background: var(--grad); }}
/* pills */
.pill {{ display: inline-block; padding: 3px 11px; border-radius: 99px; font-size: .82rem; font-weight: 600;
  white-space: nowrap; border: 1px solid transparent; }}
.pill.red {{ background: rgba(244,63,94,.14); color: #FDA4AF; border-color: rgba(244,63,94,.35); }}
.pill.green {{ background: rgba(94,234,212,.12); color: #5EEAD4; border-color: rgba(94,234,212,.35); }}
.pill.amber {{ background: rgba(251,191,36,.12); color: #FCD34D; border-color: rgba(251,191,36,.35); }}
.pill.grey {{ background: rgba(161,161,170,.12); color: #D4D4D8; border-color: rgba(161,161,170,.28); }}
.pill.blue {{ background: rgba(139,108,255,.16); color: #C4B5FD; border-color: rgba(139,108,255,.4); }}
/* tables */
table.th {{ width: 100%; border-collapse: separate; border-spacing: 0; background: var(--glass); border: 1px solid {LINE};
  border-radius: 16px; overflow: hidden; font-size: .95rem; backdrop-filter: blur(14px); -webkit-backdrop-filter: blur(14px); }}
table.th th {{ text-align: left; background: rgba(255,255,255,.04); color: {MUTED}; font-weight: 600; font-size: .76rem;
  letter-spacing: .08em; text-transform: uppercase; padding: 12px 14px; border-bottom: 1px solid {LINE}; }}
table.th td {{ padding: 11px 14px; border-bottom: 1px solid rgba(255,255,255,.05); color: {INK}; vertical-align: middle; }}
table.th tr:last-child td {{ border-bottom: none; }}
table.th tr:hover td {{ background: rgba(34,211,238,.04); }}
table.th td.mono {{ font-family: 'JetBrains Mono', monospace; font-size: .86rem; color: #C7D2FE; }}
.note {{ background: var(--glass); border: 1px solid {LINE}; border-left: 3px solid {G2}; border-radius: 14px;
  padding: 14px 18px; color: {INK}; margin: 16px 0; backdrop-filter: blur(12px); }}
.alert {{ background: rgba(76,5,25,.55); border: 1px solid rgba(244,63,94,.35); border-left: 3px solid #F43F5E;
  border-radius: 14px; padding: 14px 18px; color: {INK}; margin: 16px 0; font-size: 1.05rem; backdrop-filter: blur(12px); }}
/* incident steps, flow */
.steps {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; margin: 16px 0; }}
.step {{ background: var(--glass); border: 1px solid {LINE}; border-top: 3px solid {G3}; border-radius: 14px; padding: 14px 16px;
  backdrop-filter: blur(12px); animation: rise 500ms ease both; }}
.step:nth-child(2) {{ animation-delay: 90ms; }} .step:nth-child(3) {{ animation-delay: 180ms; }}
.step:nth-child(4) {{ animation-delay: 270ms; }} .step:nth-child(5) {{ animation-delay: 360ms; }} .step:nth-child(6) {{ animation-delay: 450ms; }}
.step.fail {{ border-top-color: #F43F5E; }}
.step .n {{ font-family: 'JetBrains Mono', monospace; font-size: .76rem; color: {MUTED}; font-weight: 600; }}
.step .t {{ font-weight: 700; margin: 6px 0 8px; line-height: 1.3; color: {INK}; }}
.step .ms {{ font-family: 'JetBrains Mono', monospace; font-size: .82rem; color: {G3}; font-weight: 600; }}
@keyframes rise {{ from {{ opacity: 0; transform: translateY(10px); }} to {{ opacity: 1; transform: none; }} }}
.flow {{ display: flex; flex-wrap: wrap; align-items: center; gap: 8px; margin: 14px 0 10px; }}
.flow .box {{ background: var(--glass); border: 1px solid {LINE}; border-radius: 10px; padding: 10px 14px; font-weight: 600;
  font-size: .92rem; color: {INK}; backdrop-filter: blur(10px); }}
.flow .box.bad {{ border-color: rgba(244,63,94,.4); color: #FDA4AF; }}
.flow .box.act {{ background: var(--grad); border: 0; color: #07101F; }}
.flow .arrow {{ color: {MUTED}; font-weight: 700; }}
@media (prefers-reduced-motion: reduce) {{ .kpi.hero, .step {{ animation: none; }} }}
</style>
"""


BG_JS = (Path(__file__).resolve().parent / "static" / "bg.js").read_text(encoding="utf-8")


def apply() -> None:
    st.markdown(CSS, unsafe_allow_html=True)
    st.markdown(NAV_CSS, unsafe_allow_html=True)
    background()


def background() -> None:
    """Live WebGL background (adapted from the Gensolve hero, same author) drawn behind the whole app.

    st.markdown strips scripts, so a zero-height component iframe injects the script into the parent page
    once; the script itself guards against running twice. No WebGL: the plain dark background remains.
    """
    import streamlit.components.v1 as components

    payload = json.dumps(BG_JS)
    components.html(
        "<script>(function(){try{var d=window.parent.document;if(d.getElementById('th-bg-script'))return;"
        "var s=d.createElement('script');s.id='th-bg-script';s.textContent=" + payload + ";"
        "d.body.appendChild(s);}catch(e){}})();</script>",
        height=0,
    )


def esc(text: object) -> str:
    return html.escape(str(text))


def pill(text: str, kind: str) -> str:
    return f'<span class="pill {kind}">{esc(text)}</span>'


def header(eyebrow: str, title: str, lede: str = "") -> None:
    st.markdown(
        f'<div class="eyebrow">{esc(eyebrow)}</div><h1><span class="gradtext">{esc(title)}</span></h1>'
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
.brand { font-family: 'Space Grotesk', sans-serif; font-weight: 700; font-size: 1.3rem; letter-spacing: -0.02em; padding-top: 8px; white-space: nowrap;
  background: linear-gradient(110deg,#8B6CFF,#22D3EE 55%,#5EEAD4); -webkit-background-clip: text; background-clip: text; color: transparent; }
[class*="st-key-nav_"] button { padding: 0 6px !important; }
[class*="st-key-nav_"] button p { font-size: 0.86rem !important; white-space: nowrap; }
.navline { height: 1px; background: linear-gradient(90deg, transparent, rgba(255,255,255,.14), transparent); margin: 8px 0 22px; }
.pipe { display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 12px; margin: 18px 0 26px; }
.pstep { background: rgba(17,21,42,.62); border: 1px solid rgba(255,255,255,.09); border-radius: 16px; padding: 16px;
  backdrop-filter: blur(12px); transition: border-color 200ms ease, transform 200ms ease; }
.pstep:hover { border-color: rgba(139,108,255,.5); transform: translateY(-2px); }
.pstep .pn { width: 32px; height: 32px; border-radius: 50%; background: linear-gradient(110deg,#8B6CFF,#22D3EE); color: #07101F;
  font-weight: 800; display: flex; align-items: center; justify-content: center; margin-bottom: 10px; }
.pstep .pt { font-family: 'Space Grotesk', sans-serif; font-weight: 700; font-size: 1.05rem; color: #F4F4F5; }
.pstep .pd { color: #A1A1AA; font-size: .92rem; margin-top: 6px; line-height: 1.45; }
.toolcard { background: rgba(17,21,42,.62); border: 1px solid rgba(255,255,255,.09); border-radius: 14px; padding: 16px 18px;
  margin: 8px 0; backdrop-filter: blur(12px); }
.toolcard .tname { font-weight: 600; color: #22D3EE; margin-bottom: 6px; }
.toolcard .tdesc { color: #F4F4F5; white-space: pre-wrap; }
.verdicts { margin: 10px 0 18px; font-weight: 600; color: #F4F4F5; }
.att { padding: 9px 12px; border-bottom: 1px solid rgba(255,255,255,.06); display: flex; gap: 10px; align-items: center;
  flex-wrap: wrap; color: #F4F4F5; animation: rise 300ms ease both; }
.att .cond { color: #A1A1AA; font-size: .92rem; }
.foot { margin-top: 48px; color: #71717A; font-size: .85rem; }
</style>
"""


def apply_nav() -> None:
    st.markdown(NAV_CSS, unsafe_allow_html=True)

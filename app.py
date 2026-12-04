"""Phishing and Malicious URL Forensic Analyzer - web interface.

Run in VS Code with F5, or in the terminal:
    python -m streamlit run app.py
"""

import base64
import json
from datetime import datetime
from html import escape
from io import BytesIO
from pathlib import Path

import pandas as pd
import streamlit as st
from PIL import Image, ImageFilter

from analyzer.report import build_pdf
from analyzer.scoring import BENIGN_MAX, SUSPICIOUS_MAX, TOOL_NAME, TOOL_VERSION, run_analysis
from analyzer.utils import defang

st.set_page_config(page_title="URL Forensic Analyzer", layout="centered")


HEADLINE = {
    "Phishing": "Phishing",
    "Malware": "Malware",
    "Phishing & Malware": "Phishing and malware",
    "Undetermined": "Risky, type unclear",
    "No threat detected": "Safe",
}

TAB_NAMES = {"Lexical": "URL structure", "WHOIS": "WHOIS", "SSL/TLS": "Certificate",
             "Threat intel": "VirusTotal"}

# ---------------------------------------------------------------- Look and feel
# Scanner layout: top bar, badge, big title, joined search bar, and a result card with a
# coloured header and one row per check (name and explanation on the left, coloured value
# on the right). Colours are CSS variables so light and dark mode share the same layout.
st.markdown("""
<style>
.stApp {
  --fg: #0B0C0E; --fg2: rgba(11, 12, 14, 0.62); --fg3: rgba(11, 12, 14, 0.50);
  --card: rgba(255, 255, 255, 0.94); --cardline: rgba(11, 12, 14, 0.14); --line: rgba(11, 12, 14, 0.11);
  --bar: rgba(255, 255, 255, 0.97); --barline: rgba(11, 12, 14, 0.08);
  --btn: #0B0C0E; --btnfg: #FFFFFF; --btnhover: #2A2D33;
  --soft: rgba(11, 12, 14, 0.06); --softhover: rgba(11, 12, 14, 0.11);
  --input: #FFFFFF; --inputline: rgba(11, 12, 14, 0.25);
  --good: #16A34A; --goodtint: rgba(22, 163, 74, 0.10); --goodline: rgba(22, 163, 74, 0.35);
  --bad: #E5251B; --badtint: rgba(229, 37, 27, 0.08); --badline: rgba(229, 37, 27, 0.38);
}
[data-testid="stDecoration"] {display: none;}
[data-testid="stHeader"] {background: transparent !important;}
.block-container {max-width: 780px; padding-top: 5.5rem; padding-bottom: 4rem;}

/* top bar, with the dark mode switch placed on it */
.topbar {position: fixed; top: 0; left: 0; right: 0; height: 3.75rem; z-index: 999989;
         display: flex; align-items: center; gap: 10px; padding: 0 1.5rem;
         background: var(--bar); border-bottom: 1px solid var(--barline); backdrop-filter: blur(8px);}
.topbar .logo {width: 26px; height: 26px; border-radius: 7px; background: #E6282B; color: #FFFFFF;
               display: flex; align-items: center; justify-content: center; font-weight: 800; font-size: .8rem;}
.topbar .name {font-weight: 700; font-size: 1.05rem; color: var(--fg); margin: 0;}
.topbar .ver {font-size: .75rem; color: var(--fg3); margin: 0 0 0 2px;}
.st-key-mode_switch {position: fixed; top: 1rem; right: 4.25rem; z-index: 999991; width: auto !important;}

/* hero */
.hero {text-align: center; margin: 0 0 2rem;}
.hero .pill {display: inline-block; padding: 4px 14px; border-radius: 999px; font-size: .9rem;
             color: #E6282B; background: rgba(230, 40, 43, 0.10); border: 1px solid rgba(230, 40, 43, 0.50);}
.hero .title {font-size: 2.35rem; font-weight: 500; color: var(--fg); line-height: 1.2; margin: 20px 0 10px;}
.hero .sub {font-size: 1.35rem; color: var(--fg2); margin: 0 0 14px;}
.hero .lead {font-size: 1rem; color: var(--fg2); max-width: 590px; margin: 0 auto;}
.stApp p.search-label {text-align: center; font-size: .85rem; color: var(--fg2); margin: 0 0 6px;}
.stApp p.example {text-align: center; font-size: .85rem; color: var(--fg3); margin: 6px 0 14px;}
.stApp p.example span {font-family: ui-monospace, Consolas, monospace; font-size: .82rem; color: var(--fg2);}

/* search bar: input and button joined together */
[data-testid="stForm"] [data-testid="stHorizontalBlock"] {gap: 0 !important;}
[data-testid="stForm"] [data-baseweb="input"] {border-radius: 8px 0 0 8px !important; height: 2.9rem;
    background: var(--input) !important; border-color: var(--inputline) !important;}
[data-testid="stForm"] [data-baseweb="input"] > div, [data-testid="stForm"] [data-baseweb="input"] input
    {background: var(--input) !important;}
[data-testid="stForm"] [data-baseweb="input"] input {font-size: 1rem; color: var(--fg) !important;}
[data-testid="InputInstructions"] {display: none;}
[data-testid="stForm"] button {border-radius: 0 8px 8px 0; height: 2.9rem; border: none;
                               background: var(--btn); color: var(--btnfg);}
[data-testid="stForm"] button:hover, [data-testid="stForm"] button:focus:not(:active)
    {background: var(--btnhover); color: var(--btnfg); border: none;}
[data-testid="stForm"] button p {font-weight: 600; color: var(--btnfg) !important;}

/* download buttons */
[data-testid="stDownloadButton"] button {background: var(--soft) !important; border: none !important;
                                         border-radius: 8px; color: var(--fg) !important;}
[data-testid="stDownloadButton"] button:hover {background: var(--softhover) !important;}

/* result card */
.scan {border: 1px solid var(--cardline); border-radius: 10px; padding: 12px; margin: 10px 0 22px;
       background: var(--card);}
.scan .head {border-radius: 8px; padding: 16px; border: 1px solid;}
.scan .head.safe {background: var(--goodtint); border-color: var(--goodline);}
.scan .head.threat {background: var(--badtint); border-color: var(--badline);}
.scan .head .top {display: flex; justify-content: space-between; align-items: flex-start; gap: 18px;}
.scan .head .lbl {font-size: .75rem; color: var(--fg2); margin: 0 0 2px;}
.scan .head .lbl.r {text-align: right;}
.scan .head .url {font-family: ui-monospace, Consolas, monospace; font-weight: 700; font-size: .95rem;
                  overflow-wrap: anywhere; margin: 0;}
.scan .head .status {font-size: 1.2rem; font-weight: 700; text-align: right; margin: 0; white-space: nowrap;}
.scan .head.safe .url, .scan .head.safe .status {color: var(--good);}
.scan .head.threat .url, .scan .head.threat .status {color: var(--bad);}
.scan .head .summary {margin: 12px 0 0; font-size: .92rem; color: var(--fg);}
.scan .rows {margin: 10px 4px 0;}
.scan .row {display: flex; justify-content: space-between; align-items: center; gap: 18px;
            padding: 12px 10px; border-bottom: 1px solid var(--line);}
.scan .row .t {font-size: .92rem; font-weight: 600; color: var(--fg); margin: 0; line-height: 1.35;}
.scan .row .d {font-size: .76rem; color: var(--fg2); margin: 2px 0 0; line-height: 1.35;}
.scan .row > div:first-child {flex: 1 1 auto; min-width: 0;}
.scan .row .v {flex: 0 1 auto; font-size: .9rem; font-weight: 700; text-align: right; max-width: 55%;
               overflow-wrap: break-word; word-break: normal; margin: 0;}
.scan .row .v.mono {font-family: ui-monospace, Consolas, monospace; font-size: .85rem; overflow-wrap: anywhere;}
.scan .v.good {color: var(--good);}
.scan .v.bad {color: var(--bad);}
.scan .v.plain {color: var(--fg);}
.scan .v.muted {color: var(--fg3); font-weight: 600;}
.scan .why {padding: 14px 10px 2px;}
.scan .why h4 {font-size: .95rem; font-weight: 600; color: var(--fg); margin: 0 0 6px; padding: 0;}
.scan .why ul {margin: 0 0 10px; padding-left: 1.1rem; font-size: .9rem;}
.scan .why li {margin: 4px 0; color: var(--fg);}
.scan .note {font-size: .8rem; color: var(--fg3); margin: 6px 10px 8px;}

/* phone screens */
@media (max-width: 640px) {
  .block-container {padding-top: 5rem;}
  .topbar {padding: 0 1rem; gap: 8px;}
  .topbar .ver {display: none;}
  .topbar .name {font-size: .92rem;}
  .st-key-mode_switch {right: 3.25rem;}
  .st-key-mode_switch p {font-size: .85rem;}
  .hero .title {font-size: 1.75rem;}
  .hero .sub {font-size: 1.1rem;}
  .scan .head .top {flex-wrap: wrap; gap: 8px;}
  .scan .head .lbl.r, .scan .head .status {text-align: left;}
}
</style>
""", unsafe_allow_html=True)


def _secret_key() -> str:
    try:
        return st.secrets.get("VT_API_KEY", "")
    except Exception:
        return ""


def _row(title: str, explain: str, value: str, tone: str = "plain", mono: bool = False) -> str:
    """One result row: name and explanation on the left, coloured value on the right."""
    cls = f"v {tone} mono" if mono else f"v {tone}"
    return (f'<div class="row"><div><p class="t">{escape(title)}</p><p class="d">{escape(explain)}</p></div>'
            f'<p class="{cls}">{escape(value)}</p></div>')


def _colour(threat_type: str, verdict: str) -> str:
    """CSS class for the result card: 'safe' (green) or 'threat' (bright red)."""
    if threat_type == "No threat detected":
        return "safe"
    return "threat"     # Suspicious or Malicious


def _type_check(kind: str, score: int, threat_type: str) -> tuple[str, str]:
    """Value and colour for the Phishing and Malware rows."""
    if kind in threat_type:                          # e.g. "Phishing" in "Phishing & Malware"
        return f"{kind} Detected", "bad"
    if score >= 15:
        return f"Possible {kind} ({score}/100)", "bad"
    if score > 0:
        return f"Minor Signs ({score}/100)", "plain"
    return f"No {kind} Issues", "good"


def _domain_age(vectors: dict) -> tuple[str, str]:
    block = vectors.get("WHOIS")
    if not block:
        return "Not checked", "muted"
    data = block["data"]
    if block["status"] == "skipped":
        if "IP address" in data.get("note", ""):
            return "Not used for an IP address", "muted"
        return "Not used: shared hosting platform", "muted"
    age = data.get("domain_age_days")
    if age is None:
        return "Unknown", "muted"
    years = f" (about {age // 365} years)" if age >= 365 else ""
    tone = "bad" if age < 30 else "plain" if age < 180 else "good"
    return f"{age:,} days{years}", tone


def _certificate(vectors: dict) -> tuple[str, str]:
    block = vectors.get("SSL/TLS")
    if not block:
        return "Not checked", "muted"
    if block["status"] == "skipped":
        return "Not checked (private address)", "muted"
    if block["status"] == "error":
        return "No HTTPS Certificate", "bad"
    data = block["data"]
    issuer = data.get("issuer_org") or data.get("issuer_cn") or "unknown issuer"
    if data.get("trusted_by_system_store"):
        return f"Trusted, issued by {issuer}", "good"
    return "Not Trusted", "bad"


def _virustotal(vectors: dict) -> tuple[str, str]:
    block = vectors.get("Threat intel")
    if not block:
        return "Not checked", "muted"
    data = block["data"]
    if block["status"] != "ok":
        return "Not checked: " + (data.get("error") or data.get("note") or "turned off"), "muted"
    stats = data.get("stats")
    if not stats:
        return data.get("note", "No result yet"), "muted"
    hits = stats.get("malicious", 0)
    return f"{hits} of {data.get('engines_total', 0)} vendors flag it", "bad" if hits else "good"


def _rows_for(block: dict) -> pd.DataFrame:
    rows = []
    for key, value in block["data"].items():
        if key in ("note", "error"):
            continue
        if isinstance(value, dict):
            value = ", ".join(f"{k}: {v}" for k, v in value.items())
        elif isinstance(value, (list, tuple)):
            value = ", ".join(map(str, value))
        rows.append({"Field": key.replace("_", " ").capitalize(),
                     "Value": "-" if value in (None, "") else str(value)})
    return pd.DataFrame(rows)


# ---------------------------------------------------------------- Dark mode
# Extra CSS layered on top of the light theme in .streamlit/config.toml when the
# "Dark mode" switch is on. Each visitor has their own switch.
DARK_CSS = """
<style>
.stApp {
  --fg: #FFFFFF; --fg2: rgba(255, 255, 255, 0.62); --fg3: rgba(255, 255, 255, 0.52);
  --card: rgba(13, 14, 17, 0.80); --cardline: rgba(255, 255, 255, 0.16); --line: rgba(255, 255, 255, 0.12);
  --bar: rgba(17, 18, 21, 0.97); --barline: rgba(255, 255, 255, 0.08);
  --btn: #FFFFFF; --btnfg: #0B0C0E; --btnhover: #E2E4E8;
  --soft: rgba(255, 255, 255, 0.10); --softhover: rgba(255, 255, 255, 0.18);
  --input: #16181C; --inputline: rgba(255, 255, 255, 0.22);
  --good: #26BD6C; --goodtint: rgba(38, 189, 108, 0.15); --goodline: rgba(38, 189, 108, 0.35);
  --bad: #F43A3A; --badtint: rgba(244, 58, 58, 0.15); --badline: rgba(244, 58, 58, 0.45);
}
[data-testid="stApp"], [data-testid="stBottomBlockContainer"] {background-color: #0B0C0E; color: #E6EDF3;}
[data-testid="stStatusWidget"], [data-testid="stMainMenu"] {filter: invert(1);}
[data-testid="stApp"] h1, [data-testid="stApp"] h2, [data-testid="stApp"] h3,
[data-testid="stApp"] p, [data-testid="stApp"] label, [data-testid="stApp"] li,
[data-testid="stApp"] summary, [data-testid="stApp"] summary span,
[data-testid="stWidgetLabel"] p, [data-testid="stMarkdownContainer"] {color: #E6EDF3;}
[data-testid="stCaptionContainer"], [data-testid="stCaptionContainer"] p {color: #8B949E !important;}
[data-baseweb="input"], [data-baseweb="input"] > div, [data-baseweb="input"] input,
[data-baseweb="base-input"] {background: #16181C !important; color: #E6EDF3 !important;
    border-color: #2E3138 !important;}
[data-baseweb="input"] input::placeholder {color: #6E7681 !important;}
[data-testid="stExpander"] details {background: rgba(22, 24, 28, 0.85); border-color: #2E3138;}
[data-testid="stExpander"] summary:hover {background: #1C1F24;}
[data-testid="stBaseButton-secondary"] {background: #1E2126 !important; color: #E6EDF3 !important;
    border-color: #2E3138 !important;}
[data-testid="stBaseButton-secondary"]:hover {border-color: #8B949E !important;}
[data-baseweb="tab-list"] button p {color: #8B949E;}
[data-baseweb="tab-list"] button[aria-selected="true"] p {color: #E6EDF3;}
[data-baseweb="tab-border"] {background: #2E3138 !important;}
[data-testid="stCode"] pre, [data-testid="stCode"] code {background: #16181C !important;
    color: #E6EDF3 !important;}
[data-testid="stJson"] {background: #16181C !important; filter: invert(0.88) hue-rotate(180deg);}
[data-testid="stDataFrame"], [data-testid="stTable"] {filter: invert(0.9) hue-rotate(180deg);}
[data-testid="stStatusWidget"], [data-testid="stExpanderDetails"] {color: #E6EDF3;}
[data-testid="stCheckbox"] span {border-color: #6E7681;}
[data-testid="stTooltipIcon"], [data-baseweb="input"] button {color: #8B949E !important;}
[data-testid="stTooltipIcon"] svg {stroke: #8B949E !important;}
</style>
"""

with st.container(key="mode_switch"):
    dark_mode = st.toggle("Dark mode", value=True, key="dark_mode")
if dark_mode:
    st.markdown(DARK_CSS, unsafe_allow_html=True)

# ---------------------------------------------------------------- Background picture
# A cyber-security picture at assets/background.jpg, blurred and then shaded dark (dark mode)
# or light (light mode) so the text stays readable. Without the picture the page is plain.
BG_IMAGE = Path(__file__).parent / "assets" / "background.jpg"
BG_BLUR = 8          # bigger number = blurrier picture (0 = no blur)
BG_SHADE_DARK = "rgba(11, 12, 14, 0.70)"      # last number: 0 = full picture, 1 = solid colour
BG_SHADE_LIGHT = "rgba(244, 246, 250, 0.86)"


@st.cache_data
def _blurred_picture(path: str, blur: int, modified: float) -> str:
    """Open the picture, shrink it, blur it and return it as base64 text."""
    img = Image.open(path).convert("RGB")
    img.thumbnail((1920, 1920))                    # big photos are shrunk so the page stays fast
    img = img.filter(ImageFilter.GaussianBlur(blur))
    buf = BytesIO()
    img.save(buf, format="JPEG", quality=85)
    return base64.b64encode(buf.getvalue()).decode()


if BG_IMAGE.exists():
    picture = _blurred_picture(str(BG_IMAGE), BG_BLUR, BG_IMAGE.stat().st_mtime)
    shade = BG_SHADE_DARK if dark_mode else BG_SHADE_LIGHT
    st.markdown(f"""
<style>
.stApp {{background: linear-gradient({shade}, {shade}),
                     url("data:image/jpeg;base64,{picture}") center / cover fixed !important;}}
</style>""", unsafe_allow_html=True)


if "history" not in st.session_state:
    st.session_state.history = []
if "case_ref" not in st.session_state:
    st.session_state.case_ref = f"CASE-{datetime.now():%Y%m%d-%H%M}"

# ---------------------------------------------------------------- Top bar and title
st.markdown(
    f'<div class="topbar"><div class="logo">UF</div><p class="name">URL Forensic Analyzer</p>'
    f'<p class="ver">v{escape(TOOL_VERSION)}</p></div>'
    '<div class="hero"><span class="pill">URL Forensic Scanner</span>'
    '<p class="title">Phishing and Malicious URL Forensic Analyzer</p>'
    '<p class="sub">Scan Links for Phishing &amp; Malware</p>'
    '<p class="lead">Check any suspicious link using its URL structure, WHOIS record, SSL/TLS '
    'certificate and VirusTotal. The page itself is never opened.</p></div>'
    '<p class="search-label">Check a link for phishing or malicious behaviour</p>',
    unsafe_allow_html=True)

with st.form("scan", border=False):
    col_url, col_btn = st.columns([5, 1], vertical_alignment="bottom")
    raw_url = col_url.text_input("Link to check", placeholder="example.com or https://example.com",
                                 label_visibility="collapsed")
    submitted = col_btn.form_submit_button("Analyze →", type="primary", use_container_width=True)

if not st.session_state.get("record") and not submitted:
    st.markdown('<p class="example">Example to try: '
                '<span>http://paypa1-secure-login.xyz/verify/account</span></p>', unsafe_allow_html=True)

stored_key = _secret_key()
with st.expander("Settings and case details", expanded=False):
    c1, c2 = st.columns(2)
    case_ref = c1.text_input("Case reference", key="case_ref")
    examiner = c2.text_input("Examiner", placeholder="Your name")
    st.write("Checks to run")
    k1, k2 = st.columns(2)
    use_whois = k1.checkbox("WHOIS domain age", value=True)
    use_ssl = k1.checkbox("SSL/TLS certificate", value=True)
    use_ti = k2.checkbox("VirusTotal", value=True)
    use_expand = k2.checkbox("Reveal short-link destination", value=True)
    if stored_key:
        vt_key = stored_key
        st.caption("VirusTotal API key loaded from .streamlit/secrets.toml.")
    else:
        vt_key = st.text_input("VirusTotal API key", type="password",
                               help="Free key from virustotal.com, under your profile > API key.")

if submitted:
    url_text = raw_url.strip()
    if not url_text or " " in url_text:
        st.error("Enter one link without spaces, for example https://example.com.")
    else:
        with st.status("Analyzing...", expanded=False) as status:
            record = run_analysis(url_text, vt_key=vt_key, case_ref=case_ref, examiner=examiner,
                                  enable_whois=use_whois, enable_ssl=use_ssl, enable_ti=use_ti,
                                  expand_short_links=use_expand, progress=st.write)
            status.update(label="Analysis complete", state="complete")
        st.session_state.record = record
        st.session_state.history.insert(0, {
            "Time (UTC)": record["case"]["finished_utc"][11:19],
            "Link (defanged)": record["target"]["defanged_url"],
            "Result": record["assessment"]["threat_type"],
            "Risk": f"{record['assessment']['verdict']} ({record['assessment']['score']})",
        })

record = st.session_state.get("record")

# ---------------------------------------------------------------- Result
if record:
    a = record["assessment"]
    cls = a["classification"]
    vectors = record["vectors"]
    target = record["target"]
    lexical = vectors.get("Lexical", {}).get("data", {})
    colour = _colour(cls["threat_type"], a["verdict"])
    safe = colour == "safe"

    rows = [
        _row("Overall result", "Overall URL risk classification.",
             "Clean URL - Safe" if safe else HEADLINE[cls["threat_type"]], "good" if safe else "bad"),
        _row("Risk level", "Benign (0-29), Suspicious (30-59) or Malicious (60-100).",
             f"{a['verdict']} ({a['score']} out of 100)", "good" if a["verdict"] == "Benign" else "bad"),
        _row("Phishing", "Signs of a fake page that steals passwords or banking details.",
             *_type_check("Phishing", cls["phishing_score"], cls["threat_type"])),
        _row("Malware", "Signs that the link delivers a harmful file or program.",
             *_type_check("Malware", cls["malware_score"], cls["threat_type"])),
    ]
    if cls["confidence"] != "-":
        rows.append(_row("Confidence", "How clearly the evidence points to this type of threat.",
                         cls["confidence"]))
    if lexical.get("hostname"):
        rows.append(_row("Domain", "Domain name of the link after any short-link redirects.",
                         defang(lexical["hostname"]), mono=True))
    if lexical.get("impersonated_brand") not in (None, "", "(none)"):
        rows.append(_row("Impersonated brand", "Brand name used to make the link look trustworthy.",
                         str(lexical["impersonated_brand"]).title(), "bad"))
    if len(target.get("redirect_chain") or []) > 1:
        rows.append(_row("Short link leads to", "Final destination after following the redirects.",
                         target["analyzed_url"], mono=True))
    elif target.get("redirect_note"):
        rows.append(_row("Short link", "Result of following the short link.", target["redirect_note"], "muted"))
    rows.append(_row("Domain age", "Estimated age of the domain from its WHOIS record.", *_domain_age(vectors)))
    rows.append(_row("SSL certificate", "TLS certificate presented by the web server.", *_certificate(vectors)))
    rows.append(_row("VirusTotal", "Security vendors that flag this link as malicious.", *_virustotal(vectors)))

    reasons = [f for f in a["indicators"] if f["points"] > 0][:5]
    if reasons:
        why_html = '<div class="why"><h4>Main reasons</h4><ul>' + "".join(
            f"<li><b>{escape(f['check'])}.</b> {escape(f['detail'])}</li>" for f in reasons) + "</ul></div>"
    else:
        why_html = ""

    description = "No phishing or malware signs were found in this link." if safe else cls["description"]
    notes = []
    if a.get("override"):
        notes.append(a["override"])
    if vectors.get("Threat intel", {}).get("status") != "ok":
        notes.append("VirusTotal was not used, so this result relies on the link's structure, domain and "
                     "certificate only. A brand-new scam link can still look clean.")
    elif safe:
        notes.append("This is not a guarantee. Stay careful with links you did not expect.")
    note_html = "".join(f'<p class="note">{escape(n)}</p>' for n in notes)

    st.markdown(
        f'<div class="scan"><div class="head {colour}"><div class="top">'
        f'<div><p class="lbl">URL</p><p class="url">{escape(target["defanged_url"])}</p></div>'
        f'<div><p class="lbl r">Status</p><p class="status">{escape(HEADLINE[cls["threat_type"]])}</p></div>'
        f'</div><p class="summary">{escape(description)}</p></div>'
        f'<div class="rows">{"".join(rows)}</div>{why_html}{note_html}</div>',
        unsafe_allow_html=True)

    stamp = record["case"]["examination_id"][:8]
    d1, d2 = st.columns(2)
    d1.download_button("Download PDF report", build_pdf(record), file_name=f"url-report-{stamp}.pdf",
                       mime="application/pdf", use_container_width=True)
    d2.download_button("Download JSON evidence", json.dumps(record, indent=2, default=str).encode(),
                       file_name=f"url-evidence-{stamp}.json", mime="application/json",
                       use_container_width=True)

    st.subheader("Details")
    tabs = st.tabs(["All indicators"] + [TAB_NAMES.get(n, n) for n in vectors] + ["Evidence"])

    with tabs[0]:
        if a["indicators"]:
            df = pd.DataFrame(a["indicators"])[["check", "detail", "points", "vector"]]
            df.columns = ["Indicator", "Detail", "Points", "Check"]
            st.dataframe(df, hide_index=True, use_container_width=True,
                         column_config={"Detail": st.column_config.TextColumn(width="large")})
        else:
            st.write("No indicators were raised.")
        st.write(f"Phishing evidence score: {cls['phishing_score']} out of 100. "
                 f"Malware evidence score: {cls['malware_score']} out of 100.")
        if cls["evidence"]:
            ev = pd.DataFrame(cls["evidence"])[["type", "reason", "points"]]
            ev.columns = ["Points to", "Evidence", "Weight"]
            st.dataframe(ev, hide_index=True, use_container_width=True)
        st.caption(f"Score bands: 0 to {BENIGN_MAX} benign, {BENIGN_MAX + 1} to {SUSPICIOUS_MAX} suspicious, "
                   f"{SUSPICIOUS_MAX + 1} to 100 malicious.")

    for tab, (name, block) in zip(tabs[1:-1], vectors.items()):
        with tab:
            if block["status"] == "skipped":
                st.write("Skipped. " + block["data"].get("note", ""))
            elif block["status"] == "error":
                st.write("Could not complete. " + block["data"].get("error", ""))
            table = _rows_for(block)
            if not table.empty:
                st.dataframe(table, hide_index=True, use_container_width=True)
            if name == "Threat intel" and block["data"].get("permalink"):
                st.link_button("Open the full VirusTotal report", block["data"]["permalink"])

    with tabs[-1]:
        st.write("SHA-256 hash of the evidence record. Hashing the JSON file again must give the same value.")
        st.code(record["integrity"]["evidence_hash"], language=None)
        st.json(record, expanded=False)

if st.session_state.history:
    with st.expander(f"Links checked this session ({len(st.session_state.history)})"):
        st.dataframe(pd.DataFrame(st.session_state.history), hide_index=True, use_container_width=True)

st.caption(f"{TOOL_NAME}, version {TOOL_VERSION}. Checks the link text, WHOIS, the TLS certificate, "
           "short-link redirects and VirusTotal without loading the page.")

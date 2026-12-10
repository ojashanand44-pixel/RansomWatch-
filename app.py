"""RansomWatch: ransomware threat-intelligence dashboard (Streamlit entry point).

The UI only reads from SQLite. Network calls happen in src/collector.py, and only on a manual
refresh, a due auto-refresh, or an explicit backfill.
"""
from __future__ import annotations

import html
from datetime import datetime, timezone

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from src import alert_engine, group_intelligence as gi, report_generator as rg
from src import investigation_report as ir
from src import ioc_correlator as ic
from src import ioc_investigator as ii
from src import pcap_analyzer as pa
from src import threat_analytics as ta
from src import victim_monitor as vm
from src import vuln_normalizer as vn
from src.collector import Collector, due_for_refresh
from src.config import CHART_COLORWAY, DB_PATH, DISCLAIMER, PALETTE
from src.database import Database
from src.normalizer import UNCLASSIFIED
from src import website_scanner as ws
from src.vuln_collector import VulnCollector

PAGES = ["Overview", "Victim Monitor", "Ransomware Groups", "Threat Analytics",
         "Vulnerability Intelligence", "Threat Investigation", "Threat Alerts",
         "Intelligence Reports", "Website Security Scanner", "Settings"]
def esc(val: Any) -> str:
    if val is None or (not isinstance(val, (list, dict)) and pd.isna(val)):
        return ""
    return html.escape(str(val))

st.set_page_config(page_title="RansomWatch", layout="wide", initial_sidebar_state="expanded")

CSS = f"""
<style>
@import url('https://fonts.googleapis.com/css2?family=Newsreader:opsz,wght@6..72,400;6..72,500&family=Inter:wght@400;500;600&family=JetBrains+Mono:wght@400;500&display=swap');
html, body, [class*="css"], .stApp {{ font-family: 'Inter', -apple-system, 'Helvetica Neue', Arial, sans-serif; }}
h1, h2, h3, .rw-serif {{ font-family: 'Newsreader', Georgia, 'Times New Roman', serif !important; font-weight: 500 !important; letter-spacing: -0.01em; }}
h1 {{ font-size: 2.3rem !important; margin-bottom: .1rem !important; }}
h2 {{ font-size: 1.45rem !important; border-top: 1px solid {PALETTE['border']}; padding-top: 1rem !important; margin-top: 1.6rem !important; }}
h3 {{ font-size: 1.15rem !important; }}
code, .rw-mono {{ font-family: 'JetBrains Mono', ui-monospace, 'SF Mono', Menlo, monospace !important; }}
#MainMenu, footer, [data-testid="stMainMenu"], [data-testid="stToolbarActions"], [data-testid="stStatusWidget"], [data-testid="stDecoration"] {{ display: none !important; }}
header[data-testid="stHeader"] {{ background: transparent !important; pointer-events: none; }}
[data-testid="stExpandSidebarButton"] {{ pointer-events: auto; z-index: 1000; }}
.block-container {{ padding-top: 2.6rem; max-width: 1280px; }}
section[data-testid="stSidebar"] {{ border-right: 1px solid {PALETTE['border']}; }}
.rw-brand {{ font-family: 'Newsreader', Georgia, serif; font-size: 1.7rem; letter-spacing: -0.01em; }}
.rw-brand span {{ color: {PALETTE['accent']}; }}
.rw-tag {{ font-family: 'JetBrains Mono', ui-monospace, monospace; font-size: .68rem; color: {PALETTE['muted']}; text-transform: uppercase; letter-spacing: .08em; }}
section[data-testid="stSidebar"] div[role="radiogroup"] {{ gap: 0; }}
section[data-testid="stSidebar"] div[role="radiogroup"] label {{ padding: .5rem .75rem; border-left: 2px solid transparent; margin: 0; border-radius: 0; width: 100%; }}
section[data-testid="stSidebar"] div[role="radiogroup"] label > div:first-child {{ display: none; }}
section[data-testid="stSidebar"] div[role="radiogroup"] label:has(input:checked) {{ border-left-color: {PALETTE['accent']}; background: {PALETTE['bg']}; }}
section[data-testid="stSidebar"] div[role="radiogroup"] label p {{ font-size: .93rem; }}
.rw-kicker {{ font-family: 'JetBrains Mono', ui-monospace, monospace; font-size: .72rem; color: {PALETTE['accent']}; text-transform: uppercase; letter-spacing: .12em; }}
.rw-sub {{ color: {PALETTE['muted']}; max-width: 62ch; margin-bottom: 1rem; }}
.rw-stat {{ border-top: 1px solid {PALETTE['border']}; padding: .7rem 0 .4rem; }}
.rw-stat-label {{ font-family: 'JetBrains Mono', ui-monospace, monospace; font-size: .68rem; color: {PALETTE['muted']}; text-transform: uppercase; letter-spacing: .08em; }}
.rw-stat-value {{ font-family: 'Newsreader', Georgia, serif; font-size: 2.4rem; line-height: 1.1; }}
.rw-stat-note {{ font-size: .78rem; color: {PALETTE['muted']}; min-height: 1.1rem; }}
.rw-notice {{ border-left: 2px solid {PALETTE['accent2']}; background: {PALETTE['bg2']}; padding: .6rem .9rem; font-size: .85rem; margin: .4rem 0 1rem; }}
.rw-notice.warn {{ border-left-color: {PALETTE['accent']}; }}
.rw-meta {{ font-family: 'JetBrains Mono', ui-monospace, monospace; font-size: .75rem; color: {PALETTE['muted']}; }}
.rw-dl dt {{ font-family: 'JetBrains Mono', ui-monospace, monospace; font-size: .68rem; color: {PALETTE['muted']}; text-transform: uppercase; letter-spacing: .08em; margin-top: .6rem; }}
.rw-dl dd {{ margin: 0; }}
.stButton > button, .stDownloadButton > button {{ border-radius: 2px; border: 1px solid {PALETTE['border']}; background: transparent; }}
.stButton > button:hover, .stDownloadButton > button:hover {{ border-color: {PALETTE['accent']}; color: {PALETTE['accent']}; }}
.stButton > button[kind="primary"] {{ background: {PALETTE['accent']}; border-color: {PALETTE['accent']}; color: {PALETTE['bg']}; }}
[data-testid="stDataFrame"] {{ border: 1px solid {PALETTE['border']}; }}
</style>
"""


# ---------------------------------------------------------------- helpers
def get_db() -> Database:
    return Database(DB_PATH)


def fmt_ts(iso_ts: Any) -> str:
    if iso_ts is None or (not isinstance(iso_ts, (list, dict)) and pd.isna(iso_ts)):
        return "never"
    s = str(iso_ts).strip()
    if not s:
        return "never"
    return s.replace("T", " ").replace("Z", " UTC")


def safe_md_link(label: str, url: str) -> str:
    """Format a Markdown link safely so spaces or parentheses in URLs never break links."""
    clean_url = str(url or "").strip().replace(" ", "%20").replace("(", "%28").replace(")", "%29")
    return f"[{esc(label)}](<{clean_url}>)"


def header(kicker: str, title: str, sub: str = "") -> None:
    st.markdown(f'<div class="rw-kicker">{esc(kicker)}</div>', unsafe_allow_html=True)
    st.title(title)
    if sub:
        st.markdown(f'<div class="rw-sub">{esc(sub)}</div>', unsafe_allow_html=True)


def stat(label: str, value: str, note: str = "") -> None:
    st.markdown(f'<div class="rw-stat"><div class="rw-stat-label">{esc(label)}</div>'
                f'<div class="rw-stat-value">{esc(value)}</div><div class="rw-stat-note">{esc(note)}</div></div>',
                unsafe_allow_html=True)


def notice(text: str, warn: bool = False) -> None:
    st.markdown(f'<div class="rw-notice{" warn" if warn else ""}">{esc(text)}</div>', unsafe_allow_html=True)


def empty_state(text: str) -> None:
    st.markdown(f'<div class="rw-notice">{esc(text)}</div>', unsafe_allow_html=True)


def style_fig(fig: go.Figure, height: int = 300) -> go.Figure:
    fig.update_layout(height=height, margin=dict(l=0, r=0, t=10, b=0), paper_bgcolor="rgba(0,0,0,0)",
                      plot_bgcolor="rgba(0,0,0,0)", colorway=CHART_COLORWAY, showlegend=False,
                      font=dict(family="Inter, Helvetica, Arial, sans-serif", color=PALETTE["text"], size=12),
                      hoverlabel=dict(bgcolor=PALETTE["bg2"], font_color=PALETTE["text"]))
    fig.update_xaxes(gridcolor=PALETTE["border"], linecolor=PALETTE["border"], zeroline=False)
    fig.update_yaxes(gridcolor=PALETTE["border"], linecolor=PALETTE["border"], zeroline=False)
    return fig


def hbar(df: pd.DataFrame, label_col: str, height: int = 300) -> None:
    if df.empty:
        empty_state("No data for the current selection.")
        return
    fig = go.Figure(go.Bar(x=df["count"], y=df[label_col], orientation="h", marker_color=PALETTE["accent"]))
    fig.update_yaxes(autorange="reversed")
    st.plotly_chart(style_fig(fig, height), width="stretch", config={"displayModeBar": False})


def line_chart(df: pd.DataFrame, ma: int | None = None, height: int = 300) -> None:
    if df.empty:
        empty_state("No dated records for the current selection.")
        return
    fig = go.Figure(go.Bar(x=df["period"], y=df["count"], marker_color=PALETTE["border"], name="Reports"))
    if ma and len(df) >= ma:
        fig.add_trace(go.Scatter(x=df["period"], y=df["count"].rolling(ma).mean(), mode="lines",
                                 line=dict(color=PALETTE["accent"], width=2), name=f"{ma}-period average"))
    fig.update_layout(showlegend=bool(ma), legend=dict(orientation="h", y=1.12, x=0))
    st.plotly_chart(style_fig(fig, height).update_layout(showlegend=bool(ma)), width="stretch",
                    config={"displayModeBar": False})
    if ma:
        st.caption(f"Bars: reports per period. Line: {ma}-period moving average.")


def freshness(db: Database) -> dict:
    ok, fail = db.last_collection("success", "victims"), db.last_collection("failed", None)
    age_h = None
    if ok and ok.get("finished_at"):
        done = datetime.strptime(ok["finished_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        age_h = (datetime.now(timezone.utc) - done).total_seconds() / 3600
    return {"ok": ok, "fail": fail, "age_h": age_h,
            "stale": age_h is not None and age_h > db.get_float("stale_threshold_hours")}


def run_refresh(db: Database, trigger: str) -> None:
    with st.spinner("Collecting from the Ransomwhere.org public API..."):
        res = Collector(db).collect(trigger)
    new = res.new_victims
    if res.success:
        st.session_state["flash"] = ("ok", f"Collection complete: {new} new victim record(s)"
                                           f"{' (initial baseline load)' if res.baseline else ''}.")
    elif res.any_success:
        st.session_state["flash"] = ("warn", "Partial collection. " + " | ".join(res.errors()))
    else:
        st.session_state["flash"] = ("warn", "Collection failed; showing previously stored data. "
                                             + " | ".join(res.errors()))


def show_flash() -> None:
    kind, msg = st.session_state.pop("flash", (None, None))
    if msg:
        notice(msg, warn=(kind != "ok"))


def status_banner(db: Database) -> None:
    f = freshness(db)
    if f["stale"]:
        notice(f"Stale data: the last successful collection was {f['age_h']:.1f} hours ago "
               f"(threshold {db.get_float('stale_threshold_hours'):g} h).", warn=True)
    if f["fail"] and (not f["ok"] or f["fail"]["id"] > f["ok"]["id"]):
        notice(f"Latest collection attempt failed at {fmt_ts(f['fail']['finished_at'])}: "
               f"{f['fail']['error_message']}", warn=True)


def render_filters(df: pd.DataFrame, key: str) -> vm.VictimFilters:
    opts = vm.filter_options(df)
    c1, c2 = st.columns([2, 2])
    search = c1.text_input("Search victim name", key=f"{key}_search", placeholder="e.g. hospital")
    start = end = None
    dated = df["discovered"].dropna()
    if len(dated):
        lo, hi = dated.min().date(), dated.max().date()
        picked = c2.date_input("Reported between", value=(lo, hi), min_value=lo, max_value=hi, key=f"{key}_dates")
        if isinstance(picked, (tuple, list)) and len(picked) == 2:
            start, end = picked
    c3, c4, c5 = st.columns(3)
    groups = c3.multiselect("Ransomware group", opts["groups"], key=f"{key}_groups")
    countries = c4.multiselect("Country", opts["countries"], key=f"{key}_countries")
    sectors = c5.multiselect("Industry / sector", opts["sectors"], key=f"{key}_sectors")
    return vm.VictimFilters(search, start, end, groups, countries, sectors)


VICTIM_COLUMNS = {
    "discovered": st.column_config.DatetimeColumn("Reported", format="YYYY-MM-DD HH:mm"),
    "name": "Victim (claimed)", "group_name": "Group", "country": "Country",
    "sector": "Sector", "source": "Source",
}


# ---------------------------------------------------------------- pages
def page_overview(db: Database) -> None:
    header("Threat intelligence", "Overview",
           "Publicly reported ransomware leak-site claims, collected from public intelligence feeds.")
    status_banner(db)
    df, groups = db.victims_df(), db.groups_df()
    if df.empty:
        empty_state("No intelligence collected yet. Use 'Collect now' in the sidebar to fetch public reports "
                    "from the Ransomwhere.org API. Nothing is shown until real data has been stored.")
        return
    notice(DISCLAIMER)
    now = ta.utc_now()
    last7 = df[(df["discovered"] > now - pd.Timedelta(days=7)) & (df["discovered"] <= now)]
    prev7 = df[(df["discovered"] > now - pd.Timedelta(days=14)) & (df["discovered"] <= now - pd.Timedelta(days=7))]
    ok = db.last_collection("success", "victims")
    c = st.columns(4)
    with c[0]:
        stat("Reported victims collected", f"{len(df):,}", "Collected public reports only")
    with c[1]:
        stat("Ransomware groups tracked", f"{len(groups) if len(groups) else df['group_slug'].nunique():,}",
             f"{df['group_slug'].nunique()} with collected reports")
    with c[2]:
        stat("Reported, last 7 days", f"{len(last7):,}", f"{len(prev7)} in the 7 days before")
    with c[3]:
        stat("Added in latest collection", f"{ok['records_new']:,}" if ok else "0",
             fmt_ts(ok["finished_at"]) if ok else "")
    stats_raw = db.get_setting("source_stats")
    if stats_raw:
        import json
        s = json.loads(stats_raw)
        st.markdown(f'<div class="rw-meta">Source-reported totals ({esc(str(s.get("source", "upstream")))}): '
                    f'{s.get("totalVictims", "n/a")} victims, {s.get("totalGroups", "n/a")} groups, '
                    f'updated {esc(str(s.get("lastUpdate", "n/a")))}. The victims endpoint exposes only recent entries, '
                    f'so this dataset is a subset that grows with each collection.</div>', unsafe_allow_html=True)
    l, r = st.columns([3, 2])
    with l:
        st.subheader("Reported activity, last 60 days")
        recent = df[df["discovered"] > now - pd.Timedelta(days=60)]
        line_chart(ta.activity_over_time(recent, "D"), ma=7)
    with r:
        st.subheader("Recent group activity")
        table = gi.build_group_table(groups, df, now).query("last_30_days > 0").head(8)
        if table.empty:
            empty_state("No group activity in the last 30 days.")
        else:
            st.dataframe(table[["group_name", "last_30_days", "victims"]], hide_index=True, width="stretch",
                         column_config={"group_name": "Group", "last_30_days": "30 days", "victims": "Total"})
    l, r = st.columns(2)
    with l:
        st.subheader("Most frequently reported industries")
        hbar(ta.top_counts(df, "sector", 8, (UNCLASSIFIED,)), "sector")
        unclassified = int((df["sector"] == UNCLASSIFIED).sum())
        st.caption(f"{unclassified} record(s) have no sector in the source and are excluded.")
    with r:
        st.subheader("Geographical distribution")
        hbar(ta.top_counts(df, "country", 8), "country")
    st.subheader("Latest reported victims")
    st.dataframe(df.head(12)[list(VICTIM_COLUMNS)], hide_index=True, width="stretch", column_config=VICTIM_COLUMNS)
    news = db.news_df(6)
    if len(news):
        st.subheader("Related reporting")
        for row in news.itertuples():
            pub_name = _clean_val(row.publisher, "unknown source")
            pub_ts = _clean_val(row.published_at, "")
            st.markdown(f"{safe_md_link(row.title, row.link)}  \n<span class='rw-meta'>{esc(pub_name)} "
                        f"· {esc(fmt_ts(pub_ts))}</span>", unsafe_allow_html=True)


def page_victims(db: Database) -> None:
    header("Victim intelligence", "Victim Monitor",
           "Searchable explorer of publicly reported claims. Entries are not confirmed breaches.")
    status_banner(db)
    df = db.victims_df()
    if df.empty:
        empty_state("No victim records stored yet. Run a collection from the sidebar.")
        return
    filters = render_filters(df, "vm")
    view = vm.apply_filters(df, filters)
    last = db.last_collection("success", "victims")
    only_new = st.checkbox("Only records first collected in the latest collection run", key="vm_new",
                           help="Records whose first-seen time is at or after the start of the last successful run.")
    if only_new and last:
        view = vm.added_since(view, last["started_at"])
    st.markdown(f'<div class="rw-meta">{len(view):,} of {len(df):,} records · newest first · '
                f'last collection {esc(fmt_ts(last["finished_at"]) if last else "never")}</div>', unsafe_allow_html=True)
    if view.empty:
        empty_state("No records match these filters.")
        return
    shown = view.head(1000)
    event = st.dataframe(shown[list(VICTIM_COLUMNS)], hide_index=True, width="stretch", height=420,
                         column_config=VICTIM_COLUMNS, on_select="rerun", selection_mode="single-row", key="vm_table")
    if len(view) > 1000:
        st.caption("Showing the newest 1,000 matches. Narrow the filters or use Intelligence Reports to export all.")
    rows = event.selection.rows if event and event.selection else []
    st.subheader("Record details")
    if not rows:
        st.caption("Select a row above to view the full record.")
        return
    rec = shown.iloc[rows[0]]
    atk_ts = _clean_val(rec["attack_date"], "")
    fields = [("Victim (claimed)", _clean_val(rec["name"], "n/a")),
              ("Group", _clean_val(rec["group_name"], "n/a")),
              ("Country", _clean_val(rec["country"], "n/a")),
              ("Sector", _clean_val(rec["sector"], "n/a")),
              ("Reported (UTC)", fmt_ts(rec["discovered_at"])),
              ("Attack date (if reported)", fmt_ts(atk_ts) if atk_ts else "n/a"),
              ("Website (as reported)", _clean_val(rec["website"], "n/a")),
              ("Source", _clean_val(rec["source"], "n/a")),
              ("First collected", fmt_ts(rec["first_seen_at"])),
              ("Last seen in feed", fmt_ts(rec["last_seen_at"]))]
    st.markdown('<dl class="rw-dl">' + "".join(f"<dt>{esc(k)}</dt><dd>{esc(str(v))}</dd>" for k, v in fields) + "</dl>",
                unsafe_allow_html=True)
    vic_desc = _clean_val(rec["description"], "")
    if vic_desc:
        st.markdown(f"**Source description:** {esc(vic_desc)}")
    notice("This is a publicly reported attacker claim and has not been independently verified.")


def page_groups(db: Database) -> None:
    header("Group intelligence", "Ransomware Groups",
           "Groups from the source list, combined with activity in the collected victim records.")
    status_banner(db)
    df, groups = db.victims_df(), db.groups_df()
    table = gi.build_group_table(groups, df)
    if table.empty:
        empty_state("No groups stored yet. Run a collection from the sidebar.")
        return
    c1, c2 = st.columns([3, 1])
    q = c1.text_input("Search groups", key="g_search")
    active_only = c2.checkbox("Active in last 30 days", key="g_active")
    view = table[table["group_name"].str.contains(q, case=False, regex=False)] if q else table
    if active_only:
        view = view[view["last_30_days"] > 0]
    st.markdown(f'<div class="rw-meta">{len(view):,} of {len(table):,} groups</div>', unsafe_allow_html=True)
    st.dataframe(view.drop(columns=["group_slug", "description"]), hide_index=True, width="stretch", height=340,
                 column_config={"group_name": "Group", "victims": "Collected victims", "last_30_days": "Last 30 days",
                                "last_activity": st.column_config.DatetimeColumn("Last reported", format="YYYY-MM-DD"),
                                "top_sector": "Top sector", "top_country": "Top country",
                                "leak_sites": "Leak sites listed", "leak_sites_online": "Reported online"})
    if view.empty:
        empty_state("No groups match.")
        return
    st.subheader("Group profile")
    name = st.selectbox("Select a group", view["group_name"].tolist(), key="g_pick")
    slug = view.loc[view["group_name"] == name, "group_slug"].iloc[0]
    prof = gi.group_profile(slug, groups, df)
    vic = prof["victims"]
    c = st.columns(3)
    with c[0]:
        stat("Collected victim records", f"{len(vic):,}")
    with c[1]:
        stat("Leak sites listed by source", "n/a" if prof["leak_sites"] is None else str(prof["leak_sites"]),
             "" if prof["leak_sites"] is None else f"{prof['leak_sites_online']} reported online")
    with c[2]:
        stat("Most recent report", vic["discovered"].max().strftime("%Y-%m-%d") if len(vic) and vic["discovered"].notna().any() else "n/a")
    prof_desc = _clean_val(prof.get("description"), "")
    st.markdown(esc(prof_desc) if prof_desc else
                '<span class="rw-meta">The source provides no description for this group. RansomWatch does not infer one.</span>',
                unsafe_allow_html=True)
    if prof["profile_links"]:
        st.markdown("**Source reference links:** " + " · ".join(f"[{i + 1}]({u})" for i, u in enumerate(prof["profile_links"])))
    if len(vic):
        l, r = st.columns(2)
        with l:
            st.caption("Reports per week")
            line_chart(ta.activity_over_time(vic, "W"), height=240)
        with r:
            st.caption("Most reported sectors")
            hbar(ta.top_counts(vic, "sector", 6, (UNCLASSIFIED,)), "sector", 240)
        st.dataframe(vic.head(25)[["discovered", "name", "country", "sector"]], hide_index=True, width="stretch",
                     column_config={**VICTIM_COLUMNS})
    st.subheader("Group comparison")
    default = table.head(3)["group_name"].tolist()
    picks = st.multiselect("Compare groups (reports per week)", table["group_name"].tolist(), default=default, key="g_cmp")
    comp = ta.group_activity_over_time(df, picks, "W")
    if comp.empty:
        empty_state("Select at least one group with dated reports.")
    else:
        fig = go.Figure()
        for i, g in enumerate(picks):
            sub = comp[comp["group_name"] == g]
            fig.add_trace(go.Scatter(x=sub["period"], y=sub["count"], mode="lines+markers", name=g,
                                     line=dict(color=CHART_COLORWAY[i % len(CHART_COLORWAY)], width=2)))
        st.plotly_chart(style_fig(fig, 320).update_layout(showlegend=True, legend=dict(orientation="h", y=1.15, x=0)),
                        width="stretch", config={"displayModeBar": False})


def page_analytics(db: Database) -> None:
    header("Threat analysis", "Threat Analytics",
           "Every chart and indicator below responds to the filters. Counts reflect collected public reports.")
    status_banner(db)
    df = db.victims_df()
    if df.empty:
        empty_state("No data to analyse yet. Run a collection from the sidebar.")
        return
    f = vm.apply_filters(df, render_filters(df, "an"))
    cov = ta.data_coverage(f)
    if f.empty:
        empty_state("No records match these filters.")
        return
    if cov["first"] is not None:
        st.markdown(f'<div class="rw-meta">{len(f):,} records · dated {cov["first"]:%Y-%m-%d} to {cov["last"]:%Y-%m-%d} '
                    f'({cov["days"]} days of coverage)</div>', unsafe_allow_html=True)
        if cov["days"] < 21:
            notice("Limited history: trend indicators become more reliable as collections accumulate. "
                   "Use 'Backfill history' in Settings to load earlier months from the upstream feed.", warn=True)
    st.subheader("Activity over time")
    gran = st.radio("Granularity", ["Daily", "Weekly", "Monthly"], horizontal=True, index=1, key="an_gran")
    freq, ma = {"Daily": ("D", 7), "Weekly": ("W", 4), "Monthly": ("MS", None)}[gran]
    line_chart(ta.activity_over_time(f, freq), ma=ma)
    l, r = st.columns(2)
    with l:
        st.subheader("Most reported groups")
        hbar(ta.top_counts(f, "group_name", 10), "group_name", 340)
    with r:
        st.subheader("Most affected industries")
        hbar(ta.top_counts(f, "sector", 10, (UNCLASSIFIED,)), "sector", 340)
    l, r = st.columns(2)
    with l:
        st.subheader("Geographical distribution")
        hbar(ta.top_counts(f, "country", 10), "country", 340)
    with r:
        st.subheader("Monthly comparison")
        monthly = ta.monthly_comparison(f)
        if monthly.empty:
            empty_state("No dated records.")
        else:
            fig = go.Figure(go.Bar(x=monthly["month"], y=monthly["count"], marker_color=PALETTE["accent"]))
            st.plotly_chart(style_fig(fig, 220), width="stretch", config={"displayModeBar": False})
            st.dataframe(monthly.rename(columns={"month": "Month", "count": "Reports", "change": "Change", "change_pct": "Change %"}),
                         hide_index=True, width="stretch")
    st.subheader("Emerging activity indicator")
    window, min_r = db.get_int("emerging_window_days"), db.get_int("emerging_min_reports")
    ratio = db.get_float("emerging_ratio_threshold")
    em = ta.emerging_groups(f, None, window, min_r, ratio)
    flagged = em[em["flagged"]] if len(em) else em
    if len(flagged):
        notice(f"{len(flagged)} group(s) flagged for investigation. Flags are statistical prompts, not confirmed campaigns.", warn=True)
    else:
        notice(f"No group shows a statistically significant increase over the last {window} days.")
    if len(em):
        st.dataframe(em.drop(columns=["flagged"]), hide_index=True, width="stretch", column_config={
            "group_name": "Group", "recent": f"Last {window}d", "previous": f"Prior {window}d", "change": "Change",
            "ratio": "Smoothed ratio", "p_value": "Poisson p", "status": "Status", "level": "Priority"})
    with st.expander("How the indicator is calculated"):
        st.markdown(f"""
For each group, reports in the latest **{window} days** are compared with the **{window} days before**.
The earlier count (plus 0.5, so groups with no earlier reports still have a baseline) is treated as the
expected rate. The Poisson upper-tail probability of seeing the recent count by chance is computed.
A group is flagged only when **all** hold: at least **{min_r}** recent reports, a smoothed ratio of at
least **{ratio:g}x**, and **p < 0.05** (priority High when p < 0.01 and ratio >= 3).
Ordinary fluctuations stay unflagged. A flag means "worth an analyst's attention", never a confirmed
campaign or a verified breach. Thresholds are adjustable in Settings.""")
    st.subheader("Sector targeting shifts (30 days vs prior 30 days)")
    shifts = ta.sector_shift(f)
    if shifts.empty:
        empty_state("Not enough classified reports in both 30-day windows to compare sector shares.")
    else:
        st.dataframe(shifts, hide_index=True, width="stretch", column_config={
            "sector": "Sector", "recent": "Recent", "previous": "Prior", "recent_share": "Recent share %",
            "previous_share": "Prior share %", "change_pp": "Change (pp)", "flagged": "Flagged"})
        st.caption("Flagged when a sector has at least 5 recent reports and its share of classified reports moved by 10+ percentage points.")


def page_alerts(db: Database) -> None:
    header("Automated alerts", "Threat Alerts",
           "Rule-based alerts generated from stored data. Each event is raised once.")
    status_banner(db)
    alerts = db.alerts_df()
    c1, c2 = st.columns([3, 1])
    if c2.button("Run rule checks now", help="Re-evaluate activity and staleness rules against stored data (no network)."):
        n = alert_engine.activity_alerts(db) + int(alert_engine.stale_feed_alert(db))
        st.session_state["flash"] = ("ok", f"Rule check complete: {n} new alert(s).")
        st.rerun()
    show_flash()
    if alerts.empty:
        empty_state("No alerts yet. Alerts appear after collections detect new records, failures or unusual activity.")
        return
    alerts["type"] = alerts["alert_type"].map(alert_engine.ALERT_TYPES).fillna(alerts["alert_type"])
    alerts["Reviewed"] = alerts["reviewed"].astype(bool)
    f1, f2, f3 = st.columns(3)
    status = f1.radio("Status", ["Unreviewed", "All", "Reviewed"], horizontal=True, key="al_status")
    sev = f2.multiselect("Severity", ["High", "Medium", "Low"], key="al_sev")
    typ = f3.multiselect("Type", sorted(alerts["type"].unique()), key="al_type")
    view = alerts
    if status == "Unreviewed":
        view = view[~view["Reviewed"]]
    elif status == "Reviewed":
        view = view[view["Reviewed"]]
    if sev:
        view = view[view["severity"].isin(sev)]
    if typ:
        view = view[view["type"].isin(typ)]
    st.markdown(f'<div class="rw-meta">{int((~alerts["Reviewed"]).sum())} unreviewed · {len(alerts)} total · '
                f'{len(view)} shown</div>', unsafe_allow_html=True)
    if view.empty:
        empty_state("No alerts match this view.")
        return
    shown = view.reset_index(drop=True)
    event = st.dataframe(shown[["created_at", "severity", "type", "title", "Reviewed", "message"]], hide_index=True,
                         width="stretch", height=420, on_select="rerun", selection_mode="multi-row", key="al_table",
                         column_config={"created_at": "Created (UTC)", "severity": "Severity", "type": "Type",
                                        "title": "Alert", "message": st.column_config.TextColumn("Details", width="large")})
    picked = event.selection.rows if event and event.selection else []
    b1, b2, _ = st.columns([1, 1, 3])
    if b1.button("Mark selected reviewed", disabled=not picked):
        db.mark_alerts_reviewed([int(shown.loc[i, "id"]) for i in picked])
        st.rerun()
    if b2.button("Mark all shown reviewed"):
        db.mark_alerts_reviewed([int(i) for i in shown.loc[~shown["Reviewed"], "id"]])
        st.rerun()


def page_reports(db: Database) -> None:
    header("Intelligence reports", "Intelligence Reports",
           "Export collected intelligence. Every file carries source, collection and export timestamps.")
    df, groups, alerts = db.victims_df(), db.groups_df(), db.alerts_df()
    ok = db.last_collection("success", "victims")
    collected = ok["finished_at"] if ok else None
    notice(DISCLAIMER)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M")
    st.subheader("Victim records")
    if df.empty:
        empty_state("No victim records to export yet.")
    else:
        flt = vm.apply_filters(df, render_filters(df, "rp"))
        c1, c2 = st.columns(2)
        c1.download_button(f"Download filtered victims ({len(flt):,} rows)", rg.victims_csv(flt, collected),
                           f"ransomwatch-victims-filtered-{stamp}.csv", "text/csv", disabled=flt.empty)
        c2.download_button(f"Download all victims ({len(df):,} rows)", rg.victims_csv(df, collected),
                           f"ransomwatch-victims-all-{stamp}.csv", "text/csv")
    st.subheader("Groups and alerts")
    c1, c2 = st.columns(2)
    table = gi.build_group_table(groups, df)
    c1.download_button(f"Download group intelligence ({len(table):,} rows)", rg.groups_csv(table, collected),
                       f"ransomwatch-groups-{stamp}.csv", "text/csv", disabled=table.empty)
    c2.download_button(f"Download alert history ({len(alerts):,} rows)", rg.alerts_csv(alerts, collected),
                       f"ransomwatch-alerts-{stamp}.csv", "text/csv", disabled=alerts.empty)
    st.subheader("Recent activity summary")
    days = st.radio("Window", [7, 14, 30], horizontal=True, format_func=lambda d: f"Last {d} days", key="rp_days")
    if df.empty:
        empty_state("A summary needs collected data.")
        return
    summary = rg.activity_summary(df, days, collected)
    with st.expander("Preview summary", expanded=True):
        st.markdown(summary)
    st.download_button("Download summary (Markdown)", summary, f"ransomwatch-summary-{days}d-{stamp}.md", "text/markdown")


def page_settings(db: Database) -> None:
    header("Configuration", "Settings", "Collection schedule, alert thresholds, data sources and logs.")
    show_flash()
    st.subheader("Collection and thresholds")
    with st.form("settings"):
        c1, c2, c3 = st.columns(3)
        auto = c1.checkbox("Automatic refresh", value=db.get_bool("auto_refresh_enabled"))
        interval = c2.number_input("Refresh interval (hours)", 1, 168, db.get_int("refresh_interval_hours"))
        stale = c3.number_input("Stale after (hours)", 1, 720, db.get_int("stale_threshold_hours"))
        c4, c5, c6 = st.columns(3)
        window = c4.number_input("Emerging window (days)", 3, 30, db.get_int("emerging_window_days"))
        min_r = c5.number_input("Minimum recent reports", 2, 50, db.get_int("emerging_min_reports"))
        ratio = c6.number_input("Minimum ratio", 1.2, 10.0, db.get_float("emerging_ratio_threshold"), step=0.1)
        timeout = st.number_input("Request timeout (seconds)", 3, 120, db.get_int("request_timeout_seconds"))
        if st.form_submit_button("Save settings", type="primary"):
            for k, v in {"auto_refresh_enabled": str(auto).lower(), "refresh_interval_hours": interval,
                         "stale_threshold_hours": stale, "emerging_window_days": window,
                         "emerging_min_reports": min_r, "emerging_ratio_threshold": ratio,
                         "request_timeout_seconds": timeout}.items():
                db.set_setting(k, v)
            st.session_state["flash"] = ("ok", "Settings saved.")
            st.rerun()
    st.caption("Auto-refresh runs when the app is open and the interval has elapsed. For unattended collection "
               "use `python -m src.collector --loop` or schedule `python -m src.collector --once` with cron/launchd.")
    st.subheader("Historical backfill")
    months = st.number_input("Months to load", 1, 12, db.get_int("backfill_months"), key="bf_months")
    st.caption("The Ransomwhere.org victims endpoint returns only the latest 100 entries. Backfill loads earlier months from "
               "ransomware.live API v2, the upstream feed Ransomwhere.org is built on. No per-victim alerts are raised for history.")
    if st.button("Backfill history"):
        with st.spinner("Loading history from ransomware.live..."):
            res = Collector(db).backfill_history(int(months))
        st.session_state["flash"] = ("ok" if res.any_success else "warn",
                                     f"Backfill finished: {sum(s.new for s in res.steps)} new record(s)."
                                     + (" Errors: " + " | ".join(res.errors()) if res.errors() else ""))
        st.rerun()
    st.subheader("Data sources")
    st.dataframe(pd.DataFrame([
        ["Ransomwhere.org API", "https://ransomwhere.org/api/{stats,victims,groups,news}", "Primary: victims, groups, news, source stats"],
        ["ransomware.live API v2", "https://api.ransomware.live/v2/victims/{year}/{month}", "Optional: historical backfill only"],
        ["CISA KEV", "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", "Known Exploited Vulnerabilities catalog"],
        ["NVD CVE API v2", "https://services.nvd.nist.gov/rest/json/cves/2.0", "CVE metadata, CVSS scores, affected CPE versions"],
        ["FIRST EPSS API", "https://api.first.org/data/v1/epss", "30-day exploitation probability enrichment"]],
        columns=["Source", "Endpoint", "Purpose"]), hide_index=True, width="stretch")
    st.subheader("Collection logs")
    logs = db.logs_df(100)
    if logs.empty:
        empty_state("No collections have run yet.")
    else:
        st.dataframe(logs[["started_at", "finished_at", "trigger_type", "endpoint", "status", "records_fetched",
                           "records_new", "error_message"]], hide_index=True, width="stretch", height=300)
    st.markdown(f'<div class="rw-meta">Database: {esc(str(DB_PATH))} · victims {db.count("victims")} · groups '
                f'{db.count("ransomware_groups")} · alerts {db.count("alerts")} · '
                f'vulnerabilities {db.count("vulnerabilities")} · investigations {db.count("investigations")} · '
                f'pcaps {db.count("pcap_analyses")}</div>', unsafe_allow_html=True)


def _fmt_cvss(score: Any, severity: Any) -> str:
    if score is None or pd.isna(score):
        return "Missing"
    sev = str(severity).upper() if severity else "UNKNOWN"
    return f"{float(score):.1f} ({sev})"


def _fmt_epss(score: Any) -> str:
    if score is None or pd.isna(score):
        return "Missing"
    return f"{float(score) * 100:.2f}%"


def _clean_val(val: Any, default: str = "Missing") -> str:
    if val is None or (not isinstance(val, (list, dict)) and pd.isna(val)):
        return default
    s = str(val).strip()
    return s if s else default


def page_vulnerabilities(db: Database) -> None:
    header("Vulnerability intelligence", "Vulnerability Intelligence",
           "Public vulnerability intelligence from CISA KEV, NVD CVE API v2, and FIRST EPSS API.")
    if st.button("Sync vulnerabilities", type="primary", key="vuln_sync_btn"):
        with st.spinner("Syncing CISA KEV, NVD CVE API v2, and FIRST EPSS..."):
            res = VulnCollector(db).collect_all("manual")
        total_new = sum(s.new for s in res.steps)
        total_upd = sum(s.updated for s in res.steps)
        if res.success:
            st.session_state["flash"] = ("ok", f"Vulnerability sync complete: {total_new} new, {total_upd} updated.")
        elif res.any_success:
            st.session_state["flash"] = ("warn", f"Partial sync ({total_new} new, {total_upd} updated). "
                                                 + " | ".join(res.errors()))
        else:
            st.session_state["flash"] = ("warn", "Vulnerability sync failed: " + " | ".join(res.errors()))
        st.rerun()

    sync_parts = []
    for ep, label in [("cisa_kev", "CISA KEV"), ("nvd_cve", "NVD CVE"), ("first_epss", "FIRST EPSS")]:
        ok = db.last_collection("success", ep)
        fail = db.last_collection("failed", ep)
        ts = fmt_ts(ok["finished_at"]) if ok and ok.get("finished_at") else "never"
        err = f" (last error: {fail['error_message'][:60]})" if fail and fail.get("error_message") else ""
        sync_parts.append(f"{label}: {ts}{err}")
    st.markdown(f'<div class="rw-meta">Last sync — {" · ".join(esc(p) for p in sync_parts)}</div>',
                unsafe_allow_html=True)

    df = db.vulnerabilities_df()
    if df.empty:
        empty_state("No vulnerabilities collected yet. Click 'Sync vulnerabilities' above to load CISA KEV, NVD CVE, and EPSS records.")
        return

    notice("Prioritization signals are shown separately: CVSS measures technical severity (not exploitation), "
           "CISA KEV indicates known exploitation, and FIRST EPSS estimates exploitation probability (it does not prove exploitation).")

    total_cves = len(df)
    crit_high = int(df["cvss_severity"].isin(["CRITICAL", "HIGH"]).sum())
    kev_total = int((df["kev_status"] == 1).sum())
    epss_present = int(df["epss_score"].notna().sum())

    m_cols = st.columns(4)
    with m_cols[0]:
        stat("Stored CVEs", f"{total_cves:,}", "Unique CVE records")
    with m_cols[1]:
        stat("Critical & High", f"{crit_high:,}", "By CVSS severity")
    with m_cols[2]:
        stat("CISA KEV", f"{kev_total:,}", "Known exploited catalog")
    with m_cols[3]:
        stat("EPSS enriched", f"{epss_present:,}", f"Missing EPSS: {total_cves - epss_present:,}")

    f1, f2, f3, f4, f5 = st.columns([2, 1.3, 1.1, 1.2, 1.4])
    query = f1.text_input("Search CVE, vendor, or product", placeholder="e.g. CVE-2024-", key="vuln_q")
    sev_filter = f2.multiselect("CVSS severity", ["CRITICAL", "HIGH", "MEDIUM", "LOW", "Missing"], key="vuln_sev")
    kev_filter = f3.selectbox("KEV status", ["All", "KEV only", "Non-KEV"], key="vuln_kev")
    date_filter = f4.selectbox("Published", ["All", "Last 7 days", "Last 30 days", "Last 90 days"], key="vuln_days")
    view_mode = f5.selectbox(
        "View",
        ["Latest published", "Critical & High", "Known Exploited (KEV)", "EPSS priority"],
        key="vuln_view",
    )

    filtered = df.copy()
    if query.strip():
        q = query.strip().casefold()
        mask = (
            filtered["cve_id"].fillna("").str.casefold().str.contains(q, regex=False)
            | filtered["vendor"].fillna("").str.casefold().str.contains(q, regex=False)
            | filtered["product"].fillna("").str.casefold().str.contains(q, regex=False)
        )
        filtered = filtered[mask]

    if sev_filter:
        want_missing = "Missing" in sev_filter
        named = [s for s in sev_filter if s != "Missing"]
        sev_mask = filtered["cvss_severity"].isin(named)
        if want_missing:
            sev_mask = sev_mask | filtered["cvss_severity"].isna()
        filtered = filtered[sev_mask]

    if kev_filter == "KEV only":
        filtered = filtered[filtered["kev_status"] == 1]
    elif kev_filter == "Non-KEV":
        filtered = filtered[filtered["kev_status"] == 0]

    if date_filter != "All":
        days_map = {"Last 7 days": 7, "Last 30 days": 30, "Last 90 days": 90}
        cutoff = pd.Timestamp.now(tz="UTC") - pd.Timedelta(days=days_map[date_filter])
        filtered = filtered[filtered["published"].notna() & (filtered["published"] >= cutoff)]

    if view_mode == "Critical & High":
        filtered = filtered[filtered["cvss_severity"].isin(["CRITICAL", "HIGH"])].sort_values(
            by=["cvss_score", "published_at"], ascending=[False, False], na_position="last"
        )
    elif view_mode == "Known Exploited (KEV)":
        filtered = filtered[filtered["kev_status"] == 1].sort_values(
            by=["kev_date_added", "epss_score"], ascending=[False, False], na_position="last"
        )
    elif view_mode == "EPSS priority":
        filtered = filtered.sort_values(
            by=["epss_score", "kev_status", "published_at"], ascending=[False, False, False], na_position="last"
        )
    else:
        filtered = filtered.sort_values(by=["published_at", "last_seen_at"], ascending=[False, False], na_position="last")

    st.markdown(f'<div class="rw-meta">{len(filtered):,} of {total_cves:,} records</div>', unsafe_allow_html=True)
    if filtered.empty:
        empty_state("No vulnerabilities match these filters.")
        return

    shown = filtered.head(500).reset_index(drop=True)
    table_df = pd.DataFrame([
        {
            "CVE ID": r["cve_id"],
            "Vendor": _clean_val(r["vendor"]),
            "Product": _clean_val(r["product"]),
            "CVSS": _fmt_cvss(r["cvss_score"], r["cvss_severity"]),
            "KEV": "Yes" if r["kev_status"] == 1 else "No",
            "EPSS": _fmt_epss(r["epss_score"]),
            "Published": _clean_val(r["published_at"])[:10],
            "Completeness": f"{vn.data_completeness(r.to_dict())[0]}/{vn.data_completeness(r.to_dict())[1]}",
        }
        for _, r in shown.iterrows()
    ])
    event = st.dataframe(table_df, hide_index=True, width="stretch", height=400,
                         on_select="rerun", selection_mode="single-row", key="vuln_table")

    rows = event.selection.rows if event and event.selection else []
    st.subheader("Vulnerability details")
    if not rows:
        if len(shown) == 1:
            rows = [0]
        else:
            st.caption("Select a row above to inspect the full record.")
            return

    rec = shown.iloc[rows[0]].to_dict()
    present, total_f, missing_fields = vn.data_completeness(rec)
    pub_val = _clean_val(rec.get("published_at"), "")
    mod_val = _clean_val(rec.get("last_modified_at"), "")
    fields = [
        ("CVE ID", rec["cve_id"]),
        ("Vendor", _clean_val(rec.get("vendor"))),
        ("Product", _clean_val(rec.get("product"))),
        ("CVSS signal", _fmt_cvss(rec.get("cvss_score"), rec.get("cvss_severity"))),
        ("CISA KEV", "Listed" if rec.get("kev_status") == 1 else "Not listed"),
        ("EPSS probability", _fmt_epss(rec.get("epss_score"))),
        ("Published (UTC)", fmt_ts(pub_val) if pub_val else "Missing"),
        ("Last modified (UTC)", fmt_ts(mod_val) if mod_val else "Missing"),
        ("Data completeness", f"{present}/{total_f} fields" + (f" (missing: {', '.join(missing_fields)})" if missing_fields else "")),
        ("Sources", ", ".join(rec.get("sources") or []) or "Unknown"),
    ]
    st.markdown('<dl class="rw-dl">' + "".join(f"<dt>{esc(k)}</dt><dd>{esc(str(v))}</dd>" for k, v in fields) + "</dl>",
                unsafe_allow_html=True)
    st.markdown(f"**Description:** {esc(_clean_val(rec.get('description'), 'No description provided by upstream sources.'))}")

    if rec.get("kev_status") == 1:
        notice(f"CISA KEV — {_clean_val(rec.get('kev_name'), rec['cve_id'])} · "
               f"Added: {_clean_val(rec.get('kev_date_added'))} · "
               f"Due: {_clean_val(rec.get('kev_due_date'))} · "
               f"Ransomware use: {_clean_val(rec.get('kev_ransomware_use'), 'Unknown')}",
               warn=True)

    affected = rec.get("affected_versions") or []
    if affected:
        st.markdown("**Affected software versions (NVD CPE)**")
        for ver in affected[:15]:
            st.markdown(f"- `{esc(str(ver))}`")

    st.markdown("**Why this vulnerability matters**")
    for note in vn.explain_vulnerability_importance(rec):
        st.markdown(f"- {esc(note)}")

    corr = ic.correlate_query(db, rec["cve_id"])
    if corr["relationships"]:
        st.markdown("**Correlated intelligence**")
        st.dataframe(pd.DataFrame(corr["relationships"]), hide_index=True, width="stretch")

    links = rec.get("source_links") or []
    if links:
        st.markdown("**Original advisory & source links**")
        for lnk in links[:10]:
            st.markdown(f"- {safe_md_link(lnk.get('label', 'Advisory'), lnk['url'])}")


def _secrets_api_keys() -> dict[str, str]:
    """Read optional API keys from st.secrets without exposing them."""
    out: dict[str, str] = {}
    try:
        for env_name, key_name in [
            ("VIRUSTOTAL_API_KEY", "virustotal"),
            ("ABUSEIPDB_API_KEY", "abuseipdb"),
            ("OTX_API_KEY", "otx"),
        ]:
            if env_name in st.secrets:
                out[key_name] = str(st.secrets[env_name])
    except Exception:
        pass
    return ii.configured_api_keys(out)


def page_investigation(db: Database) -> None:
    header("Cyber threat investigation", "Threat Investigation",
           "Investigate public IPs and domains, inspect PCAP captures, correlate indicators, and export case reports.")

    t_ioc, t_pcap, t_corr, t_rep = st.tabs([
        "IP & Domain Lookup", "PCAP Traffic", "IOC Correlation", "Investigation Reports"
    ])

    with t_ioc:
        keys = _secrets_api_keys()
        key_status = " · ".join(
            f"{name}: {'configured' if keys[k] else 'not set'}"
            for k, name in [("virustotal", "VirusTotal"), ("abuseipdb", "AbuseIPDB"), ("otx", "OTX")]
        )
        st.markdown(f'<div class="rw-meta">API keys (env / secrets) — {esc(key_status)}</div>', unsafe_allow_html=True)

        raw_ind = st.text_input("Public IP address or domain", placeholder="e.g. 93.184.216.34 or example.com", key="ioc_input")
        if st.button("Investigate indicator", type="primary", key="ioc_submit"):
            try:
                with st.spinner("Querying DNS, RDAP, geolocation, and reputation sources..."):
                    st.session_state["ioc_result"] = ii.investigate_indicator(raw_ind, db=db, api_keys=keys)
            except ii.IndicatorValidationError as exc:
                notice(str(exc), warn=True)

        inv_res = st.session_state.get("ioc_result")
        if inv_res:
            c = st.columns(4)
            with c[0]:
                stat("Indicator", inv_res["indicator"], inv_res["indicator_type"].upper())
            with c[1]:
                stat("Risk assessment", inv_res["risk_level"], "Multi-source evaluation")
            with c[2]:
                stat("Confidence", inv_res["confidence"], "Corroboration level")
            with c[3]:
                stat("Sources with data", str(len(inv_res["sources_used"])), fmt_ts(inv_res["created_at"]))

            notice(inv_res["summary"], warn=inv_res["risk_level"] in ("Medium", "High"))

            dns = inv_res.get("dns") or {}
            geo = inv_res.get("geo") or {}
            whois = inv_res.get("whois") or {}
            meta_fields = [
                ("DNS IPv4", ", ".join(dns.get("ipv4", [])) or "n/a"),
                ("DNS IPv6", ", ".join(dns.get("ipv6", [])) or "n/a"),
                ("Reverse PTR", dns.get("ptr") or "n/a"),
                ("Location / ASN", " · ".join(str(x) for x in [geo.get("country"), geo.get("city"), f"AS{geo['asn']}" if geo.get("asn") else None, geo.get("org")] if x) or "n/a"),
                ("RDAP / WHOIS", " · ".join(str(x) for x in [whois.get("name"), whois.get("registrar"), whois.get("registered")] if x) or "n/a"),
            ]
            st.markdown('<dl class="rw-dl">' + "".join(f"<dt>{esc(k)}</dt><dd>{esc(str(v))}</dd>" for k, v in meta_fields) + "</dl>",
                        unsafe_allow_html=True)

            st.subheader("Source evidence")
            st.dataframe(pd.DataFrame([
                {"Provenance": e.get("provenance", "LIVE SOURCE" if e["status"] == "ok" else "SOURCE UNAVAILABLE"),
                 "Source": e["source"], "Status": e["status"], "Malicious": e.get("malicious_count", 0),
                 "Suspicious": e.get("suspicious_count", 0), "Summary": e["summary"],
                 "Reference": e.get("url") or None}
                for e in inv_res.get("evidence", [])
            ]), hide_index=True, width="stretch",
                column_config={"Reference": st.column_config.LinkColumn("Reference")})

            st.subheader("Recommended defensive actions")
            for rec in inv_res.get("recommendations", []):
                st.markdown(f"- {esc(rec)}")

        st.subheader("Investigation history")
        hist = db.investigations_df(50)
        if hist.empty:
            empty_state("No IP or domain investigations recorded yet.")
        else:
            st.dataframe(hist[["created_at", "indicator", "indicator_type", "risk_level", "confidence", "summary"]],
                         hide_index=True, width="stretch",
                         column_config={"created_at": "Time (UTC)", "indicator": "Indicator", "indicator_type": "Type",
                                        "risk_level": "Risk", "confidence": "Confidence", "summary": "Summary"})

    with t_pcap:
        notice("Defensive offline inspection only. Uploaded PCAP files are never executed and traffic is never blocked automatically.")
        uploaded = st.file_uploader("Upload PCAP or PCAPNG capture", type=["pcap", "pcapng"], key="pcap_upload")
        if uploaded is not None and st.button("Analyze PCAP", type="primary", key="pcap_analyze_btn"):
            try:
                with st.spinner("Parsing packets, DNS queries, and connections..."):
                    st.session_state["pcap_result"] = pa.analyze_pcap_bytes(uploaded.getvalue(), uploaded.name, db=db)
            except pa.PcapValidationError as exc:
                notice(str(exc), warn=True)

        pc_res = st.session_state.get("pcap_result")
        if pc_res:
            c = st.columns(4)
            with c[0]:
                stat("Packets parsed", f"{pc_res['packet_count']:,}", pc_res["filename"])
            with c[1]:
                stat("Unique IPs", f"{len(pc_res['unique_ips']):,}", f"Public destinations: {len(pc_res['public_destinations'])}")
            with c[2]:
                stat("DNS queries", f"{len(pc_res['dns_queries']):,}", "Distinct queried names")
            with c[3]:
                stat("Findings", f"{len(pc_res['findings']):,}", f"Correlations: {len(pc_res['correlations'])}")

            if pc_res["findings"]:
                st.subheader("Traffic findings")
                st.dataframe(pd.DataFrame(pc_res["findings"]), hide_index=True, width="stretch")
            if pc_res["correlations"]:
                st.subheader("Threat-intelligence correlations")
                st.dataframe(pd.DataFrame(pc_res["correlations"]), hide_index=True, width="stretch")
            if pc_res["dns_queries"]:
                st.subheader("DNS queries")
                st.dataframe(pd.DataFrame(pc_res["dns_queries"]), hide_index=True, width="stretch")
            if pc_res["connections"]:
                st.subheader("Connections")
                st.dataframe(pd.DataFrame(pc_res["connections"][:200]), hide_index=True, width="stretch")

        st.subheader("PCAP analysis history")
        pcap_hist = db.pcap_analyses_df(25)
        if pcap_hist.empty:
            empty_state("No PCAP captures analyzed yet.")
        else:
            st.dataframe(pcap_hist[["created_at", "filename", "packet_count"]], hide_index=True, width="stretch",
                         column_config={"created_at": "Time (UTC)", "filename": "File", "packet_count": "Packets"})

    with t_corr:
        corr_q = st.text_input("Correlate IP, domain, CVE, vendor, ransomware group, or victim",
                               placeholder="e.g. CVE-2024- or 93.184.216.34 or akira", key="corr_q")
        if corr_q.strip():
            corr_res = ic.correlate_query(db, corr_q)
            rels = corr_res["relationships"]
            cov = corr_res.get("source_coverage") or {}
            cov_txt = " · ".join(f"{k.replace('_', ' ')}: {v}" for k, v in cov.items()) if cov else ""
            if cov_txt:
                st.markdown(f'<div class="rw-meta">Local data checked — {esc(cov_txt)}</div>', unsafe_allow_html=True)
            if corr_res["status"] in ("data_not_collected", "error", "invalid_input"):
                notice(corr_res["status_message"], warn=True)
            elif not rels:
                empty_state(corr_res["status_message"])
            else:
                st.markdown(f'<div class="rw-meta">{esc(corr_res["status_message"])}</div>', unsafe_allow_html=True)
                rel_df = pd.DataFrame(rels)
                rel_df["source_url"] = rel_df["source_url"].apply(lambda u: u if u else None)
                st.dataframe(rel_df, hide_index=True, width="stretch",
                             column_config={
                                 "provenance": "Provenance",
                                 "source_entity": "Source", "source_type": "Type", "relation": "Relation",
                                 "target_entity": "Target", "target_type": "Target Type",
                                 "evidence_source": "Original Source",
                                 "record_id": "Record ID",
                                 "last_collected_at": "Last Collected (UTC)",
                                 "source_url": st.column_config.LinkColumn("Source URL"),
                                 "timestamp": "Record Time (UTC)",
                                 "confidence": "Confidence",
                                 "evidence": st.column_config.TextColumn("Supporting evidence", width="large"),
                             })
        else:
            empty_state("Enter an indicator or entity above to inspect evidence-backed relationships across investigations, PCAPs, CVEs, victims, groups, news, and alerts.")

        st.subheader("Source health & data provenance")
        live_probe = st.button("Verify live API connectivity", key="corr_live_probe")
        if live_probe:
            with st.spinner("Probing external intelligence endpoints..."):
                st.session_state["source_health_rows"] = ic.get_source_health(db, api_keys=_secrets_api_keys(), live_probe=True)
        health_rows = st.session_state.get("source_health_rows") or ic.get_source_health(db, api_keys=_secrets_api_keys(), live_probe=False)
        health_df = pd.DataFrame(health_rows)
        health_df["source_url"] = health_df["source_url"].apply(lambda u: u if u else None)
        st.dataframe(health_df, hide_index=True, width="stretch",
                     column_config={
                         "source": "Source",
                         "provenance": "Provenance",
                         "api_status": "API / Collection Status",
                         "credentials_required": "Credentials Required",
                         "last_success": "Last Success (UTC)",
                         "last_failure": "Last Failure",
                         "record_count": "Stored Records",
                         "source_url": st.column_config.LinkColumn("Source URL"),
                     })

    with t_rep:
        invs_df = db.investigations_df(25)
        pcaps_df = db.pcap_analyses_df(10)
        rep_title = st.text_input("Report title", value="RansomWatch Threat Investigation Report", key="rep_title")
        rep_overview = st.text_area("Investigation overview",
                                    value="Summary of indicators, network captures, and correlated findings investigated in RansomWatch.",
                                    key="rep_overview")
        rep_corr_q = st.text_input("Optional correlation query to include", placeholder="e.g. example.com or CVE-2024-...", key="rep_corr_q")

        sel_invs = invs_df.head(10).to_dict(orient="records") if not invs_df.empty else []
        sel_pcaps = pcaps_df.head(5).to_dict(orient="records") if not pcaps_df.empty else []
        sel_corrs = ic.correlate_query(db, rep_corr_q)["relationships"] if rep_corr_q.strip() else []

        report = ir.build_investigation_report(
            title=rep_title,
            overview=rep_overview,
            investigations=sel_invs,
            pcap_analyses=sel_pcaps,
            correlations=sel_corrs,
        )
        st.markdown(f'<div class="rw-meta">Included: {len(sel_invs)} investigation(s) · {len(sel_pcaps)} PCAP(s) · '
                    f'{len(sel_corrs)} correlation(s) · Risk: {esc(report["risk_assessment"])} · '
                    f'Confidence: {esc(report["confidence_level"])}</div>', unsafe_allow_html=True)

        stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M")
        c1, c2 = st.columns(2)
        c1.download_button("Download Investigation Report (JSON)", ir.investigation_report_json(report),
                           f"ransomwatch-investigation-{stamp}.json", "application/json", width="stretch")
        c2.download_button("Download Investigation Report (PDF)", ir.investigation_report_pdf(report),
                           f"ransomwatch-investigation-{stamp}.pdf", "application/pdf", width="stretch")


def page_scanner(_db: Database) -> None:
    header("Configuration checker", "Website Security Scanner",
           "Non-invasive public configuration check for HTTPS, TLS certificates, security headers, DNS and server headers.")
    notice("Only scan websites you own or have explicit permission to assess. "
           "This is a basic local configuration checker, not a full vulnerability assessment tool.", warn=True)

    target_url = st.text_input("Target URL", placeholder="https://example.com", key="scanner_url")
    submitted = st.button("Scan website", type="primary", key="scanner_submit")

    if submitted:
        with st.spinner("Running non-invasive configuration checks..."):
            st.session_state["scanner_result"] = ws.scan_website(target_url)

    result = st.session_state.get("scanner_result")
    if not result:
        empty_state("Enter a public http:// or https:// URL above and click 'Scan website' to inspect its configuration.")
        return

    checks = result.get("checks", [])
    st.markdown(
        f'<div class="rw-meta">Target: {esc(result.get("target") or "n/a")} · '
        f'Scanned: {esc(fmt_ts(result.get("timestamp")))} · Status: {esc(result.get("status", "unknown"))}</div>',
        unsafe_allow_html=True,
    )

    passed = sum(1 for c in checks if c["status"] == "pass")
    warnings = sum(1 for c in checks if c["status"] == "warning")
    infos = sum(1 for c in checks if c["status"] == "info")
    errors = sum(1 for c in checks if c["status"] == "error")

    cols = st.columns(4)
    with cols[0]:
        stat("Passed", str(passed), "Configured as expected")
    with cols[1]:
        stat("Missing / warnings", str(warnings), "Hardening opportunities")
    with cols[2]:
        stat("Informational", str(infos), "DNS, server & context")
    with cols[3]:
        stat("Errors", str(errors), "Blocked, TLS or network errors")

    st.subheader("Checks")
    rows = [
        {
            "Category": c["category"],
            "Check": c["name"],
            "Status": c["status"],
            "Observed": c.get("observed_value") or "—",
            "Details": c["details"],
        }
        for c in checks
    ]
    st.dataframe(pd.DataFrame(rows), hide_index=True, width="stretch",
                 column_config={"Details": st.column_config.TextColumn("Details", width="large")})

    recs = [c for c in checks if c.get("recommendation")]
    if recs:
        st.subheader("Recommendations")
        for item in recs:
            st.markdown(f"- **{esc(item['name'])}** ({esc(item['category'])}): {esc(item['recommendation'])}")


# ---------------------------------------------------------------- shell
def main() -> None:
    st.markdown(CSS, unsafe_allow_html=True)
    db = get_db()
    if due_for_refresh(db):
        run_refresh(db, "auto")
    with st.sidebar:
        st.markdown('<div class="rw-brand">Ransom<span>Watch</span></div>'
                    '<div class="rw-tag">Ransomware threat intelligence</div>', unsafe_allow_html=True)
        st.write("")
        page = st.radio("Navigation", PAGES, label_visibility="collapsed", key="nav")
        st.divider()
        if st.button("Collect now", type="primary", width="stretch"):
            run_refresh(db, "manual")
            st.rerun()
        f = freshness(db)
        st.markdown(f'<div class="rw-meta">Last success<br>{esc(fmt_ts(f["ok"]["finished_at"]) if f["ok"] else "never")}'
                    f'<br><br>Last failure<br>{esc(fmt_ts(f["fail"]["finished_at"]) if f["fail"] else "none")}</div>',
                    unsafe_allow_html=True)
        unreviewed = int((db.alerts_df()["reviewed"] == 0).sum())
        st.markdown(f'<div class="rw-meta"><br>Unreviewed alerts: {unreviewed}</div>', unsafe_allow_html=True)
    if page != "Threat Alerts" and page != "Settings":
        show_flash()
    {"Overview": page_overview, "Victim Monitor": page_victims, "Ransomware Groups": page_groups,
     "Threat Analytics": page_analytics, "Vulnerability Intelligence": page_vulnerabilities,
     "Threat Investigation": page_investigation, "Threat Alerts": page_alerts,
     "Intelligence Reports": page_reports, "Website Security Scanner": page_scanner,
     "Settings": page_settings}[page](db)


main()

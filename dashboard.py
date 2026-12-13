"""
dashboard.py
============
Streamlit UI for the DNS Security Monitoring Dashboard.

Run it with:
    streamlit run dashboard.py

Pages:
  Overview             - traffic, top talkers/domains, risk leaderboard
  Incidents            - per-host incidents grouped by a quiet-gap rule
  Alerts                - severity-sorted, filterable alerts + CSV export
  Domain Detail          - full query history + every alert for a domain
  Host Investigation     - risk score, ATT&CK tactics, chronological story
  Triage                 - analyst verdicts (TP / FP / suppress)
  Exports                - RPZ, blocklist, CEF, JSON, Splunk, Elastic, STIX
  Live Status            - auto-refreshing store lag / counts
  Detector Performance   - precision / recall / F1 on synthetic ground truth

Version 2 fixes:
  * F7: Domain Detail matches on the registrable domain derived from every
    alert's stored query name, so beaconing/NXDOMAIN alerts are included.
  * F10: uploaded files are parsed in memory, the temp file is deleted
    immediately, and a configurable upload size limit is enforced.
  * Cache keys use a file hash + config hash instead of hashing the whole
    DataFrame on every rerun (F8).
  * Verdicts are stored and applied on the next run.

UI refresh (2026):
  * "DNS Security" command-centre theme: deep-space palette, glass panels,
    gradient accents, KPI cards, risk gauges and interactive Altair charts.
  * Purely presentational: the parsing, detection, risk, storage, triage and
    export logic is unchanged.
"""

from __future__ import annotations

import hashlib
import html
import json
import random
from pathlib import Path

import altair as alt
import pandas as pd
import streamlit as st

from common import (
    DETECTOR_META, MITRE_TACTIC, MITRE_TECHNIQUES, TACTIC_ORDER, split_domain,
)
from config import get_config
from detectors import run_all_detectors
from domain_intel import (
    build_assessment, domain_alerts, domain_hosts, domain_rows, domain_stats,
    query_breakdown, related_domains, response_ip_summary, top_subdomains,
)
from evaluate import evaluate_against_ground_truth
from export import (
    ReviewRequired, export_blocklist, export_cef, export_elastic_bulk,
    export_json_lines, export_rpz, export_splunk_hec, export_stix,
)
from enrichment import RDAPEnricher, load_intel_files
from log_generator import generate_dataset
from log_parser import load_log, load_log_bytes
from risk import (
    apply_verdicts, build_incidents, compute_host_risk,
    generate_executive_summary, host_alert_timeline, host_tactic_summary,
    risk_formula_text,
)
from storage import Store
from threat_intel import GeoIP, VirusTotal, virustotal_url

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_LOG_PATH = BASE_DIR / "data" / "dns_log_synthetic.csv"

# ---------------------------------------------------------------------------
# Theme tokens
# ---------------------------------------------------------------------------
BG = "#071322"
BG_2 = "#0A1428"
PANEL = "rgba(11, 22, 39, 0.72)"
PANEL_SOLID = "#0B1627"
GRID = "rgba(148, 163, 184, 0.14)"
TEXT = "#E6EDF7"
MUTED = "#859EB5"
ACCENT = "#4686F3"
ACCENT_2 = "#3B82F6"
ACCENT_3 = "#34D399"

# Vivid UI severity palette (kept separate from the detection-layer colours).
SEV = {
    "Critical": "#FF4D6D",
    "High": "#FB923C",
    "Medium": "#FACC15",
    "Low": "#34D399",
}
SEV_ORDER = ["Critical", "High", "Medium", "Low"]

RESP_COLORS = {
    "NOERROR": ACCENT_3,
    "NXDOMAIN": SEV["Critical"],
    "SERVFAIL": SEV["High"],
    "REFUSED": SEV["Medium"],
    "Other": MUTED,
}

# Material Symbols names used by the sidebar navigation.
MATERIAL_ICONS = {
    "Overview": "space_dashboard",
    "Incidents": "account_tree",
    "Alerts": "notification_important",
    "Domain Detail": "travel_explore",
    "Host Investigation": "computer",
    "Triage": "balance",
    "Exports": "download",
    "Live Status": "sensors",
    "Detector Performance": "query_stats",
}

CUSTOM_CSS = """
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;500;600;700&display=swap');

:root {
  --bg: #071322;
  --bg-2: #0A1729;
  --panel: rgba(11, 22, 39, 0.72);
  --panel-solid: #0B1627;
  --stroke: rgba(148, 163, 184, 0.12);
  --stroke-strong: rgba(148, 163, 184, 0.22);
  --hairline: rgba(148, 163, 184, 0.10);
  --text: #E6EDF7;
  --muted: #859EB5;
  --accent: #4686F3;
  --accent-2: #3B82F6;
  --accent-3: #34D399;
  --critical: #FF4D6D;
  --high: #FB923C;
  --medium: #FACC15;
  --low: #34D399;
  --radius: 16px;
  --font: 'Inter', 'Segoe UI Variable', 'Segoe UI', system-ui, sans-serif;
  --mono: 'JetBrains Mono', 'Cascadia Code', 'Consolas', monospace;
}

html, body, [class*="css"] { font-family: var(--font); }
.stApp {
  color: var(--text);
  background-color: #071322;
  background-image:
    radial-gradient(1200px 620px at 10% -12%, rgba(70, 134, 243, 0.10), transparent 60%),
    radial-gradient(980px 540px at 96% -4%, rgba(59, 130, 246, 0.12), transparent 58%),
    radial-gradient(900px 700px at 50% 120%, rgba(70, 134, 243, 0.05), transparent 60%),
    linear-gradient(rgba(148, 163, 184, 0.028) 1px, transparent 1px),
    linear-gradient(90deg, rgba(148, 163, 184, 0.028) 1px, transparent 1px);
  background-size: auto, auto, auto, 46px 46px, 46px 46px;
  background-attachment: fixed;
}

[data-testid="stHeader"] { background: transparent; }
/* Hide only the Deploy button / app menu / status widget. The toolbar CONTAINER
   must stay rendered: it also holds the "Expand sidebar" control, so hiding it
   would strand the user in full-width mode with no way to bring the sidebar back. */
[data-testid="stDecoration"] { display: none !important; }
[data-testid="stAppDeployButton"],
[data-testid="stMainMenu"],
[data-testid="stMainMenuButton"],
[data-testid="stStatusWidget"] { display: none !important; }
#MainMenu, footer { visibility: hidden; }
.block-container { padding-top: 1.6rem; padding-bottom: 3.5rem; max-width: 1520px; }

h1, h2, h3, h4, h5 { color: var(--text) !important; font-family: var(--font) !important; letter-spacing: -0.015em; }
p, li, label { font-family: var(--font); }
a { color: var(--accent) !important; }

/* ---------- Sidebar ---------- */
section[data-testid="stSidebar"] {
  background: linear-gradient(180deg, #050C1A 0%, #040B1B 100%);
  border-right: 1px solid var(--stroke);
}
section[data-testid="stSidebar"] * { color: var(--text); }
section[data-testid="stSidebar"] > div:first-child { padding-top: 0.7rem; }

.side-brand { display:flex; gap:12px; align-items:center; padding:6px 2px 14px; }
.side-logo {
  width:42px; height:42px; border-radius:12px; flex:0 0 auto;
  background: linear-gradient(135deg, #7FA8F8, #4686F3 42%, #3B82F6);
  display:flex; align-items:center; justify-content:center;
  box-shadow: 0 8px 24px rgba(70, 134, 243, 0.28), inset 0 1px 0 rgba(255,255,255,0.5);
}
.side-name { font-weight:800; font-size:13.5px; letter-spacing:0.10em; line-height:1.2; }
.side-sub { color:var(--muted); font-size:9px; letter-spacing:0.16em; text-transform:uppercase; margin-top:2px; }
.side-label {
  display:flex; align-items:center; gap:8px;
  font-family: var(--mono); font-size:9px; letter-spacing:0.18em;
  color: var(--muted); margin: 14px 0 7px; text-transform:uppercase;
}
.side-label::after { content:''; flex:1; height:1px; background:var(--hairline); }
.side-foot {
  margin-top:14px; padding:12px 13px; border:1px solid var(--hairline);
  border-radius:12px; background: rgba(9, 14, 26, 0.55);
  font-size:12px;
}
.side-foot-row { display:flex; align-items:center; gap:8px; font-weight:600; font-size:11.5px; }
.side-foot-meta { color:var(--muted); font-family:var(--mono); font-size:9.5px; margin-top:6px; line-height:1.6; }
.dot { width:7px; height:7px; border-radius:50%; display:inline-block; flex:0 0 auto; }

/* Sidebar collapse / expand controls - keep the "bring it back" arrow obvious */
[data-testid="stExpandSidebarButton"],
[data-testid="stSidebarCollapseButton"] button {
  width: 34px !important; height: 34px !important;
  border-radius: 10px !important;
  border: 1px solid var(--stroke) !important;
  background: rgba(15, 23, 42, 0.92) !important;
  transition: all .16s ease !important;
}
[data-testid="stExpandSidebarButton"] span,
[data-testid="stSidebarCollapseButton"] button span { color: var(--text) !important; }
[data-testid="stExpandSidebarButton"]:hover,
[data-testid="stSidebarCollapseButton"] button:hover {
  border-color: var(--accent) !important;
  background: rgba(70, 134, 243, 0.14) !important;
}
[data-testid="stExpandSidebarButton"]:hover span,
[data-testid="stSidebarCollapseButton"] button:hover span { color: var(--accent) !important; }

/* Sidebar radio -> nav pills */
section[data-testid="stSidebar"] div[data-testid="stRadioGroup"] { gap: 2px; }
section[data-testid="stSidebar"] label[data-testid="stRadioOption"] {
  display:flex !important; align-items:center !important; width:100% !important;
  padding: 8px 10px !important; border-radius: 9px !important;
  border: 1px solid transparent !important; background: transparent !important;
  transition: all .15s ease !important; cursor:pointer;
}
section[data-testid="stSidebar"] label[data-testid="stRadioOption"]:hover {
  background: rgba(70, 134, 243, 0.055) !important;
  border-color: rgba(70, 134, 243, 0.14) !important;
}
section[data-testid="stSidebar"] label[data-testid="stRadioOption"]:has(input:checked) {
  background: linear-gradient(90deg, rgba(70,134,243,0.15), rgba(59,130,246,0.07)) !important;
  border-color: rgba(70, 134, 243, 0.30) !important;
  box-shadow: inset 2.5px 0 0 #4686F3;
}
section[data-testid="stSidebar"] label[data-testid="stRadioOption"] > div { width:100% !important; }
section[data-testid="stSidebar"] label[data-testid="stRadioOption"] > div > div:first-child { display:none !important; }
section[data-testid="stSidebar"] label[data-testid="stRadioOption"] p {
  font-size: 12.5px !important; font-weight: 500 !important; letter-spacing:0.005em;
  display:flex !important; align-items:center !important;
}
section[data-testid="stSidebar"] label[data-testid="stRadioOption"] p [role="img"] {
  font-size: 17px !important; line-height: 1 !important;
  color: #64748B; margin-right: 9px;
  transition: color .15s ease;
}
section[data-testid="stSidebar"] label[data-testid="stRadioOption"]:hover p [role="img"] { color: #A9C7FF; }
section[data-testid="stSidebar"] label[data-testid="stRadioOption"]:has(input:checked) p [role="img"] { color: var(--accent); }

/* ---------- Hero ---------- */
.hero {
  position: relative; overflow: hidden; display:flex; justify-content:space-between;
  gap: 24px; flex-wrap: wrap; align-items:center;
  padding: 24px 28px; margin-bottom: 22px;
  border: 1px solid var(--hairline); border-radius: 20px;
  background:
    radial-gradient(620px 240px at 0% -10%, rgba(70,134,243,0.16), transparent 68%),
    radial-gradient(540px 240px at 100% -10%, rgba(59,130,246,0.16), transparent 68%),
    linear-gradient(135deg, rgba(19,28,46,0.92), rgba(8,13,24,0.94));
  box-shadow: 0 24px 64px rgba(0,0,0,0.38), inset 0 1px 0 rgba(255,255,255,0.05);
}
.hero::before {
  content:''; position:absolute; inset:0; pointer-events:none;
  background-image:
    linear-gradient(rgba(148,163,184,0.035) 1px, transparent 1px),
    linear-gradient(90deg, rgba(148,163,184,0.035) 1px, transparent 1px);
  background-size: 38px 38px;
  mask-image: radial-gradient(700px 300px at 20% 0%, #000 0%, transparent 75%);
  -webkit-mask-image: radial-gradient(700px 300px at 20% 0%, #000 0%, transparent 75%);
}
.hero::after {
  content:''; position:absolute; left:0; right:0; top:0; height:1px;
  background: linear-gradient(90deg, transparent, #4686F3, #3B82F6, transparent);
  background-size: 200% 100%;
  opacity:0.9;
  animation: sweep 7s linear infinite;
}
@keyframes sweep { from { background-position: 0% 0; } to { background-position: 200% 0; } }
.hero-left { display:flex; gap:17px; align-items:center; min-width:0; position:relative; z-index:1; }
.hero-copy { min-width:0; }
.hero-right { display:flex; flex-direction:column; align-items:flex-end; gap:10px; position:relative; z-index:1; }
.brand-mark {
  width:56px; height:56px; border-radius:16px; flex:0 0 auto;
  background: linear-gradient(135deg, #7FA8F8, #4686F3 42%, #3B82F6);
  display:flex; align-items:center; justify-content:center;
  box-shadow: 0 10px 30px rgba(70,134,243,0.30), inset 0 1px 0 rgba(255,255,255,0.55);
}
.hero-kicker {
  display:flex; align-items:center; gap:7px;
  font-family:var(--mono); font-size:9.5px; letter-spacing:0.20em;
  color:#7DD3FC; text-transform:uppercase;
}
.hero-title { font-size:26px; font-weight:800; letter-spacing:-0.03em; line-height:1.15; margin-top:3px; }
.hero-ver {
  font-family:var(--mono); font-size:9.5px; font-weight:600; color:#A9C7FF;
  border:1px solid rgba(70,134,243,0.35); background:rgba(70,134,243,0.10);
  padding:2px 8px; border-radius:999px; vertical-align:middle; margin-left:8px;
}
.hero-sub { font-size:11.5px; color:var(--muted); margin-top:6px; letter-spacing:0.01em; }
.hero-tags { display:flex; gap:6px; flex-wrap:wrap; margin-top:10px; }
.hero-tags .chip { font-size:9px; padding:2px 8px; background:rgba(148,163,184,0.055); }
.status-pill {
  display:inline-flex; align-items:center; gap:8px; padding:8px 14px;
  border-radius:999px; font-family:var(--mono); font-size:10.5px; font-weight:700;
  letter-spacing:0.08em; border:1px solid; white-space:nowrap;
  backdrop-filter: blur(6px);
}
.pulse { width:8px; height:8px; border-radius:50%; animation: blink 1.8s ease-in-out infinite; }
@keyframes blink { 0%,100% { opacity:1; } 50% { opacity:0.3; } }
.hero-meta { display:flex; gap:8px; align-items:center; font-family:var(--mono); font-size:10.5px; color:var(--muted); }
.hero-meta .sep { opacity:0.5; }

/* ---------- Page intro ---------- */
.page-intro {
  display:flex; gap:14px; align-items:center; padding:14px 18px; margin: 2px 0 20px;
  border:1px solid var(--hairline); border-radius:15px;
  background:
    radial-gradient(420px 120px at 0% 0%, rgba(70,134,243,0.10), transparent 70%),
    linear-gradient(90deg, rgba(19,28,46,0.72), rgba(10,16,29,0.62));
}
.page-intro-icon {
  width:42px; height:42px; border-radius:12px; flex:0 0 auto;
  display:flex; align-items:center; justify-content:center;
  color:var(--accent);
  background: rgba(70,134,243,0.10); border:1px solid rgba(70,134,243,0.22);
  box-shadow: inset 0 1px 0 rgba(255,255,255,0.06);
}
.page-intro-body { min-width:0; }
.page-intro-kicker {
  font-family:var(--mono); font-size:8.5px; letter-spacing:0.18em;
  text-transform:uppercase; color:var(--muted); margin-bottom:3px;
}
.page-intro-kicker span { color:#4B5A70; margin:0 3px; }
.page-intro-title { font-size:16.5px; font-weight:750; letter-spacing:-0.015em; }
.page-intro-desc { font-size:12.5px; color:var(--muted); margin-top:2px; }
.page-intro-state {
  margin-left:auto; display:inline-flex; align-items:center; gap:7px;
  font-family:var(--mono); font-size:9px; letter-spacing:0.12em;
  text-transform:uppercase; color:var(--muted);
  border:1px solid var(--hairline); border-radius:999px; padding:5px 10px;
  white-space:nowrap;
}

/* ---------- Section headers ---------- */
.section-head { display:flex; justify-content:space-between; align-items:flex-end; gap:16px; margin: 30px 0 13px; flex-wrap:wrap; }
.section-title { display:flex; align-items:center; gap:10px; font-size:17px; font-weight:750; letter-spacing:-0.015em; }
.section-title .bar { width:3px; height:17px; border-radius:4px; background:linear-gradient(180deg,#4686F3,#3B82F6); box-shadow:0 0 12px rgba(70,134,243,0.45); }
.section-sub { font-size:9.5px; color:var(--muted); font-family:var(--mono); letter-spacing:0.06em; text-transform:uppercase; }
.panel-title { display:flex; justify-content:space-between; align-items:baseline; gap:12px; font-weight:700; font-size:13px; margin: 1px 0 13px; }
.panel-title span { color:var(--muted); font-weight:500; font-size:9.5px; font-family:var(--mono); letter-spacing:0.04em; text-transform:uppercase; }

/* ---------- KPI cards ---------- */
.kpi-card {
  position: relative; overflow: hidden; min-height: 128px;
  padding: 15px 17px 14px;
  border: 1px solid var(--hairline); border-radius: var(--radius);
  background:
    radial-gradient(120% 134% at 100% 0%, var(--accent)14, transparent 58%),
    linear-gradient(160deg, rgba(21,30,48,0.92), rgba(9,15,28,0.94));
  box-shadow: 0 12px 34px rgba(0,0,0,0.26), inset 0 1px 0 rgba(255,255,255,0.04);
  transition: transform .18s ease, border-color .18s ease, box-shadow .18s ease;
}
.kpi-card:hover {
  transform: translateY(-3px);
  border-color: var(--accent);
  box-shadow: 0 20px 48px rgba(0,0,0,0.36);
}
.kpi-card::after {
  content:''; position:absolute; left:0; right:0; top:0; height:1.5px;
  background: linear-gradient(90deg, transparent, var(--accent), transparent);
  opacity:0.9;
}
.kpi-top { display:flex; align-items:center; justify-content:space-between; gap:10px; position:relative; z-index:2; }
.kpi-icon {
  width:28px; height:28px; border-radius:9px; display:flex; align-items:center; justify-content:center;
  color: var(--accent);
  background: var(--accent)14; border:1px solid var(--accent)2E;
  flex:0 0 auto;
}
.kpi-label { font-family:var(--mono); font-size:9px; letter-spacing:0.14em; text-transform:uppercase; color:var(--muted); }
.kpi-value {
  font-family:var(--mono); font-size:30px; font-weight:700; letter-spacing:-0.035em;
  line-height:1.1; margin-top:10px; color:var(--text);
  font-variant-numeric: tabular-nums;
  position:relative; z-index:2;
}
.kpi-bottom { display:flex; justify-content:space-between; align-items:center; gap:8px; margin-top:5px; position:relative; z-index:2; }
.kpi-sub { font-size:10.5px; color:#9AA7BC; line-height:1.4; text-shadow:0 1px 7px rgba(4,8,16,0.92); }
.kpi-badge {
  font-family:var(--mono); font-size:9px; letter-spacing:0.04em;
  padding:2px 8px; border-radius:999px; color:var(--accent);
  background:rgba(9,15,28,0.94); border:1px solid var(--accent)55; white-space:nowrap;
  box-shadow:0 1px 8px rgba(4,8,16,0.85);
}
.kpi-spark { position:absolute; left:0; right:0; bottom:0; height:38px; opacity:0.5; pointer-events:none; z-index:0; }
.kpi-spark svg { display:block; width:100%; height:100%; }
.kpi-card::before {
  content:''; position:absolute; left:0; right:0; bottom:0; height:52px;
  background:linear-gradient(to top, rgba(7,11,20,0.94), rgba(7,11,20,0));
  pointer-events:none; z-index:1;
}
.holo {
  position:absolute; right:-22px; bottom:-34px;
  width:110px; height:110px; border-radius:50%; pointer-events:none;
  background: radial-gradient(circle at 30% 30%, var(--accent)44, transparent 62%),
              radial-gradient(circle at 68% 68%, #3B82F62E, transparent 60%);
  filter: blur(9px);
  opacity:0.55;
}
.kpi-spark svg { display:block; width:100%; height:100%; }

/* ---------- Severity stats ---------- */
.sev-scale { margin-bottom: 9px; }
.sev-scale-head { display:flex; justify-content:space-between; align-items:center; margin-bottom:5px; }
.sev-scale-head span { letter-spacing:0.12em; font-size:9px; }
.sev-stack {
  display:flex; gap:2px; height:5px; border-radius:999px; overflow:hidden;
  background:rgba(148,163,184,0.08);
}
.sev-stack span { display:block; height:100%; }
.sev-stat {
  border:1px solid var(--hairline); border-radius:13px; padding:11px 14px 12px;
  background: linear-gradient(160deg, rgba(19,28,46,0.72), rgba(9,15,28,0.62));
  transition: border-color .16s ease, background .16s ease;
}
.sev-stat:hover { border-color: var(--sev)55; background: rgba(19,28,46,0.9); }
.sev-stat-top { display:flex; align-items:center; justify-content:space-between; gap:8px; font-family:var(--mono); font-size:9px; letter-spacing:0.10em; color:var(--muted); }
.sev-dot-label { display:inline-flex; align-items:center; gap:7px; }
.sev-pct { color:#5F6C80; font-size:9px; }
.sev-stat-value { font-family:var(--mono); font-size:23px; font-weight:700; margin:3px 0 8px; color:var(--text); font-variant-numeric:tabular-nums; }
.sev-bar { height:3px; border-radius:4px; background:rgba(148,163,184,0.10); overflow:hidden; }
.sev-bar span { display:block; height:100%; border-radius:4px; background: var(--sev); box-shadow: 0 0 10px var(--sev); }

/* ---------- Briefing ---------- */
.briefing {
  border:1px solid var(--stroke); border-left:3px solid var(--accent);
  border-radius:12px; padding:14px 17px; margin-bottom:18px;
  background: linear-gradient(135deg, rgba(70,134,243,0.07), rgba(59,130,246,0.04) 55%, rgba(15,23,42,0.4));
}
.briefing-kicker { font-family:var(--mono); font-size:9.5px; letter-spacing:0.18em; color:var(--accent); margin-bottom:6px; }
.briefing-text { font-size:13.5px; line-height:1.62; color:#D6DEEB; }

/* ---------- Domain breadcrumb ---------- */
.crumbs {
  display:flex; flex-wrap:wrap; align-items:center; gap:5px;
  margin:4px 0 16px;
}
.crumbs .crumb-root {
  display:inline-flex; align-items:center; justify-content:center;
  width:26px; height:26px; border-radius:8px;
  border:1px solid var(--stroke); background:rgba(70,134,243,0.10); color:var(--accent);
}
.crumbs .crumb {
  font-family:var(--mono); font-size:12.5px; color:var(--text);
  background:rgba(15,23,42,0.85); border:1px solid var(--stroke);
  border-radius:8px; padding:5px 11px; transition:border-color .16s ease, color .16s ease;
}
.crumbs .crumb:hover { border-color:var(--accent); color:var(--accent); }
.crumbs .crumb-sep { color:var(--muted); font-size:12px; margin:0 1px; }

/* ---------- Verdict note ---------- */
.verdict-note {
  display:inline-flex; align-items:center; gap:9px;
  font-family:var(--mono); font-size:11.5px; color:#B7C2D4;
  border:1px solid var(--stroke); border-radius:999px;
  background:rgba(15,23,42,0.7); padding:6px 15px 6px 12px; margin:2px 0 14px;
}
.verdict-note b { color:var(--text); font-weight:600; }
.verdict-note .vn-dot {
  width:7px; height:7px; border-radius:50%; background:#FACC15;
  box-shadow:0 0 8px #FACC15; flex:none;
}

/* ---------- Alert cards ---------- */
.alert-card {
  position:relative; overflow:hidden;
  background:
    radial-gradient(120% 140% at 100% 0%, var(--sev)0A, transparent 55%),
    linear-gradient(135deg, rgba(19,27,44,0.94), rgba(10,16,30,0.94));
  border:1px solid rgba(148,163,184,0.11); border-left:3px solid var(--sev);
  border-radius:13px; padding:13px 16px 13px 16px; margin-bottom:9px;
  transition: transform .16s ease, border-color .16s ease, box-shadow .16s ease;
}
.alert-card:hover {
  transform: translateY(-1px);
  border-color: rgba(148,163,184,0.24);
  box-shadow: 0 14px 34px rgba(0,0,0,0.32);
}
.alert-head { display:flex; justify-content:space-between; align-items:center; gap:12px; }
.alert-tags { display:flex; flex-wrap:wrap; align-items:center; gap:6px; min-width:0; }
.alert-icon {
  width:26px; height:26px; border-radius:8px; display:inline-flex; align-items:center; justify-content:center;
  flex:0 0 auto;
}
.alert-score { font-family:var(--mono); font-weight:700; font-size:18px; white-space:nowrap; font-variant-numeric:tabular-nums; }
.score-unit { font-size:9px; color:var(--muted); font-weight:500; }
.alert-domain { font-family:var(--mono); font-size:13.5px; color:var(--text); margin:9px 0 4px; word-break:break-word; line-height:1.45; }
.alert-domain .arrow { color:var(--muted); }
.alert-reason { font-size:12px; color:var(--muted); line-height:1.55; }
.chip {
  display:inline-flex; align-items:center; gap:5px; padding:2.5px 8px; border-radius:999px;
  border:1px solid rgba(148,163,184,0.16); background:rgba(148,163,184,0.055);
  color:#AEBECF; font-family:var(--mono); font-size:9px; letter-spacing:0.025em; white-space:nowrap;
}
.mono { font-family:var(--mono); }
.tiny { font-size:9px; }
.muted { color:var(--muted); }

/* ---------- Risk leaderboard ---------- */
.risk-row {
  display:flex; align-items:center; gap:12px; padding:10px 12px; margin-bottom:7px;
  border:1px solid rgba(148,163,184,0.10); border-radius:12px;
  background: rgba(9,14,26,0.42);
  transition: border-color .16s ease, background .16s ease, transform .16s ease;
}
.risk-row:hover { border-color: rgba(148,163,184,0.24); background: rgba(15,23,42,0.72); transform: translateX(2px); }
.risk-rank { font-family:var(--mono); font-size:9.5px; color:#5F6C80; width:24px; flex:0 0 auto; }
.risk-score {
  font-family:var(--mono); font-size:19px; font-weight:700; width:46px; height:36px;
  display:flex; align-items:center; justify-content:center; flex:0 0 auto;
  border-radius:9px; background:rgba(148,163,184,0.06); border:1px solid rgba(148,163,184,0.10);
  font-variant-numeric:tabular-nums;
}
.risk-main { flex:1; min-width:0; }
.risk-host { font-family:var(--mono); font-size:12.5px; display:flex; align-items:center; gap:8px; flex-wrap:wrap; }
.risk-level { font-size:8.5px; font-weight:700; letter-spacing:0.09em; }
.risk-meta { font-size:10px; color:var(--muted); margin-top:3px; white-space:nowrap; overflow:hidden; text-overflow:ellipsis; }
.risk-bar { height:3px; border-radius:3px; background:rgba(148,163,184,0.10); margin-top:7px; overflow:hidden; }
.risk-bar span { display:block; height:100%; border-radius:3px; }

/* ---------- Gauge ---------- */
.gauge-wrap { display:flex; flex-direction:column; align-items:center; gap:12px; padding:8px 0 4px; }
.gauge {
  width:158px; height:158px; border-radius:50%; display:flex; align-items:center; justify-content:center;
  box-shadow: 0 0 50px rgba(0,0,0,0.42), inset 0 0 24px rgba(0,0,0,0.35);
}
.gauge-inner {
  width:120px; height:120px; border-radius:50%; background:#0A1020;
  border:1px solid rgba(148,163,184,0.12);
  display:flex; flex-direction:column; align-items:center; justify-content:center;
  box-shadow: inset 0 1px 0 rgba(255,255,255,0.04);
}
.gauge-value { font-family:var(--mono); font-size:36px; font-weight:800; line-height:1; font-variant-numeric:tabular-nums; }
.gauge-label { font-family:var(--mono); font-size:8.5px; letter-spacing:0.18em; color:var(--muted); margin-top:5px; }
.gauge-caption { font-family:var(--mono); font-size:11px; font-weight:700; letter-spacing:0.14em; }

/* ---------- Tactic strip ---------- */
.tactic-strip { display:flex; align-items:stretch; gap:8px; margin: 8px 0 18px; flex-wrap:wrap; }
.tactic-cell {
  flex:1; min-width:150px; text-align:center; padding:11px 8px; border-radius:11px;
  font-family:var(--mono); font-size:11px; transition: transform .15s ease, box-shadow .15s ease;
}
.tactic-cell:hover { transform: translateY(-2px); box-shadow: 0 10px 24px rgba(0,0,0,0.28); }
.tactic-cell .n { display:block; font-size:8.5px; opacity:0.75; margin-top:4px; letter-spacing:0.09em; }

/* ---------- Streamlit chrome ---------- */
div[data-testid="stVerticalBlockBorderWrapper"] {
  background:
    radial-gradient(120% 120% at 100% 0%, rgba(70,134,243,0.035), transparent 55%),
    linear-gradient(160deg, rgba(17,24,39,0.58), rgba(9,14,26,0.58));
  border:1px solid var(--hairline) !important;
  border-radius:var(--radius);
  box-shadow: 0 10px 30px rgba(0,0,0,0.18), inset 0 1px 0 rgba(255,255,255,0.025);
  transition: border-color .18s ease;
}
div[data-testid="stVerticalBlockBorderWrapper"]:hover { border-color: rgba(148,163,184,0.20) !important; }
[data-testid="stDataFrame"] {
  border:1px solid var(--hairline); border-radius:12px; overflow:hidden;
  box-shadow: inset 0 1px 0 rgba(255,255,255,0.03);
}
[data-testid="stDataFrame"] [role="columnheader"] { background: rgba(15,23,42,0.9) !important; }
[data-testid="stExpander"] {
  border:1px solid var(--hairline) !important; border-radius:12px !important;
  background: rgba(15,23,42,0.35); overflow:hidden;
}
[data-testid="stExpander"] summary { font-weight:600; font-size:13px; }
[data-testid="stExpander"] summary:hover { color:#A9C7FF; }
[data-testid="stAlert"] {
  border-radius:12px; border:1px solid rgba(148,163,184,0.14);
  background: rgba(15,23,42,0.70);
}
[data-testid="stCode"] pre, code {
  background:#0A0F1C !important; color:#A9C7FF !important; border-radius:10px;
  font-family:var(--mono) !important;
}
[data-testid="stCaptionContainer"], .stCaption { color: var(--muted) !important; }
hr { border-color: var(--hairline) !important; }

/* Inputs */
[data-baseweb="input"], [data-baseweb="select"] > div, [data-baseweb="textarea"] {
  background-color: rgba(9,14,26,0.78) !important;
  border-color: rgba(148,163,184,0.16) !important;
  border-radius: 10px !important;
  color: var(--text) !important;
  transition: border-color .15s ease, box-shadow .15s ease;
}
[data-baseweb="input"]:focus-within, [data-baseweb="select"] > div:focus-within,
[data-baseweb="textarea"]:focus-within {
  border-color: rgba(70,134,243,0.70) !important;
  box-shadow: 0 0 0 3px rgba(70,134,243,0.10) !important;
}
[data-baseweb="tag"] {
  background-color: rgba(70,134,243,0.14) !important;
  color:#A9C7FF !important; border-radius:6px !important;
}
[data-testid="stFileUploader"] {
  border:1px dashed rgba(148,163,184,0.22); border-radius:12px; padding:6px;
  background: rgba(9,14,26,0.45);
}
[data-testid="stFileUploader"] section { background: transparent; }
[data-testid="stFileUploader"]:hover { border-color: rgba(70,134,243,0.45); }

/* Date range input */
[data-testid="stDateInputField"], [data-testid="stDateInputField"] > div {
  background-color: rgba(9,14,26,0.75) !important;
  border-color: rgba(148,163,184,0.18) !important;
  border-radius: 10px !important;
}
[data-testid="stDateInputField"] span,
[data-testid="stDateInputField"] input { color: var(--text) !important; }
[data-testid="stDateInputField"] svg { fill: var(--muted) !important; color: var(--muted) !important; }

/* Buttons */
.stButton > button, .stDownloadButton > button {
  border-radius:10px !important;
  border:1px solid rgba(148,163,184,0.20) !important;
  background: linear-gradient(180deg, rgba(30,41,59,0.88), rgba(15,23,42,0.92)) !important;
  color: var(--text) !important; font-weight:600 !important;
  transition: all .16s ease !important;
}
.stButton > button:hover, .stDownloadButton > button:hover {
  border-color: rgba(70,134,243,0.65) !important;
  color:#7FA8F8 !important;
  box-shadow: 0 0 0 3px rgba(70,134,243,0.10) !important;
  transform: translateY(-1px);
}
.stButton > button[kind="primary"] {
  background: linear-gradient(135deg, #7FA8F8, #4686F3 45%, #3B82F6) !important;
  color:#04121A !important; border:none !important;
  box-shadow: 0 8px 22px rgba(70,134,243,0.22) !important;
}
.stButton > button[kind="primary"]:hover { box-shadow: 0 0 30px rgba(70,134,243,0.42) !important; color:#04121A !important; }

/* Tabs (Streamlit 1.67 renders [data-testid="stTab"]; older builds used
   data-baseweb. Target both so the tab rail stays on-theme.) */
[data-baseweb="tab-list"],
[data-testid="stTabs"] [role="tablist"] {
  gap:4px; background:rgba(13,27,42,0.55); padding:4px; border-radius:10px;
  border:1px solid var(--hairline);
}
[data-baseweb="tab"],
[data-testid="stTab"] {
  border-radius:8px;
  padding:8px 16px;
  font-size:12.5px;
  letter-spacing:0.01em;
  color:var(--muted);
  transition:background .15s ease, color .15s ease;
}
[data-baseweb="tab"]:hover,
[data-testid="stTab"]:hover { color:var(--text); background:rgba(148,163,184,0.07); }
[data-baseweb="tab"][aria-selected="true"],
[data-testid="stTab"][aria-selected="true"] {
  background: rgba(70,134,243,0.12);
  color: var(--accent);
}
[data-testid="stTab"][aria-selected="true"] p { color: var(--accent); font-weight:600; }
[data-baseweb="tab-highlight"] { background-color: var(--accent) !important; }

/* Scrollbars */
::-webkit-scrollbar { width:10px; height:10px; }
::-webkit-scrollbar-track { background:#071322; }
::-webkit-scrollbar-thumb { background:#1E293B; border-radius:8px; border:2px solid #071322; }
::-webkit-scrollbar-thumb:hover { background:#334155; }
::selection { background: rgba(70,134,243,0.25); color:#F8FAFC; }

/* Subtle entrance */
.hero, .page-intro, .kpi-card, .alert-card, .risk-row, .sev-stat, .tactic-cell {
  animation: rise .32s ease both;
}
@keyframes rise { from { opacity:0; transform: translateY(6px); } to { opacity:1; transform:none; } }

@media (max-width: 1100px) {
  .page-intro-state { display:none; }
  .hero { padding: 20px; }
  .hero-right { align-items:flex-start; }
}
@media (prefers-reduced-motion: reduce) {
  *, *::before, *::after {
    animation-duration: .001ms !important;
    animation-iteration-count: 1 !important;
    transition-duration: .001ms !important;
  }
}

/* ============================================================
   Domain Detail - SOC workspace
   ============================================================ */

/* ---------- Header ---------- */
.dd-head {
  position:relative; overflow:hidden;
  display:flex; flex-wrap:wrap; align-items:flex-start; justify-content:space-between;
  gap:18px; padding:19px 22px;
  border:1px solid var(--stroke); border-radius:var(--radius);
  background:
    radial-gradient(120% 140% at 0% 0%, rgba(70,134,243,0.10), transparent 55%),
    linear-gradient(160deg, rgba(16,28,46,0.95), rgba(9,17,31,0.96));
  box-shadow: 0 14px 40px rgba(0,0,0,0.30), inset 0 1px 0 rgba(255,255,255,0.04);
  margin-bottom: 14px;
}
.dd-head::after {
  content:''; position:absolute; left:0; right:0; top:0; height:2px;
  background:linear-gradient(90deg, transparent, var(--accent), transparent); opacity:.85;
}
.dd-head-left { display:flex; gap:14px; align-items:center; min-width:260px; }
.dd-globe {
  width:46px; height:46px; border-radius:13px; flex:none;
  display:flex; align-items:center; justify-content:center;
  background:linear-gradient(135deg, rgba(70,134,243,0.22), rgba(59,130,246,0.18));
  border:1px solid rgba(70,134,243,0.35); color:var(--accent);
}
.dd-domain {
  font-family:var(--mono); font-size:22px; font-weight:700;
  letter-spacing:-0.01em; color:var(--text); word-break:break-all; line-height:1.25;
}
.dd-sub {
  color:var(--muted); font-size:10px; letter-spacing:.16em;
  text-transform:uppercase; margin-top:5px;
}
.dd-titleline { display:flex; align-items:center; gap:12px; flex-wrap:wrap; }
.dd-badges { display:flex; gap:7px; flex-wrap:wrap; margin-top:10px; }
.dd-titleline .dd-badges { margin-top:0; }
.dd-badge {
  display:inline-flex; align-items:center; gap:6px;
  font-family:var(--mono); font-size:9.5px; letter-spacing:.08em;
  text-transform:uppercase; padding:4px 10px; border-radius:999px; border:1px solid;
}
.dd-badge .bdot { width:6px; height:6px; border-radius:50%; flex:none; }
.dd-badge.malicious {
  color:#FFE3E8; border-color:#ED404E; background:#8A202E;
  box-shadow:0 3px 12px rgba(237,64,78,0.28);
}
.dd-badge.malicious .bdot { background:#FF8A94; }
.dd-badge.suspicious { color:var(--high); border-color:#FB923C55; background:#FB923C14; }
.dd-badge.medium { color:var(--medium); border-color:#FACC1555; background:#FACC1514; }
.dd-badge.clean { color:var(--low); border-color:#34D39955; background:#34D39914; }
.dd-badge.unknown { color:var(--muted); border-color:var(--stroke-strong); background:rgba(148,163,184,0.08); }
.dd-meta {
  color:var(--muted); font-size:12.5px; margin-top:7px; letter-spacing:0.01em;
  font-variant-numeric:tabular-nums;
}
.dd-meta .dd-sep { color:rgba(133,158,181,0.45); margin:0 7px; }
.dd-meta .dd-meta-k { color:#7A8CA3; font-family:var(--mono); font-size:10px;
  letter-spacing:.10em; text-transform:uppercase; margin-right:3px; }

/* ---------- Enrichment cards ---------- */
.enrich-grid {
  display:grid; grid-template-columns:repeat(auto-fit,minmax(205px,1fr));
  gap:12px; margin:6px 0 4px;
}
.enrich-card {
  border:1px solid var(--hairline); border-radius:13px; padding:13px 15px;
  background:linear-gradient(160deg, rgba(18,30,48,0.72), rgba(9,16,29,0.66));
  transition:border-color .16s ease, transform .16s ease; min-height:108px;
}
.enrich-card:hover { border-color:var(--accent); transform:translateY(-2px); }
.ec-head { display:flex; align-items:center; justify-content:space-between; gap:8px; margin-bottom:8px; }
.ec-title { font-family:var(--mono); font-size:9px; letter-spacing:.13em; text-transform:uppercase; color:var(--muted); }
.ec-state { font-family:var(--mono); font-size:8.5px; padding:2px 7px; border-radius:999px; border:1px solid; white-space:nowrap; }
.ec-state.ok { color:var(--low); border-color:#34D39955; background:#34D39912; }
.ec-state.warn { color:var(--high); border-color:#FB923C55; background:#FB923C12; }
.ec-state.bad { color:var(--critical); border-color:#FF4D6D55; background:#FF4D6D12; }
.ec-state.off { color:var(--muted); border-color:var(--stroke-strong); background:rgba(148,163,184,0.06); }
.ec-main { font-size:14.5px; font-weight:600; color:var(--text); line-height:1.35; }
.ec-line { font-size:11.5px; color:#AEBECF; margin-top:4px; line-height:1.45; }
.ec-src {
  font-family:var(--mono); font-size:8.5px; color:var(--muted);
  margin-top:8px; letter-spacing:.04em; text-transform:uppercase;
}

/* ---------- Intel panels ---------- */
.intel-panel {
  border:1px solid var(--stroke); border-radius:13px; padding:15px 17px;
  background:linear-gradient(160deg, rgba(16,28,46,0.9), rgba(9,17,31,0.9)); height:100%;
}
.intel-ratio { display:flex; align-items:baseline; gap:8px; margin:6px 0 2px; }
.intel-ratio .big { font-size:29px; font-weight:800; font-variant-numeric:tabular-nums; letter-spacing:-0.02em; }
.intel-ratio .of { font-family:var(--mono); font-size:11.5px; color:var(--muted); }
.kv {
  display:flex; justify-content:space-between; gap:14px; padding:6px 0;
  border-bottom:1px dashed var(--hairline); font-size:12.5px;
}
.kv:last-child { border-bottom:none; }
.kv .k { color:var(--muted); font-family:var(--mono); font-size:10px; letter-spacing:.06em; text-transform:uppercase; }
.kv .v { color:var(--text); text-align:right; word-break:break-word; }
.engine-list { margin-top:4px; }
.engine-row {
  display:flex; justify-content:space-between; align-items:center; gap:12px;
  padding:7px 2px; border-bottom:1px solid var(--hairline);
}
.engine-row:last-child { border-bottom:none; }
.engine-name { font-size:12.5px; font-weight:500; color:var(--text); }
.engine-verdict {
  font-family:var(--mono); font-size:9.5px; letter-spacing:.08em;
  text-transform:uppercase; text-align:right; white-space:nowrap;
}

/* ---------- Assessment banner ---------- */
.assess-banner {
  position:relative; overflow:hidden; border-radius:14px; padding:15px 18px;
  border:1px solid; display:flex; gap:14px; align-items:flex-start; margin:4px 0 2px;
}
.assess-banner .ab-icon {
  width:34px; height:34px; border-radius:10px; flex:none;
  display:flex; align-items:center; justify-content:center; font-weight:800;
}
.assess-banner .ab-title { font-size:14px; font-weight:700; letter-spacing:-0.01em; }
.assess-banner .ab-body { font-size:12.5px; line-height:1.6; color:#C3CFDE; margin-top:4px; }
.assess-critical { border-color:#FF4D6D55; background:linear-gradient(100deg, rgba(255,77,109,0.14), rgba(255,77,109,0.03)); }
.assess-critical .ab-icon { background:rgba(255,77,109,0.16); color:var(--critical); }
.assess-critical .ab-title { color:#FF8AA0; }
.assess-high { border-color:#FB923C55; background:linear-gradient(100deg, rgba(251,146,60,0.13), rgba(251,146,60,0.03)); }
.assess-high .ab-icon { background:rgba(251,146,60,0.16); color:var(--high); }
.assess-high .ab-title { color:#FDBA7C; }
.assess-medium { border-color:#FACC1555; background:linear-gradient(100deg, rgba(250,204,21,0.11), rgba(250,204,21,0.02)); }
.assess-medium .ab-icon { background:rgba(250,204,21,0.16); color:var(--medium); }
.assess-medium .ab-title { color:#F5D76E; }
.assess-low, .assess-clean { border-color:#34D39955; background:linear-gradient(100deg, rgba(52,211,153,0.10), rgba(52,211,153,0.02)); }
.assess-low .ab-icon, .assess-clean .ab-icon { background:rgba(52,211,153,0.16); color:var(--low); }
.assess-low .ab-title, .assess-clean .ab-title { color:#6EE7B7; }

/* ---------- Domain info ---------- */
.info-grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(230px,1fr)); gap:0 26px; }
.dd-note { font-family:var(--mono); font-size:9px; color:var(--muted); margin-top:9px; letter-spacing:.03em; }
.dd-section-gap { height: 6px; }
</style>
"""


# ---------------------------------------------------------------------------
# Cached pipeline: keyed by source hash + config hash, never by DataFrame
# ---------------------------------------------------------------------------

@st.cache_data(show_spinner="Parsing DNS log and running detectors...")
def cached_pipeline(source_hash: str, fmt: str, config_hash: str,
                    path: str | None = None, data: bytes | None = None):
    cfg = get_config()
    if data is not None:
        raw = load_log_bytes(data, fmt=fmt, config=cfg)
    else:
        raw = load_log(path, fmt=fmt, config=cfg)
    alerts = run_all_detectors(raw, config=cfg)
    return raw, alerts


def _load_verdicts():
    cfg = get_config()
    try:
        return Store(cfg.storage.directory).verdicts()
    except Exception:
        return pd.DataFrame()


def _esc(value) -> str:
    return html.escape(str(value))


# ---------------------------------------------------------------------------
# Inline icon set (Lucide-style geometry, rendered as crisp SVG)
# ---------------------------------------------------------------------------

ICON_PATHS = {
    "shield": '<path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/><path d="m9 12 2 2 4-4"/>',
    "radar": '<path d="M19.07 4.93A10 10 0 0 0 6.99 3.34"/><path d="M2.29 9.62A10 10 0 1 0 21.31 8.35"/><path d="M16.24 7.76A6 6 0 1 0 8.23 16.67"/><circle cx="12" cy="12" r="2"/><path d="m13.41 10.59 5.66-5.66"/>',
    "alert": '<path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3"/><path d="M12 9v4"/><path d="M12 17h.01"/>',
    "globe": '<circle cx="12" cy="12" r="10"/><path d="M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20"/><path d="M2 12h20"/>',
    "server": '<rect width="20" height="8" x="2" y="2" rx="2"/><rect width="20" height="8" x="2" y="14" rx="2"/><path d="M6 6h.01"/><path d="M6 18h.01"/>',
    "layers": '<path d="m12.83 2.18a2 2 0 0 0-1.66 0L2.6 6.08a1 1 0 0 0 0 1.83l8.58 3.91a2 2 0 0 0 1.66 0l8.58-3.9a1 1 0 0 0 0-1.83Z"/><path d="m22 12.18-8.58 3.91a2 2 0 0 1-1.66 0L2.6 12.18"/><path d="m22 17.18-8.58 3.91a2 2 0 0 1-1.66 0L2.6 17.18"/>',
    "activity": '<path d="M22 12h-2.48a2 2 0 0 0-1.93 1.46l-2.35 8.36a.25.25 0 0 1-.48 0L9.24 2.18a.25.25 0 0 0-.48 0l-2.35 8.36A2 2 0 0 1 4.49 12H2"/>',
    "download": '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" x2="12" y1="15" y2="3"/>',
    "gauge": '<path d="m12 14 4-4"/><path d="M3.34 19a10 10 0 1 1 17.32 0"/>',
    "scale": '<path d="m16 16 3-8 3 8c-.87.65-1.92 1-3 1s-2.13-.35-3-1Z"/><path d="m2 16 3-8 3 8c-.87.65-1.92 1-3 1s-2.13-.35-3-1Z"/><path d="M7 21h10"/><path d="M12 3v18"/><path d="M3 7h2c2 0 5-1 7-2 2 1 5 2 7 2h2"/>',
    "cpu": '<rect width="16" height="16" x="4" y="4" rx="2"/><rect width="6" height="6" x="9" y="9" rx="1"/><path d="M15 2v2"/><path d="M15 20v2"/><path d="M2 15h2"/><path d="M2 9h2"/><path d="M20 15h2"/><path d="M20 9h2"/><path d="M9 2v2"/><path d="M9 20v2"/>',
    "database": '<ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M3 5V19A9 3 0 0 0 21 19V5"/><path d="M3 12A9 3 0 0 0 21 12"/>',
    "clock": '<circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/>',
    "zap": '<path d="M4 14a1 1 0 0 1-.78-1.63l9.9-10.2a.5.5 0 0 1 .86.46l-1.92 6.02A1 1 0 0 0 13 10h7a1 1 0 0 1 .78 1.63l-9.9 10.2a.5.5 0 0 1-.86-.46l1.92-6.02A1 1 0 0 0 11 14z"/>',
    "search": '<circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/>',
    "crosshair": '<circle cx="12" cy="12" r="10"/><line x1="22" x2="18" y1="12" y2="12"/><line x1="6" x2="2" y1="12" y2="12"/><line x1="12" x2="12" y1="6" y2="2"/><line x1="12" x2="12" y1="22" y2="18"/>',
    "sitemap": '<rect width="6" height="6" x="9" y="2" rx="1"/><rect width="6" height="6" x="2" y="16" rx="1"/><rect width="6" height="6" x="16" y="16" rx="1"/><path d="M12 8v4"/><path d="M6 16v-2a2 2 0 0 1 2-2h8a2 2 0 0 1 2 2v2"/>',
    "ban": '<circle cx="12" cy="12" r="10"/><path d="m4.9 4.9 14.2 14.2"/>',
    "trend": '<polyline points="22 7 13.5 15.5 8.5 10.5 2 17"/><polyline points="16 7 22 7 22 13"/>',
    "target": '<circle cx="12" cy="12" r="10"/><circle cx="12" cy="12" r="6"/><circle cx="12" cy="12" r="2"/>',
    "dot": '<circle cx="12" cy="12" r="3"/>',
    "terminal": '<polyline points="4 17 10 11 4 5"/><line x1="12" x2="20" y1="19" y2="19"/>',
    "file": '<path d="M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7Z"/><path d="M14 2v4a2 2 0 0 0 2 2h4"/><path d="M10 9H8"/><path d="M16 13H8"/><path d="M16 17H8"/>',
    "network": '<rect x="16" y="16" width="6" height="6" rx="1"/><rect x="2" y="16" width="6" height="6" rx="1"/><rect x="9" y="2" width="6" height="6" rx="1"/><path d="M5 16v-3a1 1 0 0 1 1-1h12a1 1 0 0 1 1 1v3"/><path d="M12 12V8"/>',
    "arrow-up-right": '<path d="M7 17 17 7"/><path d="M7 7h10v10"/>',
    "sparkles": '<path d="m12 3-1.9 5.8a2 2 0 0 1-1.3 1.3L3 12l5.8 1.9a2 2 0 0 1 1.3 1.3L12 21l1.9-5.8a2 2 0 0 1 1.3-1.3L21 12l-5.8-1.9a2 2 0 0 1-1.3-1.3Z"/><path d="M5 3v4"/><path d="M19 17v4"/><path d="M3 5h4"/><path d="M17 19h4"/>',
    "copy": '<rect width="14" height="14" x="8" y="8" rx="2" ry="2"/><path d="M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2"/>',
}

DETECTOR_ICONS = {
    "dga": "cpu",
    "tunneling": "network",
    "beaconing": "activity",
    "nxdomain_spike": "search",
    "typosquat": "copy",
    "fast_flux": "zap",
    "doh_evasion": "shield",
    "newly_registered": "sparkles",
}

# Backwards-compatible mapping from the emoji/glyphs used by earlier calls.
ICON_ALIASES = {
    "\U0001F4E1": "activity", "\U0001F310": "globe", "\U0001F6A8": "alert",
    "\u29C9": "layers", "\U0001F5A5": "server", "\U0001F4CC": "crosshair",
    "\u26A0": "alert", "\u26A0\uFE0F": "alert", "\u25B2": "trend",
    "\u25CF": "dot", "\u2298": "ban", "\U0001F50D": "search",
    "\U0001F4BE": "database", "\u23F1": "clock", "\u26A1": "zap",
    "\u25C6": "target", "\u2696": "scale", "\u2318": "crosshair",
    "\u25A3": "sitemap", "\u2913": "download", "\u25C8": "radar",
}


def svg_icon(name: str, size: int = 16, color: str = "currentColor",
             stroke: float = 1.7, cls: str = "") -> str:
    """Return an inline SVG icon. Unknown names fall back to a dot."""
    path = ICON_PATHS.get(name) or ICON_PATHS["dot"]
    extra = f' class="{cls}"' if cls else ""
    return (
        f'<svg{extra} width="{size}" height="{size}" viewBox="0 0 24 24" fill="none" '
        f'stroke="{color}" stroke-width="{stroke}" stroke-linecap="round" '
        f'stroke-linejoin="round" aria-hidden="true">{path}</svg>'
    )


def _icon_key(value: str) -> str:
    return ICON_ALIASES.get(str(value), str(value))


# ---------------------------------------------------------------------------
# Small UI primitives
# ---------------------------------------------------------------------------

def page_intro(icon: str, title: str, desc: str) -> None:
    key = _icon_key(icon)
    st.markdown(f"""
<div class="page-intro">
  <div class="page-intro-icon">{svg_icon(key, 19)}</div>
  <div class="page-intro-body">
    <div class="page-intro-kicker">Security Operations <span>/</span> workspace</div>
    <div class="page-intro-title">{_esc(title)}</div>
    <div class="page-intro-desc">{_esc(desc)}</div>
  </div>
  <div class="page-intro-state"><span class="dot" style="background:{ACCENT_3}; box-shadow:0 0 8px {ACCENT_3};"></span>live view</div>
</div>
""", unsafe_allow_html=True)


def section(title: str, subtitle: str = "", icon: str = "") -> None:
    sub = f'<div class="section-sub">{_esc(subtitle)}</div>' if subtitle else ""
    st.markdown(f"""
<div class="section-head">
  <div class="section-title"><span class="bar"></span>{icon} {_esc(title)}</div>
  {sub}
</div>
""", unsafe_allow_html=True)


def panel_title(title: str, sub: str = "") -> None:
    st.markdown(
        f'<div class="panel-title">{_esc(title)}<span>{_esc(sub)}</span></div>',
        unsafe_allow_html=True,
    )


def _sparkline(values, color: str, width: int = 118, height: int = 30) -> str:
    vals = [float(v) for v in values if pd.notna(v)]
    if len(vals) < 2:
        return ""
    lo, hi = min(vals), max(vals)
    span = (hi - lo) or 1.0
    step = width / (len(vals) - 1)
    pts = " ".join(
        f"{i * step:.1f},{height - ((v - lo) / span) * (height - 6) - 3:.1f}"
        for i, v in enumerate(vals)
    )
    last_x, last_y = pts.split()[-1].split(",")
    area = f"0,{height} {pts} {width},{height}"
    uid = f"sp{abs(hash(pts)) % 999_999}"
    return (
        f'<svg class="spark" width="{width}" height="{height}" viewBox="0 0 {width} {height}" '
        f'preserveAspectRatio="none" fill="none">'
        f'<defs><linearGradient id="{uid}" x1="0" y1="0" x2="0" y2="1">'
        f'<stop offset="0" stop-color="{color}" stop-opacity="0.34"/>'
        f'<stop offset="1" stop-color="{color}" stop-opacity="0"/></linearGradient></defs>'
        f'<polygon points="{area}" fill="url(#{uid})"/>'
        f'<polyline points="{pts}" stroke="{color}" stroke-width="1.6" '
        f'stroke-linecap="round" stroke-linejoin="round"/>'
        f'<circle cx="{last_x}" cy="{last_y}" r="2.4" fill="{color}"/>'
        f'</svg>'
    )


def kpi_card(label: str, value, sub: str = "", accent: str = ACCENT,
             icon: str = "", spark: str = "", badge: str = "") -> str:
    icon_html = svg_icon(_icon_key(icon), 15) if icon else ""
    badge_html = f'<span class="kpi-badge">{_esc(badge)}</span>' if badge else ""
    spark_html = f'<div class="kpi-spark">{spark}</div>' if spark else ""
    return f"""
<div class="kpi-card" style="--accent:{accent};">
  <span class="holo"></span>
  <div class="kpi-top">
    <span class="kpi-label">{_esc(label)}</span>
    <span class="kpi-icon">{icon_html}</span>
  </div>
  <div class="kpi-value">{_esc(value)}</div>
  <div class="kpi-bottom">
    <span class="kpi-sub">{_esc(sub)}</span>{badge_html}
  </div>
  {spark_html}
</div>
"""


def kpi_row(items) -> None:
    cols = st.columns(len(items), gap="small")
    for col, item in zip(cols, items):
        with col:
            st.markdown(kpi_card(**item), unsafe_allow_html=True)


def render_header(raw_df: pd.DataFrame, alerts_df: pd.DataFrame) -> None:
    critical_n = int((alerts_df["severity_label"] == "Critical").sum()) if not alerts_df.empty else 0
    status_color = SEV["Critical"] if critical_n else SEV["Low"]
    status_text = f"{critical_n} CRITICAL ALERT{'S' if critical_n != 1 else ''}" if critical_n else "ALL CLEAR"
    last = raw_df["timestamp"].max()
    st.markdown(f"""
<div class="hero">
  <div class="hero-left">
    <div class="brand-mark">{svg_icon("shield", 27, "#04121A", 1.9)}</div>
    <div class="hero-copy">
      <div class="hero-kicker"><span class="dot" style="background:{ACCENT}; box-shadow:0 0 8px {ACCENT};"></span>SECURITY OPERATIONS</div>
      <div class="hero-title">DNS Security<span class="hero-ver">v2.0</span></div>
      <div class="hero-sub">DGA &middot; Tunnelling &middot; Beaconing &middot; Fast-Flux &middot; Typosquatting &middot; DoH Evasion</div>
      <div class="hero-tags">
        <span class="chip">9 detectors</span>
        <span class="chip">MITRE ATT&amp;CK mapped</span>
        <span class="chip">offline-first</span>
      </div>
    </div>
  </div>
  <div class="hero-right">
    <div class="status-pill" style="color:{status_color}; border-color:{status_color}66; background:{status_color}12;">
      <span class="pulse" style="background:{status_color}; box-shadow:0 0 10px {status_color};"></span>
      {status_text}
    </div>
    <div class="hero-meta">
      <span>{len(raw_df):,} queries</span><span class="sep">&middot;</span>
      <span>{raw_df['src_ip'].nunique():,} hosts</span><span class="sep">&middot;</span>
      <span>{last:%Y-%m-%d %H:%M}</span>
    </div>
  </div>
</div>
""", unsafe_allow_html=True)


def severity_chip(label: str) -> str:
    color = SEV.get(label, MUTED)
    return (
        f'<span class="chip" style="background:{color}14; border-color:{color}66; color:{color};">'
        f'{_esc(label.upper())}</span>'
    )


def render_severity_legend() -> None:
    chips = "".join(
        f'<span class="chip" style="border-color:{SEV[s]}55; color:{SEV[s]}; background:{SEV[s]}12;">'
        f'<span class="dot" style="background:{SEV[s]}; box-shadow:0 0 8px {SEV[s]};"></span>{s}</span>'
        for s in SEV_ORDER
    )
    st.markdown(f'<div style="display:flex; gap:8px; flex-wrap:wrap; margin-bottom:12px;">{chips}</div>',
                unsafe_allow_html=True)


def render_alert_card(row: pd.Series) -> None:
    sev = str(row.get("severity_label", "Low"))
    color = SEV.get(sev, MUTED)
    meta = DETECTOR_META.get(row.get("detector"), {})
    icon_key = DETECTOR_ICONS.get(str(row.get("detector")), "alert")
    label = meta.get("label", str(row.get("detector", "")))
    try:
        score = float(row.get("severity_score", 0) or 0)
    except (TypeError, ValueError):
        score = 0.0
    st.markdown(f"""
<div class="alert-card" style="--sev:{color};">
  <div class="alert-head">
    <div class="alert-tags">
      <span class="alert-icon" style="background:{color}18; border:1px solid {color}44;">{svg_icon(icon_key, 13, color)}</span>
      <span class="mono tiny muted">{_esc(row.get('alert_id', ''))}</span>
      <span class="chip" style="border-color:{color}55; color:{color}; background:{color}12;">{_esc(label)}</span>
      {severity_chip(sev)}
      <span class="chip">{_esc(row.get('mitre_id', ''))}</span>
    </div>
    <div class="alert-score" style="color:{color};">{score:.0f}<span class="score-unit">/100</span></div>
  </div>
  <div class="alert-domain">
    <span class="muted">{_esc(row.get('src_ip', ''))}</span>
    <span class="arrow">&rarr;</span> {_esc(row.get('domain', ''))}
  </div>
  <div class="alert-reason">{_esc(row.get('reason', ''))}</div>
</div>
""", unsafe_allow_html=True)


def render_domain_breadcrumb(domain: str) -> None:
    labels = domain.split(".")
    chips = [
        f'<span class="crumb">{_esc(lab)}</span>'
        for lab in labels
    ]
    sep = '<span class="crumb-sep">.</span>'
    st.markdown(
        f'<div class="crumbs"><span class="crumb-root">{svg_icon("globe", 12, ACCENT)}</span>'
        f'{sep.join(chips)}</div>',
        unsafe_allow_html=True,
    )


def render_executive_summary(raw_df: pd.DataFrame, alerts_df: pd.DataFrame,
                             host_risk_df: pd.DataFrame, incidents_df: pd.DataFrame) -> None:
    summary = generate_executive_summary(raw_df, alerts_df, host_risk_df, incidents_df)
    accent = (
        SEV["Critical"]
        if not host_risk_df.empty and (host_risk_df["risk_label"] == "Critical").any()
        else ACCENT
    )
    st.markdown(f"""
<div class="briefing" style="border-left-color:{accent};">
  <div class="briefing-kicker">&#9889; EXECUTIVE BRIEFING</div>
  <div class="briefing-text">{_esc(summary)}</div>
</div>
""", unsafe_allow_html=True)


def render_severity_breakdown(alerts_df: pd.DataFrame) -> None:
    total = len(alerts_df)
    counts = alerts_df["severity_label"].value_counts() if total else pd.Series(dtype=int)

    segments = "".join(
        f'<span style="width:{int(counts.get(s, 0)) / total * 100:.2f}%; background:{SEV[s]};"></span>'
        for s in SEV_ORDER if total and int(counts.get(s, 0))
    )
    if segments:
        st.markdown(f"""
<div class="sev-scale">
  <div class="sev-scale-head">
    <span class="mono tiny muted">SEVERITY MIX</span>
    <span class="mono tiny muted">{total:,} alerts</span>
  </div>
  <div class="sev-stack">{segments}</div>
</div>""", unsafe_allow_html=True)

    cols = st.columns(4, gap="small")
    for col, sev in zip(cols, SEV_ORDER):
        n = int(counts.get(sev, 0))
        pct = (n / total * 100.0) if total else 0.0
        with col:
            st.markdown(f"""
<div class="sev-stat" style="--sev:{SEV[sev]};">
  <div class="sev-stat-top">
    <span class="sev-dot-label"><span class="dot" style="background:{SEV[sev]}; box-shadow:0 0 8px {SEV[sev]};"></span>{sev.upper()}</span>
    <span class="sev-pct">{pct:.0f}%</span>
  </div>
  <div class="sev-stat-value">{n}</div>
  <div class="sev-bar"><span style="width:{pct:.1f}%;"></span></div>
</div>
""", unsafe_allow_html=True)


def render_host_risk_leaderboard(host_risk_df: pd.DataFrame, limit: int = 6) -> None:
    if host_risk_df.empty:
        st.info("No host has raised an alert - nothing to rank.")
        return
    for rank, row in enumerate(host_risk_df.head(limit).itertuples(), start=1):
        color = SEV.get(row.risk_label, MUTED)
        icon_key = DETECTOR_ICONS.get(str(row.top_detector), "alert")
        pct = min(100.0, max(0.0, float(row.risk_score)))
        st.markdown(f"""
<div class="risk-row" style="--sev:{color};">
  <div class="risk-rank">#{rank:02d}</div>
  <div class="risk-score" style="color:{color};">{row.risk_score:.0f}</div>
  <div class="risk-main">
    <div class="risk-host">{svg_icon(icon_key, 13, color)} {_esc(row.src_ip)}
      <span class="risk-level" style="color:{color};">{_esc(str(row.risk_label).upper())}</span>
    </div>
    <div class="risk-meta">{row.n_alerts} alert(s) &middot; {row.n_detectors} detector(s) &middot; {_esc(row.detectors)}</div>
    <div class="risk-bar"><span style="width:{pct:.0f}%; background:linear-gradient(90deg,{color}77,{color});"></span></div>
  </div>
</div>
""", unsafe_allow_html=True)


def render_tactic_strip(tactic_summary: pd.DataFrame) -> None:
    touched = {row.tactic: (row.max_severity, row.n_alerts) for row in tactic_summary.itertuples()}
    cells = []
    for tactic in TACTIC_ORDER:
        if tactic in touched:
            max_sev, n = touched[tactic]
            label = (
                "Critical" if max_sev >= 85 else "High" if max_sev >= 65
                else "Medium" if max_sev >= 40 else "Low"
            )
            color = SEV.get(label, ACCENT)
            style = f"background:{color}1A; border:1px solid {color}77; color:{color}; font-weight:700;"
            count = f'<span class="n">{n} alert(s)</span>'
        else:
            style = f"background:{BG}; border:1px dashed {GRID}; color:{MUTED};"
            count = '<span class="n">no activity</span>'
        cells.append(
            f'<div class="tactic-cell" style="{style}">{_esc(tactic)}{count}</div>'
        )
    arrow = f'<div style="color:{MUTED}; padding:0 2px; align-self:center;">&rarr;</div>'
    st.markdown(
        f'<div class="tactic-strip">{arrow.join(cells)}</div>',
        unsafe_allow_html=True,
    )


def render_risk_gauge(score: float, label: str) -> None:
    color = SEV.get(label, MUTED)
    pct = min(100.0, max(0.0, float(score)))
    st.markdown(f"""
<div class="gauge-wrap">
  <div class="gauge" style="background: conic-gradient({color} {pct * 3.6:.1f}deg, rgba(148,163,184,0.12) 0); box-shadow: 0 0 46px {color}22, 0 0 44px rgba(0,0,0,0.40), inset 0 0 24px rgba(0,0,0,0.35);">
    <div class="gauge-inner">
      <div class="gauge-value" style="color:{color};">{score:.0f}</div>
      <div class="gauge-label">RISK SCORE</div>
    </div>
  </div>
  <div class="gauge-caption" style="color:{color};">{_esc(str(label).upper())}</div>
</div>
""", unsafe_allow_html=True)


class UploadTooLarge(ValueError):
    """Raised when an uploaded log exceeds app.max_upload_mb."""


def check_upload_size(data: bytes, config=None) -> None:
    """F10: enforce the configured upload limit before parsing."""
    cfg = config or get_config()
    limit = cfg.app.max_upload_mb * 1024 * 1024
    if len(data) > limit:
        raise UploadTooLarge(
            f"Upload is {len(data) / 1024 / 1024:.1f} MB; the configured limit is "
            f"{cfg.app.max_upload_mb} MB. Increase app.max_upload_mb in config.yaml if needed."
        )


def _alert_matches_domain(row: pd.Series, selected: str) -> bool:
    """F7 fix: match the selected registrable domain against every stored
    query name, not only the raw ``domain`` string.

    Delegates to ``domain_intel.alert_matches_domain`` so the dashboard and the
    Domain Detail analytics share one implementation.
    """
    from domain_intel import alert_matches_domain
    return alert_matches_domain(row, selected)


# ---------------------------------------------------------------------------
# Charts (Altair: interactive, themed to match the app)
# ---------------------------------------------------------------------------

def _alt_theme(chart):
    return (
        chart
        .configure_view(strokeWidth=0)
        .configure_axis(
            labelColor="#AEBECF", titleColor=MUTED,
            gridColor="rgba(148,163,184,0.10)",
            domainColor="rgba(148,163,184,0.18)",
            tickColor="rgba(148,163,184,0.18)",
            labelFont="Inter", titleFont="Inter",
            labelFontSize=11, titleFontSize=11,
            labelPadding=6, titlePadding=8,
        )
        .configure_legend(
            labelColor="#AEBECF", titleColor=MUTED,
            labelFont="Inter", titleFont="Inter",
            labelFontSize=11, symbolType="circle", symbolSize=90,
        )
        .configure(background="transparent")
    )


def chart_timeseries(raw_df: pd.DataFrame) -> None:
    if raw_df.empty:
        st.info("No events in this time range.")
        return
    ts = (
        raw_df.set_index("timestamp").resample("15min").size()
        .rename("queries").reset_index()
    )
    base = alt.Chart(ts).encode(
        x=alt.X("timestamp:T", title=None,
                scale=alt.Scale(nice=False, padding=6),
                axis=alt.Axis(format="%b %d %H:%M", labelAngle=0, tickCount=6, grid=False)),
        y=alt.Y("queries:Q", title=None, axis=alt.Axis(grid=True, tickCount=4)),
    )
    peak = ts[ts["queries"] == ts["queries"].max()]
    rules = alt.Chart(peak).mark_rule(color=ACCENT, strokeDash=[4, 4], opacity=0.45).encode(
        x="timestamp:T",
        tooltip=[alt.Tooltip("timestamp:T", title="Peak at", format="%b %d, %H:%M"),
                 alt.Tooltip("queries:Q", title="Queries", format=",")],
    )
    area = base.mark_area(
        interpolate="monotone",
        color=alt.Gradient(
            gradient="linear",
            stops=[
                alt.GradientStop(color="rgba(70,134,243,0.38)", offset=0),
                alt.GradientStop(color="rgba(59,130,246,0.10)", offset=0.6),
                alt.GradientStop(color="rgba(70,134,243,0.01)", offset=1),
            ],
            x1=1, x2=1, y1=1, y2=0,
        ),
    ).encode(
        tooltip=[
            alt.Tooltip("timestamp:T", title="Time", format="%b %d, %H:%M"),
            alt.Tooltip("queries:Q", title="Queries", format=","),
        ]
    )
    line = base.mark_line(interpolate="monotone", color=ACCENT, strokeWidth=2)

    chart = _alt_theme((area + line + rules).properties(height=255))
    st.altair_chart(chart, width="stretch", theme=None)


def chart_barh(series: pd.Series, color: str = ACCENT, height: int = 300,
               label_limit: int = 220) -> None:
    if series is None or series.empty:
        st.info("No data.")
        return
    df = series.rename("value").reset_index()
    df.columns = ["label", "value"]
    df["label"] = df["label"].astype(str)
    max_value = float(df["value"].max()) or 1.0
    hover = alt.selection_point(on="pointerover", clear="pointerout", fields=["label"])
    base = alt.Chart(df).encode(
        y=alt.Y("label:N", sort="-x", title=None,
                axis=alt.Axis(labelLimit=label_limit, grid=False, labelFontSize=11)),
        x=alt.X("value:Q", title=None,
                scale=alt.Scale(domain=[0, max_value * 1.18]),
                axis=alt.Axis(grid=True, tickCount=4)),
        tooltip=[
            alt.Tooltip("label:N", title="Item"),
            alt.Tooltip("value:Q", title="Count", format=","),
        ],
    )
    bars = base.mark_bar(cornerRadius=4, height=14).encode(
        color=alt.condition(hover, alt.value(color), alt.value("#1B2A44")),
        opacity=alt.condition(hover, alt.value(1.0), alt.value(0.9)),
    ).add_params(hover)
    labels = base.mark_text(
        align="left", dx=6, color="#AEBECF", font="JetBrains Mono", fontSize=10,
    ).encode(text=alt.Text("value:Q", format=","))
    chart = _alt_theme((bars + labels).properties(height=height))
    st.altair_chart(chart, width="stretch", theme=None)


def chart_host_heatmap(raw_df: pd.DataFrame, top_n: int = 14) -> None:
    """Hourly activity matrix - top talkers as rows, cells glow with query volume."""
    if raw_df.empty:
        st.info("No events in this time range.")
        return
    frame = raw_df.dropna(subset=["timestamp", "src_ip"]).copy()
    if frame.empty:
        st.info("No events in this time range.")
        return

    counts = frame["src_ip"].value_counts()
    hosts = counts.head(top_n).index.tolist()
    if not hosts:
        st.info("No events in this time range.")
        return

    frame = frame[frame["src_ip"].isin(hosts)]
    frame["hour"] = frame["timestamp"].dt.floor("1h").dt.tz_localize(None)
    hours = pd.date_range(frame["hour"].min(), frame["hour"].max(), freq="1h")
    grid = (
        pd.MultiIndex.from_product([hosts, hours], names=["src_ip", "hour"])
        .to_frame(index=False)
        .merge(
            frame.groupby(["src_ip", "hour"]).size().rename("queries"),
            on=["src_ip", "hour"], how="left",
        )
    )
    grid["queries"] = grid["queries"].fillna(0).astype(int)
    limits = (grid["hour"].min(), grid["hour"].max() + pd.Timedelta(hours=1))
    height = max(230, 46 + len(hosts) * 21)

    chart = alt.Chart(grid).mark_rect(
        cornerRadius=1.5, stroke="#071322", strokeWidth=1,
    ).encode(
        x=alt.X("hour:T", title=None,
                scale=alt.Scale(domain=list(limits)),
                axis=alt.Axis(format="%H:%M", labelAngle=0, tickCount=8, grid=False,
                              labelFontSize=10, labelColor="#8899AE")),
        y=alt.Y("src_ip:N", title=None, sort=hosts,
                axis=alt.Axis(labelLimit=130, labelFontSize=10, labelColor="#AEBECF",
                              tickSize=0, domain=False)),
        color=alt.Color(
            "queries:Q", title="queries",
            scale=alt.Scale(type="sqrt", domainMin=0,
                            range=["#0B1A2A", "#0E7490", "#4686F3", "#A9C7FF"]),
            legend=alt.Legend(orient="top", gradientLength=180, titleFontSize=10,
                              labelFontSize=10, titleColor=MUTED, labelColor="#AEBECF"),
        ),
        tooltip=[
            alt.Tooltip("src_ip:N", title="Host"),
            alt.Tooltip("hour:T", title="Hour", format="%b %d, %H:%M"),
            alt.Tooltip("queries:Q", title="Queries", format=","),
        ],
    ).properties(height=height)
    st.altair_chart(_alt_theme(chart), width="stretch", theme=None)


def chart_donut(series: pd.Series, color_map: dict, height: int = 250) -> None:
    if series is None or series.empty:
        st.info("No data.")
        return
    df = series.rename("value").reset_index()
    df.columns = ["label", "value"]
    df["label"] = df["label"].astype(str)
    colors = [color_map.get(str(x), MUTED) for x in df["label"]]
    chart = alt.Chart(df).mark_arc(
        innerRadius=62, outerRadius=94, cornerRadius=3, padAngle=0.03,
    ).encode(
        theta=alt.Theta("value:Q", stack=True),
        color=alt.Color(
            "label:N",
            scale=alt.Scale(domain=df["label"].tolist(), range=colors),
            legend=alt.Legend(title=None, orient="right"),
        ),
        tooltip=[
            alt.Tooltip("label:N", title="Response"),
            alt.Tooltip("value:Q", title="Queries", format=","),
        ],
    ).properties(height=height)
    st.altair_chart(_alt_theme(chart), width="stretch", theme=None)


def chart_grouped_metrics(per_scenario: pd.DataFrame) -> None:
    if per_scenario.empty:
        return
    df = per_scenario.copy()
    df["scenario"] = df["scenario"].astype(str).str.replace("_", " ").str.title()
    melted = df.melt(
        id_vars=["scenario"], value_vars=["recall", "precision", "f1"],
        var_name="metric", value_name="score",
    )
    chart = alt.Chart(melted).mark_bar(cornerRadius=3).encode(
        x=alt.X("scenario:N", title=None,
                axis=alt.Axis(labelAngle=-25, labelLimit=180, grid=False)),
        y=alt.Y("score:Q", title=None, scale=alt.Scale(domain=[0, 1]),
                axis=alt.Axis(grid=True, tickCount=5)),
        xOffset=alt.XOffset("metric:N", sort=["recall", "precision", "f1"]),
        color=alt.Color(
            "metric:N",
            scale=alt.Scale(
                domain=["recall", "precision", "f1"],
                range=[ACCENT, ACCENT_2, ACCENT_3],
            ),
            legend=alt.Legend(title=None, orient="top"),
        ),
        tooltip=[
            alt.Tooltip("scenario:N", title="Scenario"),
            alt.Tooltip("metric:N", title="Metric"),
            alt.Tooltip("score:Q", title="Score", format=".2f"),
        ],
    ).properties(height=280)
    st.altair_chart(_alt_theme(chart), width="stretch", theme=None)


# ---------------------------------------------------------------------------
# Pages
# ---------------------------------------------------------------------------

def render_overview(raw_df: pd.DataFrame, alerts_df: pd.DataFrame,
                    host_risk_df: pd.DataFrame, incidents_df: pd.DataFrame):
    page_intro(
        "\u25C8", "Security Overview",
        "Live posture across the monitored DNS estate - volume, exposure and the hosts that matter most.",
    )
    render_executive_summary(raw_df, alerts_df, host_risk_df, incidents_df)

    critical_n = int((alerts_df["severity_label"] == "Critical").sum()) if not alerts_df.empty else 0
    flagged_hosts = host_risk_df["src_ip"].nunique() if not host_risk_df.empty else 0
    spark = raw_df.set_index("timestamp").resample("1h").size().tolist()
    alert_spark = (
        alerts_df.set_index("timestamp").resample("1h").size().tolist()
        if not alerts_df.empty else []
    )
    span_hours = max(
        1.0,
        (raw_df["timestamp"].max() - raw_df["timestamp"].min()).total_seconds() / 3600.0,
    )
    kpi_row([
        dict(label="Total queries", value=f"{len(raw_df):,}",
             sub=f"{raw_df['src_ip'].nunique():,} hosts",
             accent=ACCENT, icon="activity",
             spark=_sparkline(spark, ACCENT),
             badge=f"{len(raw_df) / span_hours:,.0f}/h"),
        dict(label="Unique domains", value=f"{raw_df['registrable_domain'].nunique():,}",
             sub="registrable domains observed", accent=ACCENT_2, icon="globe"),
        dict(label="Alerts raised", value=f"{len(alerts_df):,}",
             sub=f"{critical_n} critical", accent=SEV["Critical"] if critical_n else SEV["Low"],
             icon="alert", spark=_sparkline(alert_spark, SEV["Critical"]) if alert_spark else "",
              badge=(f"{critical_n / len(alerts_df) * 100:.0f}% crit" if len(alerts_df) else "")),
        dict(label="Open incidents", value=f"{len(incidents_df):,}",
             sub="grouped by quiet gap", accent=SEV["High"], icon="layers"),
        dict(label="Flagged hosts", value=f"{flagged_hosts:,}",
             sub="with at least one alert", accent=ACCENT_3, icon="server",
             badge=(f"{flagged_hosts / max(1, raw_df['src_ip'].nunique()) * 100:.0f}% of hosts")),
    ])

    render_severity_breakdown(alerts_df)

    section("Threat landscape", "risk-ranked hosts and detector mix")
    col_a, col_b = st.columns([1.15, 1], gap="large")
    with col_a:
        with st.container(border=True):
            panel_title("Top-risk hosts", f"top {min(6, len(host_risk_df))}")
            render_host_risk_leaderboard(host_risk_df, limit=6)
    with col_b:
        with st.container(border=True):
            panel_title("Alerts by detector", "all severities")
            if not alerts_df.empty:
                det_series = (
                    alerts_df["detector"]
                    .map(lambda d: DETECTOR_META.get(d, {}).get("label", str(d)))
                    .value_counts()
                )
                chart_barh(det_series, color=ACCENT_2, height=290, label_limit=200)
            else:
                st.info("No alerts raised on this log.")

    section("Query volume", "15-minute resolution")
    with st.container(border=True):
        chart_timeseries(raw_df)

    section("Host activity matrix", "top talkers x hour")
    with st.container(border=True):
        chart_host_heatmap(raw_df)

    section("Traffic composition", "top talkers, destinations and response codes")
    c1, c2, c3 = st.columns(3, gap="large")
    with c1:
        with st.container(border=True):
            panel_title("Top talkers", "by query volume")
            chart_barh(raw_df["src_ip"].value_counts().head(8), color=ACCENT, height=280)
    with c2:
        with st.container(border=True):
            panel_title("Top domains", "registrable")
            chart_barh(
                raw_df["registrable_domain"].value_counts().head(8),
                color=ACCENT_2, height=280,
            )
    with c3:
        with st.container(border=True):
            panel_title("Response codes", "resolver outcomes")
            vc = raw_df["response_code"].value_counts()
            if len(vc) > 5:
                vc = pd.concat([vc.head(4), pd.Series({"Other": int(vc.iloc[4:].sum())})])
            chart_donut(vc, RESP_COLORS, height=250)


def render_incidents(incidents_df: pd.DataFrame, alerts_df: pd.DataFrame):
    page_intro(
        "\u29C9", "Incidents",
        "Per-host alert clusters separated by a quiet gap (config: risk.incident_gap_minutes).",
    )
    if incidents_df.empty:
        st.success("No incidents in this time range.")
        return

    critical_n = int((incidents_df["risk_label"] == "Critical").sum())
    hosts_n = incidents_df["src_ip"].nunique()
    kpi_row([
        dict(label="Incidents", value=f"{len(incidents_df):,}",
             sub="grouped alert clusters", accent=ACCENT, icon="\u29C9"),
        dict(label="Critical incidents", value=f"{critical_n:,}",
             sub="risk level critical", accent=SEV["Critical"] if critical_n else SEV["Low"],
             icon="\U0001F6A8"),
        dict(label="Hosts involved", value=f"{hosts_n:,}",
             sub="unique source hosts", accent=ACCENT_2, icon="\U0001F5A5"),
        dict(label="Alerts in incidents", value=f"{int(incidents_df['n_alerts'].sum()):,}",
             sub="correlated events", accent=ACCENT_3, icon="\U0001F4CC"),
    ])

    section("Incident queue", "sorted by risk score")
    with st.container(border=True):
        view = incidents_df.rename(columns={
            "incident_id": "Incident", "src_ip": "Host", "start": "Start",
            "end": "End", "n_alerts": "Alerts", "risk_score": "Risk",
            "risk_label": "Level", "detectors": "Detectors",
            "tactics": "ATT&CK tactics", "status": "Status",
        }).drop(columns=["alert_ids", "top_reason"])
        st.dataframe(
            view, width="stretch", hide_index=True,
            column_config={
                "Risk": st.column_config.ProgressColumn(
                    "Risk", min_value=0, max_value=100, format="%d",
                ),
                "Alerts": st.column_config.NumberColumn("Alerts", format="%d"),
            },
        )

    section("Incident detail", "timeline of correlated alerts")
    selected = st.selectbox("Inspect incident", incidents_df["incident_id"].tolist())
    row = incidents_df[incidents_df["incident_id"] == selected].iloc[0]

    col_a, col_b = st.columns([1, 2.4], gap="large")
    with col_a:
        with st.container(border=True):
            render_risk_gauge(float(row["risk_score"]), str(row["risk_label"]))
    with col_b:
        with st.container(border=True):
            st.markdown(f"""
<div class="panel-title">{_esc(row['src_ip'])}<span>{_esc(row['incident_id'])}</span></div>
<div style="display:flex; gap:8px; flex-wrap:wrap; margin-bottom:10px;">
  <span class="chip">{_esc(row['status'])}</span>
  <span class="chip">{int(row['n_alerts'])} alerts</span>
  <span class="chip">{_esc(row['tactics'])}</span>
</div>
<div class="alert-reason" style="font-size:12.5px;">{_esc(row['top_reason'])}</div>
""", unsafe_allow_html=True)

    ids = {a.strip() for a in str(row["alert_ids"]).split(",") if a.strip()}
    timeline = alerts_df[alerts_df["alert_id"].isin(ids)].sort_values("timestamp")
    for _, alert in timeline.iterrows():
        render_alert_card(alert)


def render_alerts(alerts_df: pd.DataFrame, suppressed_count: int = 0):
    page_intro(
        "\u26A0", "Alerts",
        "Every detector finding, scored, explained and mapped to MITRE ATT&CK. Filter, inspect and export.",
    )
    if alerts_df.empty:
        st.success("No alerts - nothing crossed a detection threshold in this log.")
        if suppressed_count:
            st.caption(f"{suppressed_count} alert(s) suppressed by analyst verdicts.")
        return

    counts = alerts_df["severity_label"].value_counts()
    kpi_row([
        dict(label="Total alerts", value=f"{len(alerts_df):,}",
             sub="in selected range", accent=ACCENT, icon="\u26A0"),
        dict(label="Critical", value=f"{int(counts.get('Critical', 0)):,}",
             sub="immediate review", accent=SEV["Critical"], icon="\U0001F6A8"),
        dict(label="High", value=f"{int(counts.get('High', 0)):,}",
             sub="priority queue", accent=SEV["High"], icon="\u25B2"),
        dict(label="Medium / Low", value=f"{int(counts.get('Medium', 0) + counts.get('Low', 0)):,}",
             sub="contextual findings", accent=SEV["Medium"], icon="\u25CF"),
        dict(label="Suppressed", value=f"{suppressed_count:,}",
             sub="by analyst verdicts", accent=MUTED, icon="\u2298"),
    ])

    render_severity_legend()
    if suppressed_count:
        st.caption(f"{suppressed_count} alert(s) hidden by analyst verdicts (see Triage).")

    with st.container(border=True):
        panel_title("Filters", "narrow the alert queue")
        col1, col2, col3 = st.columns([1, 1, 2])
        all_sev = SEV_ORDER
        sev_filter = col1.multiselect("Severity", all_sev, default=all_sev)
        detectors_present = sorted(alerts_df["detector"].unique())
        det_filter = col2.multiselect("Detector", detectors_present, default=detectors_present)
        search = col3.text_input("Search domain or IP", "")

    filtered = alerts_df[
        alerts_df["severity_label"].isin(sev_filter) & alerts_df["detector"].isin(det_filter)
    ]
    if search:
        mask = (
            filtered["domain"].str.contains(search, case=False, na=False)
            | filtered["src_ip"].str.contains(search, case=False, na=False)
        )
        filtered = filtered[mask]

    st.caption(f"{len(filtered)} of {len(alerts_df)} alerts shown")

    top_critical = filtered[filtered["severity_label"] == "Critical"].head(3)
    if not top_critical.empty:
        section("Highest priority", "critical findings first")
        for _, row in top_critical.iterrows():
            render_alert_card(row)

    section("All matching alerts", "sortable table")
    with st.container(border=True):
        display_cols = [
            "alert_id", "timestamp", "severity_label", "detector", "src_ip",
            "domain", "mitre_id", "reason",
        ]
        nice_names = {
            "alert_id": "Alert ID", "timestamp": "Timestamp", "severity_label": "Severity",
            "detector": "Detector", "src_ip": "Source IP", "domain": "Domain",
            "mitre_id": "MITRE ID", "reason": "Reason",
        }
        st.dataframe(
            filtered[display_cols].rename(columns=nice_names).sort_values(
                "Severity", key=lambda s: s.map({"Critical": 0, "High": 1, "Medium": 2, "Low": 3})
            ),
            width="stretch", hide_index=True,
            column_config={
                "Alert ID": st.column_config.TextColumn("Alert ID", width="small"),
                "Timestamp": st.column_config.DatetimeColumn(
                    "Timestamp", format="MMM DD, HH:mm",
                ),
                "Severity": st.column_config.TextColumn("Severity", width="small"),
                "Detector": st.column_config.TextColumn("Detector", width="medium"),
                "Source IP": st.column_config.TextColumn("Source IP", width="small"),
                "Domain": st.column_config.TextColumn("Domain", width="medium"),
                "MITRE ID": st.column_config.TextColumn("MITRE ID", width="small"),
                "Reason": st.column_config.TextColumn("Reason", width="large"),
            },
        )

    csv_bytes = filtered.drop(columns=["evidence"]).to_csv(index=False).encode("utf-8")
    st.download_button(
        "Export filtered alerts to CSV", data=csv_bytes,
        file_name="dns_alerts_export.csv", mime="text/csv",
        width="stretch",
    )


# ---------------------------------------------------------------------------
# Domain Detail - reusable SOC components
# ---------------------------------------------------------------------------

_BADGE_TONE = {
    "malicious": "malicious", "critical": "malicious",
    "suspicious": "suspicious", "high": "suspicious",
    "medium": "medium",
    "clean": "clean", "low": "clean",
}
_BADGE_LABEL = {
    "malicious": "Malicious", "critical": "Critical",
    "suspicious": "Suspicious", "high": "High",
    "medium": "Medium",
    "clean": "Clean", "low": "Low",
}
_VERDICT_COLOR = {
    "malicious": SEV["Critical"],
    "suspicious": SEV["High"],
    "clean": ACCENT_3,
    "unknown": MUTED,
}

_RECORD_COLORS = {
    "A": ACCENT,
    "AAAA": ACCENT_2,
    "MX": "#7FA8F8",
    "TXT": SEV["Medium"],
    "NS": ACCENT_3,
    "CNAME": SEV["High"],
    "PTR": MUTED,
    "SOA": "#A78BFA",
    "SRV": "#F472B6",
}


def _fmt_ts(value, fmt: str = "%b %d, %Y %H:%M") -> str:
    if value is None:
        return "\u2014"
    try:
        ts = pd.Timestamp(value)
    except (ValueError, TypeError):
        return "\u2014"
    if pd.isna(ts):
        return "\u2014"
    return ts.strftime(fmt)


def _fmt_num(value) -> str:
    try:
        return f"{int(value):,}"
    except (TypeError, ValueError):
        return "\u2014"


def threat_badge(label: str, tone: str | None = None,
                 text: str | None = None) -> str:
    """Reusable threat-status pill. ``tone`` wins over ``label`` if both given."""
    key = str(tone or label or "").strip().lower()
    css = _BADGE_TONE.get(key, "unknown")
    body = text or _BADGE_LABEL.get(key, str(label))
    return (
        f'<span class="dd-badge {css}">'
        f'<span class="bdot" style="background:currentColor"></span>'
        f'{_esc(body)}</span>'
    )


def metric_row(items) -> None:
    """Reusable metric-card row (delegates to the shared KPI card renderer)."""
    kpi_row(items)


def domain_header(stats: dict, vt_result: dict | None = None,
                  is_demo: bool = False) -> None:
    """Domain identity header: title + badges inline, then the metric meta line."""
    badge_parts = []
    if stats.get("max_severity"):
        badge_parts.append(threat_badge(stats["max_severity"]))
    elif stats.get("alerts"):
        badge_parts.append(threat_badge("low"))
    else:
        badge_parts.append(threat_badge("No findings", tone="unknown"))

    verdict = (vt_result or {}).get("verdict")
    if vt_result and vt_result.get("status") == "ok" and verdict in ("malicious", "suspicious"):
        badge_parts.append(threat_badge(verdict, text=f"{verdict.title()} (VirusTotal)"))
    elif not (vt_result or {}).get("status") == "ok":
        badge_parts.append(threat_badge("VT unknown", tone="unknown"))

    # Always make the dataset origin explicit so synthetic demo data is never
    # confused with real captured traffic or live intelligence.
    badge_parts.append(threat_badge("synthetic demo data", tone="unknown")
                       if is_demo else threat_badge("uploaded log", tone="unknown"))

    meta_items = [
        ("First Seen", _fmt_ts(stats.get("first_seen"), "%Y-%m-%d %H:%M:%S")),
        ("Last Seen", _fmt_ts(stats.get("last_seen"), "%Y-%m-%d %H:%M:%S")),
        ("Queries", _fmt_num(stats.get("total_queries"))),
        ("Hosts", _fmt_num(stats.get("hosts"))),
    ]
    meta_html = ' <span class="dd-sep">|</span> '.join(
        f'<span class="dd-meta-item"><span class="dd-meta-k">{_esc(k)}:</span> {_esc(v)}</span>'
        for k, v in meta_items
    )

    st.markdown(f"""
<div class="dd-head">
  <div class="dd-head-left">
    <div class="dd-globe">{svg_icon("globe", 23, ACCENT)}</div>
    <div>
      <div class="dd-titleline">
        <span class="dd-domain">{_esc(stats.get("domain", ""))}</span>
        <span class="dd-badges">{''.join(badge_parts)}</span>
      </div>
      <div class="dd-meta">{meta_html}</div>
    </div>
  </div>
</div>
""", unsafe_allow_html=True)


def enrichment_card(title: str, state: str, tone: str, main: str,
                    lines: list[str] | None = None, source: str = "") -> str:
    """One reusable enrichment-summary card."""
    lines_html = "".join(f'<div class="ec-line">{_esc(line)}</div>'
                         for line in (lines or []))
    src_html = f'<div class="ec-src">{_esc(source)}</div>' if source else ""
    return f"""
<div class="enrich-card">
  <div class="ec-head">
    <span class="ec-title">{_esc(title)}</span>
    <span class="ec-state {tone}">{_esc(state)}</span>
  </div>
  <div class="ec-main">{_esc(main)}</div>
  {lines_html}
  {src_html}
</div>
"""


def enrichment_grid(cards: list[str]) -> None:
    st.markdown(f'<div class="enrich-grid">{"".join(cards)}</div>',
                unsafe_allow_html=True)


def assessment_banner(assessment: dict) -> None:
    """Security assessment banner built from real detector/risk/VT inputs."""
    level = assessment.get("level", "clean")
    icons = {"critical": "!", "high": "!", "medium": "i",
             "low": "\u2713", "clean": "\u2713"}
    st.markdown(f"""
<div class="assess-banner assess-{level}">
  <div class="ab-icon">{icons.get(level, 'i')}</div>
  <div>
    <div class="ab-title">{_esc(assessment.get('headline', ''))}</div>
    <div class="ab-body">{_esc(assessment.get('body', ''))}</div>
  </div>
</div>
""", unsafe_allow_html=True)


def detection_table(vt_result: dict, key: str = "engines") -> None:
    """Render the real VirusTotal engine verdicts - never fabricated."""
    engines = (vt_result or {}).get("engines") or []
    if not engines:
        st.info("No engine results available.")
        return
    frame = pd.DataFrame(engines).rename(columns={
        "engine": "Engine", "category": "Verdict",
        "result": "Result", "method": "Method",
    })
    hide_clean = st.toggle("Hide engines that did not detect anything",
                           value=False, key=f"{key}_hide_clean")
    if hide_clean:
        frame = frame[frame["Verdict"].isin(["malicious", "suspicious"])]
        if frame.empty:
            st.caption("No engine flagged this indicator.")
            return
    st.dataframe(
        frame, width="stretch", hide_index=True, height=320,
        column_config={
            "Engine": st.column_config.TextColumn("Engine", width="medium"),
            "Verdict": st.column_config.TextColumn("Verdict", width="small"),
            "Result": st.column_config.TextColumn("Result", width="medium"),
            "Method": st.column_config.TextColumn("Method", width="small"),
        },
    )


def _vt_status_pill(connected: bool) -> str:
    if connected:
        return '<span class="ec-state ok">integrated</span>'
    return '<span class="ec-state off">not connected</span>'


def _vt_summary_panel(vt_result: dict, vt_status: dict, domain: str) -> None:
    """Left-hand VirusTotal analysis panel (markup only)."""
    connected = bool(vt_status.get("connected"))
    verdict = (vt_result or {}).get("verdict", "unknown")
    color = _VERDICT_COLOR.get(verdict, MUTED)

    if not connected:
        st.markdown(f"""
<div class="intel-panel">
  <div class="ec-head"><span class="ec-title">VirusTotal Analysis</span>{_vt_status_pill(False)}</div>
  <div class="ec-main" style="margin-top:6px;">VirusTotal integration not connected.</div>
  <div class="ec-line">{_esc(vt_status.get('detail', ''))}</div>
  <div class="ec-src">source: virustotal &middot; not queried</div>
</div>
""", unsafe_allow_html=True)
        return

    ratio = (vt_result or {}).get("ratio", "0/0")
    categories = (vt_result or {}).get("categories") or []
    reputation = (vt_result or {}).get("reputation")
    last = (vt_result or {}).get("last_analysis_date")
    last_fmt = _fmt_ts(last) if last else "\u2014"
    if isinstance(last, (int, float)) and last:
        last_fmt = _fmt_ts(pd.Timestamp(int(last), unit="s", tz="UTC"))
    status = (vt_result or {}).get("status")

    if status != "ok":
        message = (vt_result or {}).get("reason", "No VirusTotal data.")
        st.markdown(f"""
<div class="intel-panel">
  <div class="ec-head"><span class="ec-title">VirusTotal Analysis</span>{_vt_status_pill(True)}</div>
  <div class="ec-main" style="margin-top:6px;">No data returned</div>
  <div class="ec-line">{_esc(message)}</div>
  <div class="ec-src">source: virustotal &middot; status {_esc(status or 'unknown')}</div>
</div>
""", unsafe_allow_html=True)
        return

    st.markdown(f"""
<div class="intel-panel">
  <div class="ec-head"><span class="ec-title">VirusTotal Analysis</span>{_vt_status_pill(True)}</div>
  <div class="ec-line" style="margin-top:2px;">Reputation and threat intelligence from VirusTotal.</div>
  <div class="intel-ratio">
    <span class="big" style="color:{color}">{_esc(ratio)}</span>
    <span class="of">engines flagged</span>
  </div>
  <div class="kv"><span class="k">Verdict</span><span class="v" style="color:{color}">{_esc(verdict.title())}</span></div>
  <div class="kv"><span class="k">Category</span><span class="v">{_esc(', '.join(categories[:3]) if categories else 'none reported')}</span></div>
  <div class="kv"><span class="k">Community score</span><span class="v">{_esc(reputation if reputation is not None else '\u2014')}</span></div>
  <div class="kv"><span class="k">Last analysis</span><span class="v">{_esc(last_fmt)}</span></div>
  <div class="ec-src">source: virustotal &middot; cached {_esc(str((vt_result or {}).get('cached', False)).lower())}</div>
</div>
""", unsafe_allow_html=True)


def _engine_top_panel(vt_result: dict, vt_status: dict) -> None:
    """Middle column: the most relevant engine verdicts as a compact list."""
    connected = bool(vt_status.get("connected"))
    result = vt_result or {}

    if not connected:
        st.markdown(f"""
<div class="intel-panel">
  <div class="ec-head"><span class="ec-title">Detection Engines (Top 5)</span>{_vt_status_pill(False)}</div>
  <div class="ec-main" style="margin-top:6px;">VirusTotal integration not connected.</div>
  <div class="ec-line">{_esc(vt_status.get('detail', ''))}</div>
</div>
""", unsafe_allow_html=True)
        return

    status = result.get("status")
    if status and status != "ok":
        message = result.get("reason", "No VirusTotal data.")
        st.markdown(f"""
<div class="intel-panel">
  <div class="ec-head"><span class="ec-title">Detection Engines (Top 5)</span>{_vt_status_pill(True)}</div>
  <div class="ec-main" style="margin-top:6px;">No data returned</div>
  <div class="ec-line">{_esc(message)}</div>
  <div class="ec-src">source: virustotal &middot; status {_esc(status)}</div>
</div>
""", unsafe_allow_html=True)
        return

    engines = list(result.get("engines") or []) if status == "ok" else []
    severity_rank = {"malicious": 0, "suspicious": 1, "timeout": 2}
    engines.sort(key=lambda e: (
        severity_rank.get(str(e.get("category", "")).lower(), 3),
        str(e.get("engine", "")).lower(),
    ))
    flagged = [e for e in engines
               if str(e.get("category", "")).lower() in ("malicious", "suspicious")]
    shown = (flagged or engines)[:5]
    total = result.get("total_engines", 0) or len(engines)
    last_checked = result.get("last_checked")
    last_fmt = _fmt_ts(last_checked) if last_checked else "\u2014"

    rows = []
    for e in shown:
        category = str(e.get("category", "")).lower()
        color = _VERDICT_COLOR.get(category, MUTED)
        label = e.get("result") or e.get("category") or "unknown"
        rows.append(
            f'<div class="engine-row">'
            f'<span class="engine-name">{_esc(e.get("engine", ""))}</span>'
            f'<span class="engine-verdict" style="color:{color}">{_esc(label)}</span>'
            f'</div>'
        )

    footer = (
        f"showing {len(shown)} of {_fmt_num(total)} engines"
        if flagged else "no engines flagged this indicator"
    )
    st.markdown(f"""
<div class="intel-panel">
  <div class="ec-head"><span class="ec-title">Detection Engines (Top 5)</span></div>
  <div class="ec-line" style="margin-top:2px;">Last checked: {_esc(last_fmt)}</div>
  <div class="engine-list">{''.join(rows) if rows else '<div class="ec-line">No engine results available.</div>'}</div>
  <div class="ec-src">{_esc(footer)} &middot; full list in Threat Intelligence</div>
</div>
""", unsafe_allow_html=True)


def _domain_actions_menu(domain: str, stats: dict, alerts: pd.DataFrame,
                         rdap: dict | None, vt_result: dict) -> None:
    """Contents of the analyst Actions popover (copy / export JSON)."""
    st.markdown("**Copy domain**")
    st.code(domain, language=None)

    st.markdown("**Export domain information**")
    payload = {
        "domain": domain,
        "generated_at": pd.Timestamp.now("UTC").isoformat(),
        "stats": {k: (str(v) if isinstance(v, (pd.Timestamp,)) else v)
                  for k, v in stats.items()},
        "rdap": rdap,
        "virustotal": {k: vt_result.get(k) for k in
                       ("status", "verdict", "ratio", "categories",
                        "reputation", "last_analysis_date", "fetched_at")},
        "alerts": alerts[[c for c in
                          ("alert_id", "timestamp", "detector", "severity_label",
                           "src_ip", "domain", "reason")
                          if c in alerts.columns]].astype(str).to_dict("records"),
    }
    st.download_button(
        "Download JSON", data=json.dumps(payload, indent=2, default=str),
        file_name=f"{domain.replace('.', '_')}_domain.json",
        mime="application/json", width="stretch",
    )


def _blocklist_review_block(domain: str, alerts: pd.DataFrame, cfg) -> None:
    """Review gate + exports for adding a domain to the blocklist.

    Delegates to the shared export pipeline (``export_blocklist`` /
    ``export_rpz``) so the explicit-review requirement, severity policy and
    allowlist protections are always enforced - nothing is ever auto-blocked.
    """
    from common import is_allowlisted
    if is_allowlisted(domain, cfg.allowlists.domains):
        st.warning("This domain is allowlisted; blocking exports are disabled.")
        return
    reviewed = st.checkbox(
        "I have reviewed this domain and want it blocked",
        key=f"bl_review::{domain}",
    )
    if not reviewed:
        st.caption("Review is required before any blocklist export.")
        return

    eligible = export_blocklist(alerts, cfg) if not alerts.empty else ""
    rpz = ""
    if not alerts.empty:
        try:
            rpz = export_rpz(alerts, cfg, approved=True)
        except ReviewRequired:
            rpz = ""
    if eligible.strip():
        st.download_button(
            "Download blocklist entry", eligible,
            file_name=f"{domain.replace('.', '_')}_blocklist.txt",
            mime="text/plain", width="stretch",
        )
    else:
        st.caption(
            f"No eligible blocklist entry: alerts are below the "
            f"severity policy threshold ({cfg.export.min_score:.0f}) "
            f"or the domain is allowlisted."
        )
    if rpz.strip():
        st.download_button(
            "Download RPZ zone", rpz,
            file_name=f"{domain.replace('.', '_')}_rpz.zone",
            mime="text/plain", width="stretch",
        )


def _assessment_action_row(domain: str, stats: dict, vt_result: dict,
                           alerts: pd.DataFrame, cfg) -> None:
    """Assessment banner with the analyst Add-to-Blocklist gate beside it."""
    from common import is_allowlisted
    banner_col, action_col = st.columns([0.84, 0.16], gap="small",
                                        vertical_alignment="center")
    with banner_col:
        assessment_banner(build_assessment(stats, vt_result))
    with action_col:
        if is_allowlisted(domain, cfg.allowlists.domains):
            st.caption("Allowlisted - blocking exports are disabled.")
        else:
            with st.popover("Add to Blocklist", width="stretch"):
                _blocklist_review_block(domain, alerts, cfg)


def _domain_info_panel(domain: str, stats: dict, rdap: dict | None,
                       rdap_enabled: bool, cfg) -> None:
    """Registration facts from RDAP; never a fabricated WHOIS response."""
    if rdap and rdap.get("status") not in ("not_found", "error"):
        registrar = rdap.get("registrar") or "\u2014"
        registered = _fmt_ts(rdap.get("registered"), "%b %d, %Y")
        expiration = _fmt_ts(rdap.get("expiration"), "%b %d, %Y")
        age = rdap.get("age_days")
        age_text = f"{age:,.0f} days" if isinstance(age, (int, float)) else "\u2014"
    else:
        registrar = expiration = "\u2014"
        registered = "\u2014"
        age_text = "\u2014"

    note = (
        "source: rdap.org (live lookup enabled)" if rdap_enabled
        else "source: RDAP disabled (offline mode) \u2014 enable the toggle to query"
    )
    rdap_link = f"https://rdap.org/domain/{domain}"

    st.markdown(f"""
<div class="info-grid">
  <div>
    <div class="kv"><span class="k">Domain</span><span class="v">{_esc(domain)}</span></div>
    <div class="kv"><span class="k">Registrar</span><span class="v">{_esc(registrar)}</span></div>
    <div class="kv"><span class="k">Registered on</span><span class="v">{_esc(registered)}</span></div>
  </div>
  <div>
    <div class="kv"><span class="k">Expires on</span><span class="v">{_esc(expiration)}</span></div>
    <div class="kv"><span class="k">Age</span><span class="v">{_esc(age_text)}</span></div>
    <div class="kv"><span class="k">WHOIS</span><span class="v"><a href="{rdap_link}" target="_blank">View WHOIS</a></span></div>
  </div>
</div>
<div class="dd-note">{_esc(note)}</div>
""", unsafe_allow_html=True)


def _intel_cards(domain: str, stats: dict, vt_result: dict, rdap: dict | None,
                 rdap_enabled: bool, geo: dict, related: pd.DataFrame,
                 intel_hits: set[str]) -> list[str]:
    """The five enrichment-summary cards required by the SOC layout."""

    # 1. VirusTotal
    if (vt_result or {}).get("status") == "ok":
        verdict = str(vt_result.get("verdict", "unknown")).title()
        vt_card = enrichment_card(
            "VirusTotal", verdict, "ok" if verdict.lower() == "clean" else "warn",
            f"{vt_result.get('ratio', '0/0')} engines flagged",
            [f"{vt_result.get('malicious', 0)} malicious, "
             f"{vt_result.get('suspicious', 0)} suspicious"],
            f"source: virustotal &middot; {_fmt_ts(vt_result.get('fetched_at'))}",
        )
    elif (vt_result or {}).get("status") == "unavailable":
        vt_card = enrichment_card(
            "VirusTotal", "not connected", "off",
            "VirusTotal integration not connected.",
            ["Enable it in config.yaml and set the API key."],
            "source: virustotal &middot; disabled",
        )
    else:
        vt_card = enrichment_card(
            "VirusTotal", "no data", "off", "No VirusTotal record",
            [str(vt_result.get("reason", ""))], "source: virustotal",
        )

    # 2. WHOIS / RDAP
    if rdap and rdap.get("registrar"):
        rdap_card = enrichment_card(
            "WHOIS / RDAP", "available", "ok",
            str(rdap.get("registrar")),
            [f"registered {_fmt_ts(rdap.get('registered'), '%b %d, %Y')}",
             f"age {rdap.get('age_days', 0):,.0f} days"
             if isinstance(rdap.get("age_days"), (int, float)) else "age unknown"],
            "source: rdap.org",
        )
    else:
        rdap_card = enrichment_card(
            "WHOIS / RDAP", "unavailable", "off",
            "No registration data" if rdap_enabled else "RDAP offline",
            ["Enable live RDAP lookup in the Domain Information panel."],
            "source: rdap.org",
        )

    # 3. GeoIP
    if geo and geo.get("status") == "ok":
        geo_card = enrichment_card(
            "GeoIP", "available", "ok",
            str(geo.get("country") or "unknown"),
            [str(geo.get("org") or geo.get("city") or "")],
            f"source: geoip &middot; {_fmt_ts(geo.get('fetched_at'))}",
        )
    else:
        geo_card = enrichment_card(
            "GeoIP", "unavailable", "off", "No local GeoIP database",
            ["Configure enrichment.geoip.database_path."], "source: geoip",
        )

    # 4. Related domains
    if related is not None and not related.empty:
        top = ", ".join(related["registrable_domain"].head(2).tolist())
        rel_card = enrichment_card(
            "Related Domains", f"{len(related)} found", "warn",
            top, ["sharing observed response IPs"],
            "source: local DNS observations",
        )
    else:
        rel_card = enrichment_card(
            "Related Domains", "none", "off", "No shared infrastructure",
            ["No other domain resolved to the same IPs."],
            "source: local DNS observations",
        )

    # 5. Threat intelligence report
    if domain in intel_hits:
        intel_card = enrichment_card(
            "Threat Intel Report", "match", "bad", "Listed in local intel",
            ["Corroborating evidence only; not a sole verdict."],
            "source: local intel files",
        )
    elif intel_hits:
        intel_card = enrichment_card(
            "Threat Intel Report", "no match", "ok", "Not in local intel",
            [f"{len(intel_hits):,} indicators loaded"],
            "source: local intel files",
        )
    else:
        intel_card = enrichment_card(
            "Threat Intel Report", "unavailable", "off", "No intel files loaded",
            ["Set enrichment.intel_files in config.yaml."],
            "source: local intel files",
        )

    return [vt_card, rdap_card, geo_card, rel_card, intel_card]


def _query_charts(grp: pd.DataFrame, breakdown: dict) -> None:
    """Reusable query-analysis charts (Altair, real selected-domain data)."""
    if grp.empty:
        st.info("No queries for this domain in the selected range.")
        return

    chart_timeseries(grp)

    left, right = st.columns(2, gap="large")
    with left:
        panel_title("Record types", "query type distribution")
        chart_donut(breakdown["record_types"], _RECORD_COLORS, height=250)
    with right:
        panel_title("Response codes", "resolution outcomes")
        chart_donut(breakdown["responses"], RESP_COLORS, height=250)

    left, right = st.columns(2, gap="large")
    with left:
        panel_title("Top source hosts", "by query volume")
        chart_barh(breakdown["source_ips"].head(10), color=ACCENT, height=280)
    with right:
        panel_title("Most-queried names", "fully-qualified")
        top = top_subdomains(grp, grp["registrable_domain"].iloc[0], limit=10)
        if top.empty:
            st.info("No query names recorded.")
        else:
            chart_barh(
                top.set_index("query_name")["queries"], color=ACCENT_2, height=280,
            )


def _host_table(hosts: pd.DataFrame) -> None:
    """Reusable related-hosts table."""
    if hosts.empty:
        st.info("No hosts observed querying this domain.")
        return
    view = hosts.rename(columns={
        "src_ip": "Source IP", "queries": "Queries", "first_seen": "First seen",
        "last_seen": "Last seen", "n_alerts": "Alerts",
        "max_severity": "Max severity", "risk_score": "Risk",
        "detectors": "Detectors",
    })
    st.dataframe(
        view, width="stretch", hide_index=True,
        column_config={
            "Source IP": st.column_config.TextColumn("Source IP", width="small"),
            "Queries": st.column_config.NumberColumn("Queries", format="%d", width="small"),
            "First seen": st.column_config.DatetimeColumn("First seen", format="MMM DD, HH:mm"),
            "Last seen": st.column_config.DatetimeColumn("Last seen", format="MMM DD, HH:mm"),
            "Alerts": st.column_config.NumberColumn("Alerts", format="%d", width="small"),
            "Max severity": st.column_config.TextColumn("Max severity", width="small"),
            "Risk": st.column_config.ProgressColumn("Risk", min_value=0, max_value=100, format="%d"),
            "Detectors": st.column_config.TextColumn("Detectors", width="large"),
        },
    )


def _go_to_host_investigation(src_ip: str) -> None:
    # The nav radio is a widget; its state cannot be assigned after it has been
    # instantiated in this run. Queue a redirect that ``main()`` applies before
    # creating the radio on the next run.
    st.session_state["focus_host"] = src_ip
    st.session_state["nav_redirect"] = "Host Investigation"
    st.rerun()


def _domain_tab_overview(domain: str, stats: dict, vt_result: dict,
                         vt_status: dict, rdap: dict | None,
                         allow_rdap: bool, cfg) -> None:
    """Overview top row, matching the SOC mock: VT | engines | domain info."""
    vt_col, eng_col, info_col = st.columns([1.06, 0.97, 0.97], gap="large")
    with vt_col:
        _vt_summary_panel(vt_result, vt_status, domain)
    with eng_col:
        _engine_top_panel(vt_result, vt_status)
    with info_col:
        _domain_info_panel(domain, stats, rdap, allow_rdap, cfg)

    holder = st.empty()
    if vt_status.get("connected"):
        if holder.button("Recheck VirusTotal", key=f"vt_recheck::{domain}"):
            st.session_state[f"vt_domain::{domain}"] = \
                VirusTotal(get_config()).lookup_domain(domain, force=True)
            st.rerun()


def _domain_tab_queries(grp: pd.DataFrame, breakdown: dict) -> None:
    total = int(len(grp))
    if total == 0:
        st.info("No queries for this domain in the selected range.")
        return
    nx_rate = 0.0
    if "response_code" in grp.columns:
        nx_rate = float((grp["response_code"] == "NXDOMAIN").mean() * 100)
    metric_row([
        dict(label="Total queries", value=f"{total:,}", sub="selected domain",
             accent=ACCENT, icon="\U0001F4E1"),
        dict(label="Record types", value=f"{breakdown['record_types'].shape[0]:,}",
             sub="distinct qtypes", accent=ACCENT_2, icon="\U0001F5C2"),
        dict(label="NXDOMAIN rate", value=f"{nx_rate:.0f}%",
             sub="failed resolutions",
             accent=SEV["Critical"] if nx_rate > 20 else ACCENT_3, icon="\u26A0"),
        dict(label="Query names", value=f"{breakdown['query_names'].shape[0]:,}",
             sub="unique FQDNs", accent=ACCENT_3, icon="\U0001F517"),
    ])
    first_seen = grp["timestamp"].min() if "timestamp" in grp.columns else None
    last_seen = grp["timestamp"].max() if "timestamp" in grp.columns else None
    st.markdown(
        f'<div class="dd-note">first seen {_esc(_fmt_ts(first_seen))} '
        f'&middot; last seen {_esc(_fmt_ts(last_seen))} '
        f'&middot; source: local DNS events</div>',
        unsafe_allow_html=True,
    )

    _query_charts(grp, breakdown)

    left, right = st.columns(2, gap="large")
    with left:
        panel_title("Top queried subdomains", "real observations")
        top = top_subdomains(grp, grp["registrable_domain"].iloc[0], limit=12)
        if top.empty:
            st.info("No query names recorded.")
        else:
            st.dataframe(
                top.rename(columns={"query_name": "Query name", "queries": "Queries",
                                    "hosts": "Hosts"}),
                width="stretch", hide_index=True,
                column_config={
                    "Query name": st.column_config.TextColumn("Query name", width="large"),
                    "Queries": st.column_config.NumberColumn("Queries", format="%d"),
                    "Hosts": st.column_config.NumberColumn("Hosts", format="%d"),
                },
            )
    with right:
        panel_title("Response IPs", "answers observed")
        ips = response_ip_summary(grp, grp["registrable_domain"].iloc[0], limit=12)
        if ips.empty:
            st.info("No response IPs recorded.")
        else:
            st.dataframe(
                ips.rename(columns={"response_ip": "Answer IP", "queries": "Queries",
                                    "hosts": "Hosts", "first_seen": "First seen",
                                    "last_seen": "Last seen"}),
                width="stretch", hide_index=True,
                column_config={
                    "Answer IP": st.column_config.TextColumn("Answer IP", width="medium"),
                    "Queries": st.column_config.NumberColumn("Queries", format="%d"),
                    "Hosts": st.column_config.NumberColumn("Hosts", format="%d"),
                    "First seen": st.column_config.DatetimeColumn("First seen", format="MMM DD, HH:mm"),
                    "Last seen": st.column_config.DatetimeColumn("Last seen", format="MMM DD, HH:mm"),
                },
            )

    section("Query history", "chronological events")
    with st.container(border=True):
        st.dataframe(
            grp.sort_values("timestamp")[
                ["timestamp", "src_ip", "query_name", "query_type",
                 "response_code", "response_ip", "ttl"]
            ].rename(columns={
                "timestamp": "Timestamp", "src_ip": "Source IP",
                "query_name": "Query name", "query_type": "Type",
                "response_code": "Response", "response_ip": "Answer IP", "ttl": "TTL",
            }),
            width="stretch", hide_index=True,
            column_config={
                "Timestamp": st.column_config.DatetimeColumn("Timestamp", format="MMM DD, HH:mm:ss"),
                "Source IP": st.column_config.TextColumn("Source IP", width="small"),
                "Query name": st.column_config.TextColumn("Query name", width="large"),
                "Type": st.column_config.TextColumn("Type", width="small"),
                "Response": st.column_config.TextColumn("Response", width="small"),
                "Answer IP": st.column_config.TextColumn("Answer IP", width="medium"),
                "TTL": st.column_config.NumberColumn("TTL", format="%d", width="small"),
            },
        )


def _domain_tab_hosts(hosts: pd.DataFrame) -> None:
    _host_table(hosts)
    if hosts.empty:
        return

    flagged = hosts[hosts["n_alerts"] > 0]
    st.markdown('<div class="dd-section-gap"></div>', unsafe_allow_html=True)
    if flagged.empty:
        st.caption("No host raised an alert for this domain, so there is "
                   "nothing to open in Host Investigation.")
        return
    choice = st.selectbox("Inspect a flagged host", flagged["src_ip"].tolist(),
                          key="dd_host_choice")
    if st.button("Open Host Investigation", width="content"):
        _go_to_host_investigation(choice)


def _domain_tab_intel(domain: str, vt_result: dict, vt_status: dict, geo: dict,
                      related: pd.DataFrame, intel_hits: set[str],
                      ips: pd.DataFrame, cfg) -> None:
    panel_title("VirusTotal domain report", "API v3")
    if not vt_status.get("connected"):
        st.info("VirusTotal integration not connected.")
        st.caption(vt_status.get("detail", ""))
    else:
        left, right = st.columns([1, 1], gap="large")
        with left:
            _vt_summary_panel(vt_result, vt_status, domain)
        with right:
            detection_table(vt_result, key="dd_intel_engines")

    if not ips.empty:
        section("Response IP reputation", "inspect an answer IP")
        ip_choice = st.selectbox("Choose an answer IP", ips["response_ip"].tolist(),
                                 key="dd_ip_choice")
        vt = VirusTotal(cfg)
        geo_ip = geo or {}
        col_a, col_b = st.columns([1, 1], gap="large")
        with col_a:
            ip_result = vt.lookup_ip(ip_choice)
            if ip_result.get("status") == "ok":
                color = _VERDICT_COLOR.get(ip_result.get("verdict"), MUTED)
                st.markdown(f"""
<div class="intel-panel">
  <div class="ec-head"><span class="ec-title">VirusTotal IP</span>{_vt_status_pill(True)}</div>
  <div class="intel-ratio"><span class="big" style="color:{color}">{_esc(ip_result.get('ratio', '0/0'))}</span>
    <span class="of">engines flagged</span></div>
  <div class="kv"><span class="k">Verdict</span><span class="v" style="color:{color}">{_esc(str(ip_result.get('verdict', '')).title())}</span></div>
  <div class="kv"><span class="k">Owner</span><span class="v">{_esc(ip_result.get('as_owner') or '\u2014')}</span></div>
  <div class="kv"><span class="k">Country</span><span class="v">{_esc(ip_result.get('country') or '\u2014')}</span></div>
  <div class="ec-src">source: virustotal &middot; {_esc(_fmt_ts(ip_result.get('fetched_at')))}</div>
</div>
""", unsafe_allow_html=True)
            else:
                st.info(str(ip_result.get("reason", "No VirusTotal IP data.")))
        with col_b:
            if geo_ip.get("status") == "ok":
                st.markdown(f"""
<div class="intel-panel">
  <div class="ec-head"><span class="ec-title">GeoIP</span><span class="ec-state ok">available</span></div>
  <div class="kv"><span class="k">Country</span><span class="v">{_esc(geo_ip.get('country') or '\u2014')}</span></div>
  <div class="kv"><span class="k">City</span><span class="v">{_esc(geo_ip.get('city') or '\u2014')}</span></div>
  <div class="kv"><span class="k">ASN</span><span class="v">{_esc(geo_ip.get('asn') or '\u2014')}</span></div>
  <div class="kv"><span class="k">Org</span><span class="v">{_esc(geo_ip.get('org') or '\u2014')}</span></div>
  <div class="ec-src">source: geoip &middot; {_esc(_fmt_ts(geo_ip.get('fetched_at')))}</div>
</div>
""", unsafe_allow_html=True)
            else:
                st.info(str(geo_ip.get("reason", "GeoIP is not configured.")))
        st.caption("GeoIP is only shown when a local database is explicitly configured.")

    section("Related domains", "shared observed infrastructure")
    if related.empty:
        st.info("No other domain in this log resolved to the same IPs.")
    else:
        st.dataframe(
            related.rename(columns={"registrable_domain": "Domain",
                                    "shared_ips": "Shared IPs", "queries": "Queries"}),
            width="stretch", hide_index=True,
            column_config={
                "Domain": st.column_config.TextColumn("Domain", width="large"),
                "Shared IPs": st.column_config.NumberColumn("Shared IPs", format="%d"),
                "Queries": st.column_config.NumberColumn("Queries", format="%d"),
            },
        )

    section("Local threat intelligence", "offline indicator files")
    if not intel_hits:
        st.info("No local intel files configured (enrichment.intel_files).")
    elif domain in intel_hits:
        st.error(f"{domain} matches a local threat-intel indicator.")
    else:
        st.success(f"{domain} is not present in the {len(intel_hits):,} loaded indicators.")


def render_domain_detail(raw_df: pd.DataFrame, alerts_df: pd.DataFrame, cfg=None,
                         is_demo: bool = False):
    cfg = cfg or get_config()
    page_intro(
        "globe", "Domain Detail",
        "Single-domain investigation workspace: query history, detector evidence, "
        "related hosts and threat intelligence in one place.",
    )

    domain_options = sorted(d for d in raw_df["registrable_domain"].dropna().unique() if d)
    if not domain_options:
        st.info("No domains to inspect in this log.")
        return

    with st.container(border=True):
        panel_title("Scope", "pick a domain")
        only_flagged = st.checkbox("Show only domains with alerts", value=not alerts_df.empty,
                                   key="dd_only_flagged")
        if only_flagged and not alerts_df.empty:
            flagged = set()
            for value in alerts_df["domain"]:
                for part in str(value).split(";"):
                    flagged.add(split_domain(part)[1] or part)
            flagged.update(str(d) for d in alerts_df.get("registrable_domain", []) if d)
            narrowed = sorted(d for d in domain_options if d in flagged)
            if narrowed:
                domain_options = narrowed

        default_idx = 0
        if not alerts_df.empty:
            top_domain_raw = str(alerts_df.iloc[0]["domain"]).split(";")[0]
            top_reg = split_domain(top_domain_raw)[1] or top_domain_raw
            if top_reg in domain_options:
                default_idx = domain_options.index(top_reg)

        selected = st.selectbox("Choose a domain", domain_options, index=default_idx,
                                key="dd_domain_choice")

    stats = domain_stats(raw_df, alerts_df, selected)
    alerts = domain_alerts(alerts_df, selected)
    grp = domain_rows(raw_df, selected)
    breakdown = query_breakdown(raw_df, selected)
    hosts = domain_hosts(raw_df, alerts_df, selected)
    related = related_domains(raw_df, selected)
    ips = response_ip_summary(grp, selected, limit=12)

    vt = VirusTotal(cfg)
    vt_status = vt.status()
    vt_key = f"vt_domain::{selected}"
    if vt_key not in st.session_state:
        # Returns an explicit unavailable state when the integration is
        # disabled or the API key is missing - never a network call.
        st.session_state[vt_key] = vt.lookup_domain(selected)
    vt_result = st.session_state[vt_key]

    intel_hits: set[str] = set()
    try:
        intel_hits = load_intel_files(cfg.enrichment.intel_files)
    except Exception:
        intel_hits = set()

    # RDAP state is needed before the widgets render; read (never assign) the
    # widget's session key so the lookup below reflects the current toggle.
    allow_rdap = st.session_state.get(f"rdap_live::{selected}",
                                      not cfg.enrichment.offline)
    rdap = None
    try:
        rdap = RDAPEnricher(cfg).lookup(selected, offline=not allow_rdap)
    except Exception:
        rdap = None

    domain_header(stats, vt_result, is_demo=is_demo)

    _, toggle_col, open_col, act_col = st.columns([2.55, 1.0, 1.0, 0.9], gap="small")
    with toggle_col:
        st.toggle(
            "Live RDAP lookup",
            value=allow_rdap,
            key=f"rdap_live::{selected}",
            help="Offline by default. Enabling this sends only the registrable "
                 "domain to rdap.org.",
        )
    with open_col:
        st.link_button("Open in VirusTotal", virustotal_url(selected), width="stretch")
    with act_col:
        with st.popover("Actions", width="stretch"):
            _domain_actions_menu(selected, stats, alerts, rdap, vt_result)

    tabs = st.tabs(["Overview", "Query Analysis", "Related Hosts",
                    "Threat Intelligence (VirusTotal)"])

    with tabs[0]:
        _domain_tab_overview(selected, stats, vt_result, vt_status,
                             rdap, allow_rdap, cfg)

        geo = GeoIP(cfg)
        top_ip = ips.iloc[0]["response_ip"] if not ips.empty else ""
        geo_result = geo.lookup(top_ip) if top_ip else \
            {"status": "unavailable", "source": "geoip", "reason": "No response IPs."}

        section("Enrichment summary", "five independent sources")
        enrichment_grid(_intel_cards(
            selected, stats, vt_result, rdap, allow_rdap, geo_result,
            related, intel_hits,
        ))

        section("Security assessment", "composed from detector and intel evidence")
        _assessment_action_row(selected, stats, vt_result, alerts, cfg)

        section("Detector findings", f"{len(alerts)} alert(s) for this domain")
        if alerts.empty:
            st.info("No detector flagged this domain.")
        else:
            for _, row in alerts.iterrows():
                render_alert_card(row)

    with tabs[1]:
        _domain_tab_queries(grp, breakdown)

    with tabs[2]:
        _domain_tab_hosts(hosts)

    with tabs[3]:
        _domain_tab_intel(selected, vt_result, vt_status, geo_result, related,
                          intel_hits, ips, cfg)


def render_host_investigation(alerts_df: pd.DataFrame, host_risk_df: pd.DataFrame):
    page_intro(
        "\u25A3", "Host Investigation",
        "Pick a flagged host to see its risk score, the ATT&CK tactics it touched and the chronological story of its alerts.",
    )
    if host_risk_df.empty:
        st.info("No host has raised an alert in this log.")
        return

    options = host_risk_df["src_ip"].tolist()
    focus = st.session_state.pop("focus_host", None)
    default_idx = options.index(focus) if focus in options else 0
    selected = st.selectbox("Choose a host", options, index=default_idx)
    row = host_risk_df[host_risk_df["src_ip"] == selected].iloc[0]

    tactic_summary = host_tactic_summary(alerts_df, selected)
    tactics_touched = int(len(tactic_summary))

    col_a, col_b = st.columns([1, 2.4], gap="large")
    with col_a:
        with st.container(border=True):
            render_risk_gauge(float(row["risk_score"]), str(row["risk_label"]))
    with col_b:
        with st.container(border=True):
            st.markdown(f"""
<div class="panel-title">{_esc(selected)}<span>host investigation</span></div>
<div style="display:flex; gap:8px; flex-wrap:wrap; margin-bottom:12px;">
  <span class="chip">{int(row['n_alerts'])} alerts</span>
  <span class="chip">{int(row['n_detectors'])} independent detectors</span>
  <span class="chip">{tactics_touched} ATT&amp;CK tactic(s)</span>
</div>
<div class="alert-reason">{_esc(risk_formula_text())}</div>
""", unsafe_allow_html=True)
            kpi_row([
                dict(label="Alerts", value=f"{int(row['n_alerts']):,}", sub="on this host",
                     accent=SEV["High"], icon="\u26A0"),
                dict(label="Detectors", value=f"{int(row['n_detectors']):,}", sub="independent signals",
                     accent=ACCENT_2, icon="\U0001F50D"),
                dict(label="Tactics", value=f"{tactics_touched:,}", sub="ATT&CK stages",
                     accent=ACCENT, icon="\u25B2"),
            ])

    section("ATT&CK progression", "real tactics, in ATT&CK order")
    render_tactic_strip(tactic_summary)
    if not tactic_summary.empty:
        with st.container(border=True):
            st.dataframe(
                tactic_summary.rename(columns={
                    "tactic": "Tactic", "n_alerts": "Alerts",
                    "max_severity": "Top severity", "detectors": "Detectors",
                }),
                width="stretch", hide_index=True,
                column_config={
                    "Tactic": st.column_config.TextColumn("Tactic", width="medium"),
                    "Alerts": st.column_config.NumberColumn("Alerts", format="%d", width="small"),
                    "Top severity": st.column_config.TextColumn("Top severity", width="small"),
                    "Detectors": st.column_config.TextColumn("Detectors", width="large"),
                },
            )

    section(f"Alert timeline for {selected}", "chronological")
    timeline = host_alert_timeline(alerts_df, selected)
    for _, alert in timeline.iterrows():
        render_alert_card(alert)


def render_triage(alerts_df: pd.DataFrame):
    page_intro(
        "\u2696", "Triage",
        "Record analyst verdicts. They are stored in the local DuckDB store and applied on the next run.",
    )
    if alerts_df.empty:
        st.info("No alerts to triage.")
        return

    labels = alerts_df.apply(
        lambda row: f"{row['alert_id']} | {row['severity_label']} | {row['detector']} | {row['domain']}",
        axis=1,
    )
    selected_label = st.selectbox("Alert", labels.tolist())
    alert = alerts_df[labels == selected_label].iloc[0]

    render_alert_card(alert)
    with st.expander("Raw evidence", expanded=True):
        try:
            st.json(json.loads(alert["evidence"]))
        except Exception:
            st.code(str(alert["evidence"]))

    with st.container(border=True):
        panel_title("Analyst decision", "stored locally")
        note = st.text_input("Analyst note", "")
        cfg = get_config()
        store = Store(cfg.storage.directory)

        def _record(verdict: str):
            try:
                store.record_verdict(
                    fingerprint=str(alert["fingerprint"]), verdict=verdict,
                    alert_id=str(alert["alert_id"]), domain=str(alert["domain"]),
                    detector=str(alert["detector"]), note=note,
                )
                st.cache_data.clear()
                st.success(f"Recorded {verdict}. The alert will be applied on the next run.")
            except Exception as exc:
                st.error(f"Could not record verdict: {exc}")

        c1, c2, c3 = st.columns(3)
        if c1.button("True positive", width="stretch", type="primary"):
            _record("true_positive")
        if c2.button("False positive", width="stretch"):
            _record("false_positive")
        if c3.button("Suppress", width="stretch"):
            _record("suppress")

    try:
        verdicts = store.verdicts()
    except Exception:
        verdicts = pd.DataFrame()
    if not verdicts.empty:
        section("Recent verdicts", f"{len(verdicts)} recorded")
        with st.container(border=True):
            v = verdicts.tail(20).iloc[::-1].rename(columns={
                "alert_id": "Alert ID", "detector": "Detector", "domain": "Domain",
                "verdict": "Verdict", "note": "Note", "analyst": "Analyst",
                "created_at": "Recorded",
            })
            drop = [c for c in ("fingerprint",) if c in v.columns]
            st.dataframe(
                v.drop(columns=drop),
                width="stretch", hide_index=True,
                column_config={
                    "Alert ID": st.column_config.TextColumn("Alert ID", width="small"),
                    "Detector": st.column_config.TextColumn("Detector", width="medium"),
                    "Domain": st.column_config.TextColumn("Domain", width="medium"),
                    "Verdict": st.column_config.TextColumn("Verdict", width="small"),
                    "Note": st.column_config.TextColumn("Note", width="large"),
                    "Analyst": st.column_config.TextColumn("Analyst", width="small"),
                    "Recorded": st.column_config.DatetimeColumn(
                        "Recorded", format="MMM DD, HH:mm",
                    ),
                },
            )


def render_exports(alerts_df: pd.DataFrame):
    page_intro(
        "\u2913", "Response Exports",
        "Generate response artifacts from the current alert set. RPZ requires explicit review approval and checks the allowlist.",
    )
    if alerts_df.empty:
        st.info("No alerts to export.")
        return

    cfg = get_config()
    with st.container(border=True):
        panel_title("Export policy", "threshold and approval")
        min_score = st.slider("Minimum severity score", 0, 100, int(cfg.export.min_score), 5)
        approved = st.checkbox(
            "I have reviewed these domains and approve the RPZ / blocklist export",
            value=False,
        )

    try:
        rpz = export_rpz(alerts_df, min_score=min_score, approved=approved)
    except ReviewRequired:
        rpz = ""
        st.warning("RPZ export is locked until the review checkbox is ticked.")

    outputs = {
        "RPZ zone": (rpz, "dnsmon.rpz", "text/plain"),
        "Domain blocklist": (export_blocklist(alerts_df, min_score=min_score), "dnsmon_blocklist.txt", "text/plain"),
        "CEF / syslog": (export_cef(alerts_df, min_score=min_score), "dnsmon.cef", "text/plain"),
        "JSON lines": (export_json_lines(alerts_df, min_score=min_score), "dnsmon_alerts.jsonl", "application/json"),
        "Splunk HEC": (export_splunk_hec(alerts_df, min_score=min_score), "splunk_hec.json", "application/json"),
        "Elastic bulk": (export_elastic_bulk(alerts_df, min_score=min_score), "elastic_bulk.ndjson", "application/x-ndjson"),
        "STIX 2.1": (export_stix(alerts_df, min_score=min_score), "dnsmon_stix.json", "application/json"),
    }

    section("Available formats", "review before deploying")
    left, right = st.columns(2, gap="large")
    for i, (label, (text, filename, mime)) in enumerate(outputs.items()):
        target = left if i % 2 == 0 else right
        with target:
            with st.expander(label, expanded=False):
                if text:
                    st.download_button(
                        f"Download {label}", data=text.encode("utf-8"),
                        file_name=filename, mime=mime, key=f"download_{filename}",
                        width="stretch",
                    )
                    st.code(text[:2000] + ("\n..." if len(text) > 2000 else ""), language="text")
                else:
                    st.info("Nothing to export at this threshold (or approval missing).")


def render_live_status(raw_df: pd.DataFrame, alerts_df: pd.DataFrame, cfg):
    """Week 9: auto-refreshing status panel for a store updated by a
    streaming/batch job. The current in-memory analysis is shown separately
    because a Streamlit fragment only refreshes its own block."""
    from datetime import datetime, timezone

    page_intro(
        "activity", "Live Status",
        "Store freshness and ingest rate for the local DuckDB/Parquet store written by storage.py or a streaming job.",
    )

    def _store_panel():
        store = Store(cfg.storage.directory)
        if not store.has_data:
            st.info(
                f"No store at {store.directory}. Run `python storage.py` or "
                "point storage.directory at an existing store."
            )
            return
        summary = store.summary()
        last_seen = summary.get("last_seen")
        first_seen = summary.get("first_seen")
        lag = "n/a"
        eps = "n/a"
        if last_seen and last_seen != "NaT":
            last_ts = pd.Timestamp(last_seen)
            now = pd.Timestamp(datetime.now(timezone.utc).replace(tzinfo=None))
            lag_seconds = max(0.0, (now - last_ts).total_seconds())
            lag = f"{lag_seconds / 60:.1f} min"
            if first_seen and first_seen != "NaT":
                span = (last_ts - pd.Timestamp(first_seen)).total_seconds()
                if span > 0:
                    eps = f"{summary.get('events', 0) / span:.2f}/s"

        kpi_row([
            dict(label="Stored events", value=f"{summary.get('events', 0):,}",
                 sub="in the local store", accent=ACCENT, icon="\U0001F4BE"),
            dict(label="Stored alerts", value=f"{summary.get('alerts', 0):,}",
                 sub="persisted findings", accent=ACCENT_2, icon="\u26A0"),
            dict(label="Critical alerts", value=f"{summary.get('critical_alerts', 0):,}",
                 sub="stored critical", accent=SEV["Critical"], icon="\U0001F6A8"),
            dict(label="Ingest lag", value=lag,
                 sub="now - last event", accent=SEV["High"], icon="\u23F1"),
            dict(label="Events / second", value=eps,
                 sub="average over store span", accent=ACCENT_3, icon="\u26A1"),
        ])
        st.caption(
            f"Last event: {last_seen or 'n/a'} \u00b7 store: `{store.directory}`"
        )

    with st.container(border=True):
        interval = st.selectbox(
            "Auto-refresh", [0, 10, 30, 60], index=1,
            format_func=lambda seconds: "Off" if not seconds else f"every {seconds}s",
        )
        if interval and hasattr(st, "fragment"):
            @st.fragment(run_every=f"{interval}s")
            def _panel():
                _store_panel()
            _panel()
        else:
            _store_panel()

    section("Current analysis", "this page load")
    last = raw_df["timestamp"].max() if not raw_df.empty else None
    kpi_row([
        dict(label="Events", value=f"{len(raw_df):,}", sub="in view",
             accent=ACCENT, icon="\U0001F4E1"),
        dict(label="Alerts", value=f"{len(alerts_df):,}", sub="in view",
             accent=ACCENT_2, icon="\u26A0"),
        dict(label="Flagged hosts", value=f"{alerts_df['src_ip'].nunique() if not alerts_df.empty else 0:,}",
             sub="with at least one alert", accent=SEV["High"], icon="\U0001F5A5"),
        dict(label="Last event",
             value=last.strftime("%b %d, %H:%M") if last is not None else "n/a",
             sub="in current view", accent=ACCENT_3, icon="\u23F1"),
    ])


def render_performance(raw_df: pd.DataFrame, alerts_df: pd.DataFrame):
    page_intro(
        "gauge", "Detector Performance",
        "Precision, recall and F1 against the bundled synthetic ground truth. Validate thresholds on real captures before relying on them.",
    )

    result = evaluate_against_ground_truth(raw_df, alerts_df)
    if result is None:
        st.info(
            "No ground-truth labels found on this log (real / uploaded logs don't carry them). "
            "Switch to the bundled synthetic demo data to see precision, recall and F1."
        )
        return

    overall = result["overall"]
    kpi_row([
        dict(label="Alerts evaluated", value=f"{overall['alerts']:,}",
             sub="raised on demo data", accent=ACCENT, icon="\u26A0"),
        dict(label="Macro recall", value=f"{overall['macro_recall']:.2f}",
             sub="scenario average", accent=ACCENT_3, icon="\u25B2"),
        dict(label="Macro precision", value=f"{overall['macro_precision']:.2f}",
             sub="scenario average", accent=ACCENT_2, icon="\u25C6"),
        dict(label="Macro F1", value=f"{overall['macro_f1']:.2f}",
             sub="harmonic mean", accent=SEV["High"], icon="\u2696"),
    ])

    section("Per-scenario metrics", "recall / precision / F1")
    with st.container(border=True):
        chart_grouped_metrics(result["per_scenario"])
    with st.container(border=True):
        st.dataframe(result["per_scenario"], width="stretch", hide_index=True)

    fp_pct = result["false_positive_rate"] * 100
    st.markdown(
        f"**False-positive rate on purely-benign hosts:** {fp_pct:.1f}% "
        f"({len(result['false_positive_hosts'])} of {result['benign_hosts_total']} hosts)"
    )
    if result["false_positive_hosts"]:
        st.caption("Hosts: " + ", ".join(result["false_positive_hosts"]))

    st.markdown("""
---
**Reading this table:** recall is measured at the (host, domain) pair level for
dga/tunneling/beaconing/typosquat, and at host level for nxdomain_flood. Precision
excludes alerts on *other* labelled attack scenarios (e.g. the NRD detector
correctly flagging a newly registered DGA C2 domain), so it is not penalised for
true findings outside the scenario label. Confidence intervals are Wilson 95%.
The bundled data is synthetic; thresholds still need validation on real captures.
""")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    st.set_page_config(
        page_title="DNS Security | Operations",
        page_icon="\U0001F6E1\uFE0F", layout="wide",
        initial_sidebar_state="expanded",
    )
    st.markdown(CUSTOM_CSS, unsafe_allow_html=True)
    cfg = get_config()

    # Apply a deferred navigation redirect *before* the nav radio is created,
    # which is the only point where its session-state key may be assigned.
    redirect = st.session_state.pop("nav_redirect", None)
    if redirect:
        st.session_state["nav_page"] = redirect

    st.sidebar.markdown(f"""
<div class="side-brand">
  <div class="side-logo">{svg_icon("shield", 22, "#04121A", 2.0)}</div>
  <div>
    <div class="side-name">DNS SECURITY</div>
    <div class="side-sub">Operations Centre</div>
  </div>
</div>
""", unsafe_allow_html=True)
    st.sidebar.markdown('<div class="side-label">Command Centre</div>', unsafe_allow_html=True)
    page = st.sidebar.radio(
        "Navigate",
        ["Overview", "Incidents", "Alerts", "Domain Detail", "Host Investigation",
         "Triage", "Exports", "Live Status", "Detector Performance"],
        format_func=lambda p: f":material/{MATERIAL_ICONS.get(p, 'circle')}:  {p}",
        label_visibility="collapsed",
        key="nav_page",
    )
    st.sidebar.divider()

    st.sidebar.markdown('<div class="side-label">Data Source</div>', unsafe_allow_html=True)
    source_choice = st.sidebar.radio(
        "Load DNS log from:", ["Bundled synthetic demo data", "Upload a file"],
        label_visibility="collapsed",
    )

    if source_choice == "Bundled synthetic demo data":
        if st.sidebar.button("Regenerate demo data", width="stretch"):
            new_seed = random.randint(1, 1_000_000)
            generate_dataset(hours=18, num_benign_hosts=22, seed=new_seed, out_path=str(DEFAULT_LOG_PATH))
            st.cache_data.clear()
            st.rerun()
        if not DEFAULT_LOG_PATH.exists():
            generate_dataset(hours=18, num_benign_hosts=22, seed=42, out_path=str(DEFAULT_LOG_PATH))
        stat = DEFAULT_LOG_PATH.stat()
        source_hash = f"{stat.st_size}-{stat.st_mtime_ns}"
        raw_df, alerts_df = cached_pipeline(
            source_hash, "csv", cfg.hash(), path=str(DEFAULT_LOG_PATH)
        )
    else:
        uploaded = st.sidebar.file_uploader("DNS log file", type=["csv", "log", "txt", "gz"])
        fmt_choice = st.sidebar.selectbox("Format", ["auto", "csv", "bind", "zeek", "zeek_json"])
        if uploaded is None:
            st.info("Upload a DNS log file in the sidebar to get started, or switch back to the bundled demo data.")
            st.stop()
        data = uploaded.getvalue()
        try:
            check_upload_size(data, cfg)
        except UploadTooLarge as exc:
            st.error(str(exc))
            st.stop()
        source_hash = hashlib.sha256(data).hexdigest()[:16]
        raw_df, alerts_df = cached_pipeline(
            source_hash, fmt_choice, cfg.hash(), data=data
        )

    if raw_df.empty:
        st.warning("This log produced zero parsable rows. Check the file format matches what you selected.")
        st.stop()

    # Time-range filter (applied to events and alerts alike).
    min_ts = raw_df["timestamp"].min()
    max_ts = raw_df["timestamp"].max()
    if min_ts.date() != max_ts.date():
        date_key = f"time_range::{(min_ts.tz_localize(None) if min_ts.tz else min_ts).isoformat()}::" \
                   f"{(max_ts.tz_localize(None) if max_ts.tz else max_ts).isoformat()}"
        date_range = st.sidebar.date_input(
            "Time range", value=(min_ts.date(), max_ts.date()),
            min_value=min_ts.date(), max_value=max_ts.date(), key=date_key,
        )
        if isinstance(date_range, tuple) and len(date_range) == 2:
            start_date, end_date = date_range
            start = pd.Timestamp(start_date)
            end = pd.Timestamp(end_date) + pd.Timedelta(days=1)
            raw_view = raw_df[(raw_df["timestamp"] >= start) & (raw_df["timestamp"] < end)]
            alerts_view = alerts_df[(alerts_df["timestamp"] >= start) & (alerts_df["timestamp"] < end)]
        else:
            raw_view, alerts_view = raw_df, alerts_df
    else:
        raw_view, alerts_view = raw_df, alerts_df

    if raw_view.empty:
        st.warning("No events in the selected time range.")
        st.stop()

    verdicts = _load_verdicts()
    alerts_view, suppressed_count = apply_verdicts(alerts_view, verdicts)
    host_risk_df = compute_host_risk(alerts_view, cfg)
    incidents_df = build_incidents(alerts_view, cfg)

    render_header(raw_view, alerts_view)

    st.sidebar.markdown(f"""
<div class="side-foot">
  <div class="side-foot-row"><span class="dot" style="background:{SEV['Low']}; box-shadow:0 0 8px {SEV['Low']};"></span> Pipeline healthy</div>
  <div class="side-foot-meta">{len(raw_view):,} events &middot; {len(alerts_view):,} alerts<br>offline by default &middot; config {cfg.hash()[:8]}</div>
</div>
""", unsafe_allow_html=True)

    if suppressed_count:
        st.markdown(
            f'<div class="verdict-note">'
            f'<span class="vn-dot"></span>'
            f'{suppressed_count} alert(s) suppressed by analyst verdicts '
            f'&middot; manage in <b>Triage</b></div>',
            unsafe_allow_html=True,
        )

    if page == "Overview":
        render_overview(raw_view, alerts_view, host_risk_df, incidents_df)
    elif page == "Incidents":
        render_incidents(incidents_df, alerts_view)
    elif page == "Alerts":
        render_alerts(alerts_view, suppressed_count)
    elif page == "Domain Detail":
        render_domain_detail(
            raw_view, alerts_view, cfg,
            is_demo=(source_choice == "Bundled synthetic demo data"),
        )
    elif page == "Host Investigation":
        render_host_investigation(alerts_view, host_risk_df)
    elif page == "Triage":
        render_triage(alerts_view)
    elif page == "Exports":
        render_exports(alerts_view)
    elif page == "Live Status":
        render_live_status(raw_view, alerts_view, cfg)
    elif page == "Detector Performance":
        render_performance(raw_view, alerts_view)

    st.sidebar.divider()
    with st.sidebar.expander("Detector thresholds"):
        st.markdown(
            f"- DGA score \u2265 {cfg.detectors.dga.score_threshold}\n"
            f"- Beaconing CV \u2264 {cfg.detectors.beaconing.cv_threshold}\n"
            f"- NXDOMAIN \u2265 {cfg.detectors.nxdomain_spike.count_threshold} / "
            f"{cfg.detectors.nxdomain_spike.window_minutes:.0f} min\n"
            f"- Typosquat max edit distance {cfg.detectors.typosquat.max_distance}\n"
            f"- Fast-flux \u2265 {cfg.detectors.fast_flux.min_distinct_ips} IPs\n"
            f"- NRD age \u2264 {cfg.detectors.newly_registered.max_age_days:.0f} days"
        )
        st.caption(f"config hash `{cfg.hash()}`")
    with st.sidebar.expander("MITRE ATT&CK reference"):
        for tactic in TACTIC_ORDER:
            st.markdown(f"**{tactic}**")
            for tid, name in MITRE_TECHNIQUES.items():
                if MITRE_TACTIC.get(tid) == tactic:
                    st.markdown(f"&nbsp;&nbsp;`{tid}` {name}")
    st.sidebar.caption("Offline by default. See README.md for methodology and limitations.")


if __name__ == "__main__":
    main()

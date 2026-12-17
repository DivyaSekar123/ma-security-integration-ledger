"""Generate zero-CDN interactive GitHub Pages explorer at docs/index.html."""
from __future__ import annotations

import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent


def main() -> int:
    metrics = json.loads((ROOT / "docs/metrics.json").read_text(encoding="utf-8"))
    exp1 = json.loads((ROOT / "docs/experiments/exp1_phased_exposure_growth.json").read_text(encoding="utf-8"))
    exp2 = json.loads((ROOT / "docs/experiments/exp2_posture_and_v010_war_story.json").read_text(encoding="utf-8"))
    exp3 = json.loads((ROOT / "docs/experiments/exp3_hop_depth_sensitivity.json").read_text(encoding="utf-8"))
    exp4 = json.loads((ROOT / "docs/experiments/exp4_link_chokepoint_ranking.json").read_text(encoding="utf-8"))

    embedded = json.dumps(
        {"metrics": metrics, "exp1": exp1, "exp2": exp2, "exp3": exp3, "exp4": exp4}
    )

    html = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>M&amp;A Security Integration Ledger | Interactive Explorer</title>
  <style>
    :root {{
      --bg: #0b1120; --surface: #111c33; --card: #172542; --border: #2c3e5e;
      --text: #f8fafc; --muted: #94a3b8; --accent: #38bdf8;
      --red: #fb7185; --amber: #fbbf24; --green: #34d399;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0; font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, sans-serif;
      background: var(--bg); color: var(--text); line-height: 1.5;
    }}
    header {{
      background: linear-gradient(120deg, #0b1120, #172542);
      border-bottom: 1px solid var(--border); padding: 2rem 1.5rem;
    }}
    .wrap {{ max-width: 1120px; margin: 0 auto; }}
    h1 {{ margin: 0 0 0.4rem; font-size: 1.9rem; }}
    .sub {{ color: var(--muted); margin: 0; max-width: 780px; }}
    .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 1rem; margin: 1.5rem 0; }}
    .card {{ background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 1.1rem; }}
    .kpi-label {{ font-size: 0.76rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.06em; font-weight: 700; }}
    .kpi-val {{ font-size: 1.65rem; font-weight: 800; margin-top: 0.25rem; }}
    .controls {{ display: flex; flex-wrap: wrap; gap: 0.6rem; margin: 1rem 0; align-items: center; }}
    button {{
      background: var(--card); color: var(--text); border: 1px solid var(--border);
      padding: 0.5rem 0.9rem; border-radius: 8px; cursor: pointer; font-weight: 600;
    }}
    button.active {{ background: var(--accent); color: #0b1120; border-color: var(--accent); }}
    table {{ width: 100%; border-collapse: collapse; margin-top: 0.8rem; font-size: 0.9rem; }}
    th, td {{ text-align: left; padding: 0.6rem 0.7rem; border-bottom: 1px solid var(--border); }}
    th {{ color: var(--muted); font-size: 0.78rem; text-transform: uppercase; }}
    .badge-pass {{ color: var(--green); font-weight: 700; }}
    .badge-fail {{ color: var(--red); font-weight: 700; }}
    .bar-track {{ background: #0f172a; border-radius: 6px; height: 10px; width: 140px; overflow: hidden; display: inline-block; vertical-align: middle; margin-right: 8px; }}
    .bar-fill {{ background: var(--red); height: 100%; }}
    footer {{ color: var(--muted); font-size: 0.85rem; padding: 2rem 1.5rem; border-top: 1px solid var(--border); margin-top: 2rem; }}
    a {{ color: var(--accent); text-decoration: none; }}
  </style>
</head>
<body>
  <header>
    <div class="wrap">
      <div style="color:var(--accent);font-weight:700;font-size:0.85rem;letter-spacing:0.08em;">DIVYASEKAR123 / MA-SECURITY-INTEGRATION-LEDGER</div>
      <h1>M&amp;A Security Integration Ledger Explorer</h1>
      <p class="sub">Zero-CDN interactive audit explorer for Day-1, Day-30, and Day-90 regulatory scope bleed (ePHI/CDE), shared-trust privilege escalation, and zero-trust integration gating.</p>
    </div>
  </header>

  <main class="wrap" style="padding: 0 1.5rem;">
    <section class="grid" id="kpi-grid"></section>

    <section class="card" style="margin-bottom:1.25rem;">
      <h2 style="margin-top:0;">1. Phased Exposure Explorer (Standalone Baseline to Day 90)</h2>
      <div class="controls" id="phase-buttons"></div>
      <div id="phase-detail"></div>
    </section>

    <section class="card" style="margin-bottom:1.25rem;">
      <h2 style="margin-top:0;">2. Posture Trade-Off &amp; v0.1.0 Read-Only Telemetry War Story</h2>
      <table id="posture-table"></table>
    </section>

    <section class="card" style="margin-bottom:1.25rem;">
      <h2 style="margin-top:0;">3. Hop-Depth Sensitivity (1 to 6 Hops at Day 90)</h2>
      <div class="controls">
        <label for="hop-slider"><strong>Max Hop Depth:</strong> <span id="hop-val">5</span></label>
        <input id="hop-slider" type="range" min="1" max="6" value="5" style="width:220px;">
        <span id="hop-summary" style="color:var(--amber);font-weight:600;"></span>
      </div>
    </section>

    <section class="card">
      <h2 style="margin-top:0;">4. Top Chokepoint Integration Links</h2>
      <table id="chokepoint-table"></table>
    </section>
  </main>

  <footer>
    <div class="wrap">
      Built offline from committed <code>docs/metrics.json</code> and <code>docs/experiments/*.json</code>.
      <a href="https://github.com/DivyaSekar123/ma-security-integration-ledger">View Repository on GitHub</a>
    </div>
  </footer>

  <script>
    const DATA = {embedded};
    const m = DATA.metrics;
    const kpis = [
      ["Day-90 Scope Bleed", `${{m.day90_scope_bleed_assets}}/${{m.non_enclave_assets}} (${{m.day90_bleed_rate_pct}}%)`, "var(--red)"],
      ["Transitive Attack Paths", `${{m.day90_priv_esc_paths}} PrivEsc / ${{m.day90_inet_cj_paths}} Inet->CJ`, "var(--amber)"],
      ["v0.1.0 SIEM FP Fix", `${{m.v010_siem_fp_assets}}/${{m.siem_ops_asset_pool}} -> 0 FPs`, "var(--accent)"],
      ["Zero-Trust Gate", `${{m.zero_trust_blocked_links}} Blocked -> PASS`, "var(--green)"]
    ];
    document.getElementById("kpi-grid").innerHTML = kpis.map(([l, v, c]) =>
      `<div class="card"><div class="kpi-label">${{l}}</div><div class="kpi-val" style="color:${{c}}">${{v}}</div></div>`
    ).join("");

    const phases = DATA.exp1.phases;
    let activePhase = "day_90";
    function renderPhase() {{
      document.getElementById("phase-buttons").innerHTML = phases.map(p =>
        `<button class="${{p.phase === activePhase ? "active" : ""}}" onclick="selectPhase('${{p.phase}}')">${{p.phase.replace("_", " ").toUpperCase()}}</button>`
      ).join("");
      const p = phases.find(x => x.phase === activePhase);
      const cls = p.gate_passed ? "badge-pass" : "badge-fail";
      document.getElementById("phase-detail").innerHTML = `
        <table>
          <thead><tr><th>Active Links</th><th>Scope Bleed Assets</th><th>ePHI Bleed</th><th>CDE Bleed</th><th>PrivEsc Paths</th><th>Inet-&gt;CJ Paths</th><th>SIEM FPs</th><th>Gate</th></tr></thead>
          <tbody><tr>
            <td>${{p.active_links}}</td><td>${{p.scope_bleed_assets}} (${{p.non_enclave_bleed_rate_pct}}%)</td>
            <td>${{p.ephi_bleed_count}}</td><td>${{p.cde_bleed_count}}</td>
            <td>${{p.priv_esc_paths}}</td><td>${{p.internet_crown_jewel_paths}}</td>
            <td>${{p.readonly_telemetry_bleed_assets}}</td><td class="${{cls}}">${{p.gate_passed ? "PASS" : "FAIL"}}</td>
          </tr></tbody>
        </table>`;
    }}
    window.selectPhase = (ph) => {{ activePhase = ph; renderPhase(); }};
    renderPhase();

    document.getElementById("posture-table").innerHTML = `
      <thead><tr><th>Posture</th><th>Active Links</th><th>Blocked</th><th>Bleed Assets</th><th>PrivEsc</th><th>Inet-&gt;CJ</th><th>SIEM FPs</th><th>Gate</th></tr></thead>
      <tbody>` + DATA.exp2.postures.map(p => `
        <tr>
          <td><code>${{p.posture}}</code></td><td>${{p.active_links}}</td><td>${{p.blocked_links}}</td>
          <td>${{p.scope_bleed_assets}}</td><td>${{p.priv_esc_paths}}</td><td>${{p.internet_crown_jewel_paths}}</td>
          <td>${{p.readonly_telemetry_fp_assets}}</td>
          <td class="${{p.gate_passed ? "badge-pass" : "badge-fail"}}">${{p.gate_passed ? "PASS" : "FAIL"}}</td>
        </tr>`).join("") + `</tbody>`;

    const slider = document.getElementById("hop-slider");
    function renderHop() {{
      const d = Number(slider.value);
      document.getElementById("hop-val").textContent = d;
      const row = DATA.exp3.hop_sweep.find(r => r.max_hop_depth === d);
      document.getElementById("hop-summary").textContent =
        `Bleed: ${{row.scope_bleed_assets}} assets (ePHI=${{row.ephi_bleed_count}}, CDE=${{row.cde_bleed_count}}) | Attack Paths: ${{row.total_transitive_paths}} (${{row.priv_esc_paths}} PrivEsc, ${{row.internet_crown_jewel_paths}} Inet->CJ)`;
    }}
    slider.addEventListener("input", renderHop);
    renderHop();

    const maxExp = Math.max(...DATA.exp4.ranked_links.map(r => r.total_exposures_enabled));
    document.getElementById("chokepoint-table").innerHTML = `
      <thead><tr><th>Link ID</th><th>Phase</th><th>Type</th><th>Route</th><th>Bleed</th><th>Paths</th><th>Total Exposures</th></tr></thead>
      <tbody>` + DATA.exp4.ranked_links.slice(0, 10).map(r => `
        <tr>
          <td><code>${{r.link_id}}</code></td><td>${{r.phase}}</td><td><code>${{r.link_type}}</code></td>
          <td>${{r.source_id}} -&gt; ${{r.target_id}}</td><td>${{r.bleed_findings_enabled}}</td>
          <td>${{r.attack_paths_enabled}}</td>
          <td><span class="bar-track"><span class="bar-fill" style="width:${{Math.round(100 * r.total_exposures_enabled / maxExp)}}%"></span></span><strong>${{r.total_exposures_enabled}}</strong></td>
        </tr>`).join("") + `</tbody>`;
  </script>
</body>
</html>
"""
    out = ROOT / "docs/index.html"
    out.write_text(html, encoding="utf-8")
    print(f"Generated zero-CDN interactive explorer at {out}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

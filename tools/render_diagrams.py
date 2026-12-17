"""Generate dark-mode docs/banner.svg and light-background docs/architecture.svg."""
from __future__ import annotations

import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent


def render_banner(metrics: dict[str, object]) -> str:
    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1200 320" width="1200" height="320" role="img" aria-label="ma-security-integration-ledger hero banner">
  <defs>
    <linearGradient id="bg" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#0b1120"/>
      <stop offset="55%" stop-color="#111c33"/>
      <stop offset="100%" stop-color="#172542"/>
    </linearGradient>
    <linearGradient id="accent" x1="0%" y1="0%" x2="100%" y2="0%">
      <stop offset="0%" stop-color="#38bdf8"/>
      <stop offset="50%" stop-color="#818cf8"/>
      <stop offset="100%" stop-color="#f43f5e"/>
    </linearGradient>
  </defs>
  <rect width="1200" height="320" rx="16" fill="url(#bg)"/>
  <rect x="0" y="0" width="1200" height="8" rx="4" fill="url(#accent)"/>
  <g font-family="ui-sans-serif, system-ui, -apple-system, Segoe UI, sans-serif">
    <text x="52" y="64" fill="#38bdf8" font-size="16" font-weight="700" letter-spacing="1.4">DIVYASEKAR123 / MA-SECURITY-INTEGRATION-LEDGER</text>
    <text x="52" y="118" fill="#f8fafc" font-size="40" font-weight="800">M&amp;A Security Integration Ledger</text>
    <text x="52" y="156" fill="#cbd5e1" font-size="19">Standalone M&amp;A checklists inspect each company in isolation and miss transitive Day-1/Day-90 attack paths.</text>
    <text x="52" y="184" fill="#94a3b8" font-size="16">Deterministic BFS scope-bleed (ePHI/CDE), shared-trust privilege escalation, and zero-trust integration gating.</text>
  </g>
  <g transform="translate(52, 212)" font-family="ui-monospace, SFMono-Regular, Menlo, monospace">
    <rect x="0" y="0" width="255" height="76" rx="10" fill="#1e293b" stroke="#334155" stroke-width="1.5"/>
    <text x="18" y="28" fill="#94a3b8" font-size="12" font-weight="700">DAY-90 SCOPE BLEED</text>
    <text x="18" y="58" fill="#fb7185" font-size="24" font-weight="800">{metrics['day90_scope_bleed_assets']}/{metrics['non_enclave_assets']} ({metrics['day90_bleed_rate_pct']}%)</text>

    <rect x="275" y="0" width="265" height="76" rx="10" fill="#1e293b" stroke="#334155" stroke-width="1.5"/>
    <text x="293" y="28" fill="#94a3b8" font-size="12" font-weight="700">TRANSITIVE ATTACK PATHS</text>
    <text x="293" y="58" fill="#fbbf24" font-size="24" font-weight="800">{metrics['day90_priv_esc_paths']} PrivEsc | {metrics['day90_inet_cj_paths']} Inet-&gt;CJ</text>

    <rect x="560" y="0" width="265" height="76" rx="10" fill="#1e293b" stroke="#334155" stroke-width="1.5"/>
    <text x="578" y="28" fill="#94a3b8" font-size="12" font-weight="700">ZERO-TRUST GATE</text>
    <text x="578" y="58" fill="#34d399" font-size="24" font-weight="800">{metrics['zero_trust_blocked_links']} Blocked -&gt; 0 Bleed</text>

    <rect x="845" y="0" width="250" height="76" rx="10" fill="#1e293b" stroke="#334155" stroke-width="1.5"/>
    <text x="863" y="28" fill="#94a3b8" font-size="12" font-weight="700">VERIFICATION SUITE</text>
    <text x="863" y="58" fill="#38bdf8" font-size="24" font-weight="800">{metrics['tests_run']} Tests | {metrics['line_coverage_pct']}%</text>
  </g>
</svg>
"""


def render_architecture(metrics: dict[str, object]) -> str:
    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1160 520" width="1160" height="520" role="img" aria-label="ma-security-integration-ledger architecture">
  <rect width="1160" height="520" rx="14" fill="#f8fafc" stroke="#cbd5e1" stroke-width="1.5"/>
  <g font-family="ui-sans-serif, system-ui, -apple-system, Segoe UI, sans-serif">
    <text x="36" y="42" fill="#0f172a" font-size="22" font-weight="800">M&amp;A Security Integration Ledger: End-to-End Pipeline Architecture</text>
    <text x="36" y="66" fill="#475569" font-size="14">Deterministic offline ingestion, directed-edge transitive graph analysis, SQLite analytical views, and CI policy gating</text>
  </g>

  <!-- Stage 1: Inputs -->
  <rect x="36" y="96" width="230" height="170" rx="10" fill="#ffffff" stroke="#0284c7" stroke-width="2"/>
  <rect x="36" y="96" width="230" height="32" rx="10" fill="#0284c7"/>
  <text x="52" y="117" fill="#ffffff" font-family="sans-serif" font-size="13" font-weight="700">1. CORPUS &amp; POLICY INPUTS</text>
  <g font-family="monospace" font-size="12" fill="#1e293b">
    <text x="50" y="152">data/ma_integration_corpus.json</text>
    <text x="50" y="174">- {metrics['acquirer_assets']} Acquirer + {metrics['target_assets']} Target assets</text>
    <text x="50" y="194">- {metrics['baseline_links']} baseline internal links</text>
    <text x="50" y="214">- {metrics['proposed_integration_links']} Day-1/30/90 links</text>
    <text x="50" y="242">configs/policy.json</text>
  </g>

  <!-- Arrow 1 -> 2 -->
  <line x1="266" y1="181" x2="308" y2="181" stroke="#334155" stroke-width="2.2"/>
  <polygon points="308,175 320,181 308,187" fill="#334155"/>

  <!-- Stage 2: Wire Adapter -->
  <rect x="320" y="96" width="220" height="170" rx="10" fill="#ffffff" stroke="#7c3aed" stroke-width="2"/>
  <rect x="320" y="96" width="220" height="32" rx="10" fill="#7c3aed"/>
  <text x="336" y="117" fill="#ffffff" font-family="sans-serif" font-size="13" font-weight="700">2. STRICT WIRE ADAPTER</text>
  <g font-family="monospace" font-size="12" fill="#1e293b">
    <text x="334" y="152">src/ma_ledger/adapter.py</text>
    <text x="334" y="174">- Reject dangling endpoints</text>
    <text x="334" y="194">- Reject self-loops &amp; dups</text>
    <text x="334" y="214">- Enforce enum &amp; bool types</text>
    <text x="334" y="242" fill="#b91c1c">ValueError -&gt; CLI exit 2</text>
  </g>

  <!-- Arrow 2 -> 3 -->
  <line x1="540" y1="181" x2="582" y2="181" stroke="#334155" stroke-width="2.2"/>
  <polygon points="582,175 594,181 582,187" fill="#334155"/>

  <!-- Stage 3: Directed Graph Engine -->
  <rect x="594" y="96" width="256" height="170" rx="10" fill="#ffffff" stroke="#e11d48" stroke-width="2"/>
  <rect x="594" y="96" width="256" height="32" rx="10" fill="#e11d48"/>
  <text x="610" y="117" fill="#ffffff" font-family="sans-serif" font-size="13" font-weight="700">3. TRANSITIVE GRAPH ENGINE</text>
  <g font-family="monospace" font-size="12" fill="#1e293b">
    <text x="608" y="152">src/ma_ledger/engine.py</text>
    <text x="608" y="174">- Directed write/peering/AD</text>
    <text x="608" y="194">- Excludes read-only SIEM FP</text>
    <text x="608" y="214">- BFS scope bleed (ePHI/CDE)</text>
    <text x="608" y="234">- PrivEsc &amp; Inet-&gt;CrownJewel</text>
    <text x="608" y="254">- compare_integration_postures</text>
  </g>

  <!-- Arrow 3 -> 4 -->
  <line x1="850" y1="181" x2="892" y2="181" stroke="#334155" stroke-width="2.2"/>
  <polygon points="892,175 904,181 892,187" fill="#334155"/>

  <!-- Stage 4: Outputs & Gates -->
  <rect x="904" y="96" width="220" height="170" rx="10" fill="#ffffff" stroke="#059669" stroke-width="2"/>
  <rect x="904" y="96" width="220" height="32" rx="10" fill="#059669"/>
  <text x="920" y="117" fill="#ffffff" font-family="sans-serif" font-size="13" font-weight="700">4. CLI, SQLITE &amp; CI GATE</text>
  <g font-family="monospace" font-size="12" fill="#1e293b">
    <text x="918" y="152">src/ma_ledger/cli.py</text>
    <text x="918" y="174">- --compare posture tables</text>
    <text x="918" y="194">- --strict (exit 1 on fail)</text>
    <text x="918" y="214">- --export-db (3 SQL views)</text>
    <text x="918" y="234">- --export-json report</text>
    <text x="918" y="254">- --zero-trust simulation</text>
  </g>

  <!-- Bottom Row: Evidence & Verification Pipeline -->
  <rect x="36" y="308" width="526" height="176" rx="10" fill="#ffffff" stroke="#475569" stroke-width="1.8"/>
  <rect x="36" y="308" width="526" height="30" rx="10" fill="#334155"/>
  <text x="52" y="328" fill="#ffffff" font-family="sans-serif" font-size="13" font-weight="700">5. SQLITE ANALYTICAL VIEWS &amp; DETERMINISTIC EXPERIMENTS</text>
  <g font-family="monospace" font-size="12" fill="#1e293b">
    <text x="52" y="362">data/ma_ledger_schema.sql + scripts/query_ma_ledger.sql</text>
    <text x="52" y="384">- v_scope_bleed_by_phase       : ePHI/CDE bleed per phase &amp; org</text>
    <text x="52" y="404">- v_cross_org_attack_paths     : ranked PrivEsc &amp; Inet-&gt;CJ chains</text>
    <text x="52" y="424">- v_high_risk_integration_links: chokepoints (top: {metrics['top_chokepoint_link_id']})</text>
    <text x="52" y="454">experiments/run_all.py -&gt; docs/experiments/exp1..exp4.json</text>
  </g>

  <rect x="594" y="308" width="530" height="176" rx="10" fill="#ffffff" stroke="#0f766e" stroke-width="1.8"/>
  <rect x="594" y="308" width="530" height="30" rx="10" fill="#0f766e"/>
  <text x="610" y="328" fill="#ffffff" font-family="sans-serif" font-size="13" font-weight="700">6. OFFLINE VERIFICATION &amp; ANCHORED RECEIPTS (CI MATRIX 3.11-3.13)</text>
  <g font-family="monospace" font-size="12" fill="#1e293b">
    <text x="610" y="362">tools/check_repo_hygiene.py : zero em dashes, zero AI trailers</text>
    <text x="610" y="384">tools/check_lint.py         : AST syntax + &lt;=100 char lines</text>
    <text x="610" y="404">tools/run_tests.py          : {metrics['tests_run']} tests, {metrics['line_coverage_pct']}% AST coverage</text>
    <text x="610" y="424">tools/check_numbers.py      : verifies {len(metrics['readme_anchors'])} anchors in README.md</text>
    <text x="610" y="454">docs/index.html             : zero-CDN GitHub Pages Explorer</text>
  </g>
</svg>
"""


def main() -> int:
    metrics = json.loads((ROOT / "docs/metrics.json").read_text(encoding="utf-8"))
    (ROOT / "docs/banner.svg").write_text(render_banner(metrics), encoding="utf-8")
    (ROOT / "docs/architecture.svg").write_text(render_architecture(metrics), encoding="utf-8")
    print("Generated docs/banner.svg and docs/architecture.svg.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

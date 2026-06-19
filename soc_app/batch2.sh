#!/bin/bash
set -e
APP_DIR="/home/wazuhadmin/daac-soc-ui"
cd "$APP_DIR"
mkdir -p src/{components/{layout,shared,incidents},views,hooks,utils,styles}

# tokens.css
cat > src/styles/tokens.css << 'EOF'
:root {
  --bg-base:       #0d1117;
  --bg-surface:    #161b22;
  --bg-elevated:   #21262d;
  --bg-hover:      #30363d;
  --bg-active:     #388bfd1a;
  --brand-primary:   #388bfd;
  --brand-secondary: #1f6feb;
  --sev-critical: #f85149;
  --sev-high:     #ff7b72;
  --sev-medium:   #ffa657;
  --sev-low:      #3fb950;
  --sev-info:     #8b949e;
  --status-open:         #f85149;
  --status-investigating: #ffa657;
  --status-closed:       #3fb950;
  --src-ad:         #79c0ff;
  --src-checkpoint: #56d364;
  --src-fortigate:  #ffa657;
  --src-exchange:   #d2a8ff;
  --src-wazuh:      #8b949e;
  --text-primary:   #e6edf3;
  --text-secondary: #8b949e;
  --text-muted:     #484f58;
  --text-link:      #388bfd;
  --border-default:  #30363d;
  --border-muted:    #21262d;
  --border-emphasis: #388bfd;
  --font-mono: 'JetBrains Mono', 'Fira Code', 'Consolas', monospace;
  --font-sans: 'Inter', 'Segoe UI', system-ui, sans-serif;
  --nav-height:     56px;
  --sidebar-width:  220px;
  --radius-sm:      4px;
  --radius-md:      6px;
  --radius-lg:      8px;
}
EOF

# App.css
cat > src/App.css << 'EOF'
* { box-sizing: border-box; margin: 0; padding: 0; }
body {
  background: var(--bg-base);
  color:       var(--text-primary);
  font-family: var(--font-sans);
  font-size:   14px;
  line-height: 1.5;
}
.app-main {
  margin-top: var(--nav-height);
  padding:    24px;
  min-height: calc(100vh - var(--nav-height));
}
.panel {
  background:    var(--bg-surface);
  border:        1px solid var(--border-default);
  border-radius: var(--radius-lg);
  padding:       16px;
}
.panel-title {
  font-size:   12px;
  font-weight: 600;
  color:       var(--text-secondary);
  text-transform: uppercase;
  letter-spacing: 0.05em;
  margin-bottom: 12px;
}
.sev-dot {
  width:  8px;
  height: 8px;
  border-radius: 50%;
  display: inline-block;
  flex-shrink: 0;
}
.sev-dot.critical { background: var(--sev-critical); box-shadow: 0 0 6px var(--sev-critical); }
.sev-dot.high     { background: var(--sev-high);     box-shadow: 0 0 6px var(--sev-high);     }
.sev-dot.medium   { background: var(--sev-medium); }
.sev-dot.low      { background: var(--sev-low); }
.clickable { cursor: pointer; transition: opacity 0.15s; }
.clickable:hover { opacity: 0.8; }
.loading { color: var(--text-secondary); padding: 40px; text-align: center; }

.dashboard-toolbar {
  display: flex; align-items: center; gap: 12px; margin-bottom: 16px;
}
.btn-refresh {
  padding: 6px 14px; border-radius: var(--radius-md);
  border: 1px solid var(--border-default); background: var(--bg-surface);
  color: var(--text-secondary); font-size: 13px; cursor: pointer;
}
.btn-refresh:hover { border-color: var(--border-emphasis); color: var(--text-primary); }

.summary-bar {
  display: flex; gap: 12px; margin-bottom: 16px;
}
.summary-badge {
  display: flex; flex-direction: column; align-items: center;
  padding: 12px 24px; border-radius: var(--radius-lg);
  border: 1px solid var(--border-default); background: var(--bg-surface);
  cursor: pointer; transition: all 0.15s; min-width: 100px;
}
.summary-badge:hover { border-color: var(--border-emphasis); }
.summary-badge.critical { border-left: 3px solid var(--sev-critical); }
.summary-badge.high     { border-left: 3px solid var(--sev-high); }
.summary-badge.medium   { border-left: 3px solid var(--sev-medium); }
.summary-badge.low      { border-left: 3px solid var(--sev-low); }
.summary-count { font-size: 20px; font-weight: 700; }
.summary-label { font-size: 11px; text-transform: uppercase; color: var(--text-secondary); }

.charts-row { display: flex; gap: 16px; margin-bottom: 16px; }
.chart-panel { flex: 1; }
.incident-feed-panel { overflow-x: auto; }
.incident-table { width: 100%; border-collapse: collapse; }
.incident-table th {
  text-align: left; padding: 8px 12px; font-size: 11px;
  color: var(--text-secondary); text-transform: uppercase;
  border-bottom: 1px solid var(--border-default);
}

.timeline-event {
  border-left: 3px solid var(--border-default);
  padding: 8px 12px; margin-bottom: 6px; border-radius: var(--radius-sm);
  background: var(--bg-base);
}
.timeline-event.highlighted { border-left-color: var(--brand-primary); background: var(--bg-active); }
.timeline-event-header {
  display: flex; align-items: center; gap: 10px; cursor: pointer;
}
.tev-time { font-family: var(--font-mono); font-size: 12px; color: var(--text-secondary); min-width: 60px; }
.tev-source { font-size: 10px; font-weight: 700; padding: 2px 6px; border-radius: 4px; text-transform: uppercase; }
.tev-source.src-ad { background: #79c0ff20; color: var(--src-ad); }
.tev-source.src-checkpoint { background: #56d36420; color: var(--src-checkpoint); }
.tev-source.src-fortigate { background: #ffa65720; color: var(--src-fortigate); }
.tev-source.src-exchange { background: #d2a8ff20; color: var(--src-exchange); }
.tev-source.src-wazuh { background: #8b949e20; color: var(--src-wazuh); }
.tev-rule-id { font-family: var(--font-mono); font-size: 11px; color: var(--text-muted); }
.tev-desc { flex: 1; font-size: 12px; color: var(--text-primary); }
.tev-expand { color: var(--text-muted); font-size: 10px; }
.timeline-event-raw { margin-top: 8px; }
.timeline-event-raw pre {
  background: var(--bg-base); border: 1px solid var(--border-muted);
  border-radius: var(--radius-md); padding: 10px; font-size: 11px;
  color: var(--text-secondary); overflow-x: auto;
}

.incident-detail .breadcrumb {
  display: flex; align-items: center; gap: 8px; margin-bottom: 16px;
  color: var(--text-secondary); font-size: 13px;
}
.breadcrumb-link { background: none; border: none; color: var(--text-link); cursor: pointer; display: flex; align-items: center; gap: 4px; }
.incident-header { margin-bottom: 16px; }
.incident-header-top { display: flex; align-items: center; gap: 12px; margin-bottom: 8px; }
.incident-title-large { font-size: 18px; font-weight: 600; color: var(--text-primary); }
.incident-meta { display: flex; gap: 16px; color: var(--text-secondary); font-size: 12px; margin-bottom: 12px; }
.incident-actions { display: flex; gap: 8px; }
.btn-action {
  display: flex; align-items: center; gap: 4px;
  padding: 6px 12px; border-radius: var(--radius-md);
  border: 1px solid var(--border-default); background: var(--bg-elevated);
  color: var(--text-secondary); font-size: 12px; cursor: pointer;
}
.detail-grid { display: grid; grid-template-columns: 1fr 2fr 1fr; gap: 16px; }
.detail-left .entity-pill { margin: 4px; }
.detail-rule { font-size: 13px; color: var(--text-primary); margin-bottom: 8px; }
.detail-groups { font-size: 11px; color: var(--text-secondary); }
.raw-json {
  background: var(--bg-base); border: 1px solid var(--border-muted);
  border-radius: var(--radius-md); padding: 12px; font-size: 11px;
  color: var(--text-secondary); overflow-x: auto; max-height: 70vh;
}

.sources-tabs { display: flex; gap: 2px; margin-bottom: 16px; }
.source-tab {
  padding: 8px 16px; border-radius: var(--radius-md);
  border: none; background: transparent; color: var(--text-secondary);
  font-size: 13px; cursor: pointer; transition: all 0.15s;
}
.source-tab:hover { background: var(--bg-hover); color: var(--text-primary); }
.source-tab.active { background: var(--bg-active); color: var(--brand-primary); }

.rules-table .sev-badge {
  padding: 2px 8px; border-radius: 12px; font-size: 10px; font-weight: 700;
}
.sev-badge.critical { background: #f8514920; color: var(--sev-critical); }
.sev-badge.high     { background: #ff7b7220; color: var(--sev-high); }
.sev-badge.medium   { background: #ffa65720; color: var(--sev-medium); }
.sev-badge.low      { background: #3fb95020; color: var(--sev-low); }

.entity-investigation .entity-header {
  display: flex; align-items: center; justify-content: space-between;
  margin-bottom: 16px;
}
.entity-stats { display: flex; gap: 16px; color: var(--text-secondary); font-size: 13px; }
EOF

echo "Batch 2 done"

#!/bin/bash
set -e
APP_DIR="/home/wazuhadmin/daac-soc-ui"
cd "$APP_DIR"

# TopNav.jsx
cat > src/components/layout/TopNav.jsx << 'EOF'
import { useNavigate, useLocation } from 'react-router-dom'
import { ShieldAlert, Search, Database, BookOpen, Settings, Bell } from 'lucide-react'
import './TopNav.css'

const NAV_ITEMS = [
  { path: '/',           icon: ShieldAlert, label: 'Incidents'   },
  { path: '/investigate', icon: Search,      label: 'Investigate' },
  { path: '/sources',    icon: Database,    label: 'Sources'     },
  { path: '/rules',      icon: BookOpen,    label: 'Rules'       },
]

export default function TopNav({ alertCounts }) {
  const navigate = useNavigate()
  const location = useLocation()

  return (
    <nav className="topnav">
      <div className="topnav-brand" onClick={() => navigate('/')}>
        <ShieldAlert size={22} className="topnav-brand-icon" />
        <span className="topnav-brand-name">DAAC System</span>
        <span className="topnav-brand-sub">SOC Platform</span>
      </div>
      <div className="topnav-items">
        {NAV_ITEMS.map(({ path, icon: Icon, label }) => (
          <button key={path} className={`topnav-item ${location.pathname === path ? 'active' : ''}`} onClick={() => navigate(path)}>
            <Icon size={16} /><span>{label}</span>
          </button>
        ))}
      </div>
      <div className="topnav-right">
        {alertCounts?.critical > 0 && <div className="topnav-badge critical"><Bell size={14} /> {alertCounts.critical} Critical</div>}
        {alertCounts?.high > 0 && <div className="topnav-badge high">{alertCounts.high} High</div>}
        <div className="topnav-badge medium">{alertCounts?.medium ?? '—'} Medium</div>
        <button className="topnav-settings" onClick={() => navigate('/settings')}><Settings size={16} /></button>
      </div>
    </nav>
  )
}
EOF

# TopNav.css
cat > src/components/layout/TopNav.css << 'EOF'
.topnav {
  position: fixed; top: 0; left: 0; right: 0; height: var(--nav-height);
  background: var(--bg-surface); border-bottom: 1px solid var(--border-default);
  display: flex; align-items: center; padding: 0 20px; gap: 24px;
  z-index: 1000; font-family: var(--font-sans);
}
.topnav-brand { display: flex; align-items: center; gap: 8px; cursor: pointer; user-select: none; }
.topnav-brand-icon { color: var(--brand-primary); }
.topnav-brand-name { font-weight: 700; font-size: 15px; color: var(--text-primary); }
.topnav-brand-sub { font-size: 11px; color: var(--text-secondary); margin-left: -4px; }
.topnav-items { display: flex; gap: 2px; flex: 1; }
.topnav-item {
  display: flex; align-items: center; gap: 6px; padding: 6px 14px; border-radius: var(--radius-md);
  border: none; background: transparent; color: var(--text-secondary); font-size: 13px;
  font-family: var(--font-sans); cursor: pointer; transition: all 0.15s;
}
.topnav-item:hover { background: var(--bg-hover); color: var(--text-primary); }
.topnav-item.active { background: var(--bg-active); color: var(--brand-primary); border-bottom: 2px solid var(--brand-primary); }
.topnav-right { display: flex; align-items: center; gap: 8px; }
.topnav-badge { display: flex; align-items: center; gap: 5px; padding: 3px 10px; border-radius: 20px; font-size: 12px; font-weight: 600; }
.topnav-badge.critical { background: #f8514920; color: var(--sev-critical); }
.topnav-badge.high { background: #ff7b7220; color: var(--sev-high); }
.topnav-badge.medium { background: #ffa65720; color: var(--sev-medium); }
.topnav-settings { padding: 6px; border-radius: var(--radius-md); background: transparent; border: none; color: var(--text-secondary); cursor: pointer; }
.topnav-settings:hover { background: var(--bg-hover); color: var(--text-primary); }
EOF

# TimeRangePicker.jsx
cat > src/components/layout/TimeRangePicker.jsx << 'EOF'
import { useState } from 'react'
import { Clock } from 'lucide-react'
import './TimeRangePicker.css'

const PRESETS = [
  { label: 'Last 1h',  value: 'now-1h'  },
  { label: 'Last 4h',  value: 'now-4h'  },
  { label: 'Last 24h', value: 'now-24h' },
  { label: 'Last 7d',  value: 'now-7d'  },
  { label: 'Last 30d', value: 'now-30d' },
]

export default function TimeRangePicker({ value, onChange }) {
  const [open, setOpen] = useState(false)
  const current = PRESETS.find(p => p.value === value) || PRESETS[2]

  return (
    <div className="trp">
      <button className="trp-btn" onClick={() => setOpen(!open)}>
        <Clock size={14} /><span>{current.label}</span><span className="trp-caret">&#9662;</span>
      </button>
      {open && (
        <div className="trp-dropdown">
          {PRESETS.map(p => (
            <button key={p.value} className={`trp-option ${p.value === value ? 'active' : ''}`}
              onClick={() => { onChange(p.value); setOpen(false) }}>{p.label}</button>
          ))}
        </div>
      )}
    </div>
  )
}
EOF

# TimeRangePicker.css
cat > src/components/layout/TimeRangePicker.css << 'EOF'
.trp { position: relative; display: inline-block; }
.trp-btn { display: flex; align-items: center; gap: 6px; padding: 6px 12px; border-radius: var(--radius-md);
  border: 1px solid var(--border-default); background: var(--bg-surface); color: var(--text-secondary);
  font-size: 13px; font-family: var(--font-sans); cursor: pointer; transition: all 0.15s; }
.trp-btn:hover { border-color: var(--border-emphasis); color: var(--text-primary); }
.trp-caret { font-size: 10px; opacity: 0.6; }
.trp-dropdown { position: absolute; top: 100%; left: 0; margin-top: 4px; background: var(--bg-elevated);
  border: 1px solid var(--border-default); border-radius: var(--radius-md); min-width: 120px;
  display: flex; flex-direction: column; z-index: 2000; box-shadow: 0 8px 24px rgba(0,0,0,0.4); }
.trp-option { padding: 8px 12px; border: none; background: transparent; color: var(--text-secondary);
  font-size: 13px; text-align: left; cursor: pointer; transition: all 0.15s; }
.trp-option:hover { background: var(--bg-hover); color: var(--text-primary); }
.trp-option.active { color: var(--brand-primary); font-weight: 600; }
EOF

echo "Batch 4 done"

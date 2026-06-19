import { useNavigate, useLocation } from 'react-router-dom'
import { ShieldAlert, Search, Database, BookOpen, Bell } from 'lucide-react'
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
        <img src="/daacdigital.png" alt="DAAC Digital" className="topnav-brand-logo" />
      </div>
      <div className="topnav-items">
        {NAV_ITEMS.map(({ path, icon: Icon, label }) => (
          <button
            key={path}
            className={`topnav-item ${location.pathname === path ? 'active' : ''}`}
            onClick={() => navigate(path)}
          >
            <Icon size={16} />
            <span>{label}</span>
          </button>
        ))}
      </div>
      <div className="topnav-right">
        {alertCounts?.critical > 0 && (
          <div className="topnav-badge critical">
            <Bell size={14} /> {alertCounts.critical} Critical
          </div>
        )}
        {alertCounts?.high > 0 && (
          <div className="topnav-badge high">{alertCounts.high} High</div>
        )}
        <div className="topnav-badge medium">{alertCounts?.medium ?? '—'} Medium</div>
      </div>
    </nav>
  )
}

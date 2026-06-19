import { useNavigate } from 'react-router-dom'
import { Monitor, User, Globe } from 'lucide-react'
import './EntityPill.css'

const TYPE_CONFIG = {
  ip:   { icon: Globe,   className: 'entity-ip'   },
  user: { icon: User,    className: 'entity-user'  },
  host: { icon: Monitor, className: 'entity-host'  }
}

export function EntityPill({ type, value, onClick }) {
  const navigate = useNavigate()
  const { icon: Icon, className } = TYPE_CONFIG[type] || TYPE_CONFIG.host

  const handleClick = (e) => {
    e.stopPropagation()
    if (onClick) { onClick(e); return }
    navigate(`/entity/${type}/${encodeURIComponent(value)}`)
  }

  return (
    <button className={`entity-pill ${className}`} onClick={handleClick} title={`Investigate ${value}`}>
      <Icon size={11} />
      <span>{value}</span>
    </button>
  )
}

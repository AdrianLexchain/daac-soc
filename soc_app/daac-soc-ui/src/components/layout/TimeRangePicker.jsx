import { useState, useEffect, useRef } from 'react'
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
  const containerRef = useRef(null)
  const current = PRESETS.find(p => p.value === value) || PRESETS[2]

  useEffect(() => {
    if (!open) return

    const handleOutsideClick = (e) => {
      if (containerRef.current && !containerRef.current.contains(e.target)) {
        setOpen(false)
      }
    }

    const handleEscape = (e) => {
      if (e.key === 'Escape') {
        setOpen(false)
      }
    }

    document.addEventListener('mousedown', handleOutsideClick)
    document.addEventListener('keydown', handleEscape)
    
    return () => {
      document.removeEventListener('mousedown', handleOutsideClick)
      document.removeEventListener('keydown', handleEscape)
    }
  }, [open])

  return (
    <div className="trp" ref={containerRef}>
      <button className="trp-btn" onClick={() => setOpen(!open)}>
        <Clock size={14} />
        <span>{current.label}</span>
        <span className="trp-caret">&#9662;</span>
      </button>
      {open && (
        <div className="trp-dropdown">
          {PRESETS.map(p => (
            <button
              key={p.value}
              className={`trp-option ${p.value === value ? 'active' : ''}`}
              onClick={() => { onChange(p.value); setOpen(false) }}
            >
              {p.label}
            </button>
          ))}
        </div>
      )}
    </div>
  )
}

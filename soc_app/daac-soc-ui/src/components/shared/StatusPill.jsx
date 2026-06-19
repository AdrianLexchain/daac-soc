import { useState, useEffect, useRef } from 'react'
import { useIncidentState } from '../../hooks/useIncidentState'
import './StatusPill.css'

const STATUSES = ['open', 'investigating', 'escalated', 'closed', 'false_positive']
const LABELS = {
  open: 'Open',
  investigating: 'Investigating',
  escalated: 'Escalated',
  closed: 'Closed',
  false_positive: 'False Positive'
}

export function StatusPill({ incidentId, currentStatus, onChange }) {
  const { setStatus } = useIncidentState()
  const [open, setOpen] = useState(false)
  const [loading, setLoading] = useState(false)
  const containerRef = useRef(null)
  const status = currentStatus || 'open'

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

  const handleSelect = async (newStatus) => {
    setOpen(false)
    if (newStatus === status) return
    setLoading(true)
    await setStatus(incidentId, newStatus)
    setLoading(false)
    if (onChange) onChange(newStatus)
  }

  return (
    <div className="status-pill-wrapper" ref={containerRef}>
      <button
        className={`status-pill ${status} ${loading ? 'loading' : ''}`}
        onClick={(e) => { e.stopPropagation(); if (!loading) setOpen(!open) }}
        disabled={loading}
      >
        {loading ? '...' : LABELS[status]} &#9662;
      </button>
      {open && (
        <div className="status-dropdown">
          {STATUSES.map(s => (
            <button
              key={s}
              className={`status-option ${s} ${s === status ? 'active' : ''}`}
              onClick={(e) => { e.stopPropagation(); handleSelect(s) }}
            >
              {LABELS[s]}
            </button>
          ))}
        </div>
      )}
    </div>
  )
}

export function SeverityBadge({ level }) {
  const name = level >= 15 ? 'critical' : level >= 11 ? 'high' : level >= 7 ? 'medium' : level >= 4 ? 'low' : 'info'
  const labels = { critical: 'CRIT', high: 'HIGH', medium: 'MED', low: 'LOW', info: 'INFO' }
  const colors = {
    critical: 'var(--sev-critical)',
    high:     'var(--sev-high)',
    medium:   'var(--sev-medium)',
    low:      'var(--sev-low)',
    info:     'var(--sev-info)',
  }
  return (
    <span style={{
      display: 'inline-flex', alignItems: 'center', gap: '6px',
      padding: '2px 8px', borderRadius: '12px', fontSize: '11px', fontWeight: 700,
      background: colors[name] + '20', color: colors[name], letterSpacing: '0.05em'
    }}>
      <span className="sev-dot" style={{ background: colors[name] }} />
      {labels[name]}
    </span>
  )
}

export function SeverityDot({ level }) {
  const name = level >= 15 ? 'critical' : level >= 11 ? 'high' : level >= 7 ? 'medium' : level >= 4 ? 'low' : 'info'
  return <span className={`sev-dot ${name}`} />
}

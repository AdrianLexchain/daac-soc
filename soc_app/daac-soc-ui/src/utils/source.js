const FORTIGATE_SUBTYPES = ['webfilter', 'ips', 'virus', 'appctrl', 'anomaly', 'emailfilter']

export function detectSource(doc) {
  const s = doc._source || doc

  // FortiGate: check data.subtype (webfilter, ips, virus, etc.)
  const subtype = s.data?.subtype?.toLowerCase()
  if (subtype && FORTIGATE_SUBTYPES.includes(subtype)) return 'fortigate'

  // FortiGate: check data.extra_data for FG model references
  const extra = s.data?.extra_data?.toLowerCase() || ''
  if (extra.includes('fg') || extra.includes('forti')) return 'fortigate'

  // FortiGate: check location for FortiGate IP
  const location = (s.location || '').toLowerCase()
  if (location.includes('192.168.200.25')) return 'fortigate'
  // Checkpoint: check location for Checkpoint IP
  if (location.includes('192.168.200.100')) return 'checkpoint'

  // FortiGate: check data.type (utm, traffic, event)
  const dataType = s.data?.type?.toLowerCase() || ''
  if (dataType === 'utm' || dataType === 'traffic' || dataType === 'event') return 'fortigate'

  // Exchange / AD: check agent.name first (most reliable for actual endpoints)
  const agentName = (s.agent?.name || '').toLowerCase()
  if (agentName.startsWith('dsiexch')) return 'exchange'
  if (agentName.startsWith('dsi-dc') || agentName.startsWith('dc')) return 'ad'

  // Windows/AD: rule.groups contains 'windows'
  const groups = (s.rule?.groups || []).map(g => g.toLowerCase())
  if (groups.some(g => g.includes('windows'))) {
    const computer = s.data?.win?.system?.computer?.toLowerCase() || ''
    if (computer.includes('exch')) return 'exchange'
    if (groups.some(g => g.includes('authentication') || g.includes('security'))) return 'ad'
    return 'windows'
  }

  // Linux/SSH: syslog but not windows
  const desc = (s.rule?.description || '').toLowerCase()
  if (groups.some(g => g.includes('syslog'))) {
    if (desc.includes('checkpoint')) return 'checkpoint'
    return 'linux'
  }

  // Checkpoint (fallback via description)
  if (desc.includes('checkpoint')) return 'checkpoint'

  return 'wazuh'
}

export function getSourceLabel(source) {
  const labels = {
    ad: 'AD',
    checkpoint: 'Checkpoint',
    fortigate: 'FortiGate',
    exchange: 'Exchange',
    windows: 'Windows',
    linux: 'Linux',
    wazuh: 'Wazuh'
  }
  return labels[source] || source
}

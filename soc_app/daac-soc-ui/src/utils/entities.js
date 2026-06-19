const NOISE_VALUES = new Set([
  'wazuh.manager',
  'system',
  'n/a',
  '',
  '-',
  '127.0.0.1',
  '0.0.0.0',
  '::1',
  'localhost',
  'anonymous logon',
  'local system'
])

export function isIP(str) {
  if (!str || typeof str !== 'string') return false
  const ipv4Regex = /^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$/
  return ipv4Regex.test(str.trim())
}

export function isNoiseValue(val) {
  if (!val || typeof val !== 'string') return true
  const lower = val.trim().toLowerCase()
  return NOISE_VALUES.has(lower)
}

export function extractEntities(source) {
  const s = source || {}
  const entities = []

  const addEntity = (type, value) => {
    if (!value || typeof value !== 'string') return
    const trimmed = value.trim()
    if (isNoiseValue(trimmed)) return

    // Dynamic classification for hostname storing IP (Bug #3)
    if (type === 'host' && isIP(trimmed)) {
      entities.push({ type: 'ip', value: trimmed })
    } else {
      entities.push({ type, value: trimmed })
    }
  }

  // Extract IPs
  if (s.data?.srcip) addEntity('ip', s.data.srcip)
  if (s.data?.dstip) addEntity('ip', s.data.dstip)
  if (s.agent?.ip) addEntity('ip', s.agent.ip)
  if (s.data?.win?.eventdata?.IpAddress) addEntity('ip', s.data.win.eventdata.IpAddress)

  // Extract Users
  if (s.data?.win?.eventdata?.TargetUserName) addEntity('user', s.data.win.eventdata.TargetUserName)
  if (s.data?.win?.eventdata?.SubjectUserName) addEntity('user', s.data.win.eventdata.SubjectUserName)
  if (s.data?.dstuser) addEntity('user', s.data.dstuser)
  if (s.data?.srcuser) addEntity('user', s.data.srcuser)

  // Extract Hosts
  if (s.data?.win?.system?.computer) addEntity('host', s.data.win.system.computer)
  if (s.data?.win?.eventdata?.WorkstationName) addEntity('host', s.data.win.eventdata.WorkstationName)
  if (s.data?.hostname) addEntity('host', s.data.hostname)
  if (s.data?.srcname) addEntity('host', s.data.srcname)

  // Deduplicate by value (keeping the first one)
  return [...new Map(entities.map(e => [e.value.toLowerCase(), e])).values()]
}

export function normalizeEntities(source) {
  const list = extractEntities(source)
  const result = { ips: [], users: [], hosts: [] }
  list.forEach(e => {
    if (e.type === 'ip') result.ips.push(e.value)
    else if (e.type === 'user') result.users.push(e.value)
    else if (e.type === 'host') result.hosts.push(e.value)
  })
  return result
}

export const ENTITY_FIELDS = {
  ip: [
    'data.srcip',
    'data.dstip',
    'agent.ip',
    'data.win.eventdata.IpAddress'
  ],
  user: [
    'data.win.eventdata.TargetUserName',
    'data.win.eventdata.SubjectUserName',
    'data.dstuser',
    'data.srcuser'
  ],
  host: [
    'data.win.system.computer',
    'data.win.eventdata.WorkstationName',
    'data.hostname',
    'data.srcname'
  ]
}

export function buildCrossSourceShould(normalized) {
  const should = []

  normalized.ips.forEach(val => {
    ENTITY_FIELDS.ip.forEach(field => {
      should.push({ term: { [field]: val } })
    })
  })

  normalized.users.forEach(val => {
    ENTITY_FIELDS.user.forEach(field => {
      should.push({ term: { [field]: val } })
    })
  })

  normalized.hosts.forEach(val => {
    ENTITY_FIELDS.host.forEach(field => {
      should.push({ term: { [field]: val } })
    })
  })

  return should
}

export function extractRelatedEntities(events, primaryType, primaryValue) {
  const result = { ips: new Map(), users: new Map(), hosts: new Map() }
  const lowerPrimary = primaryValue.toLowerCase()

  events.forEach(e => {
    const s = e._source || e
    const entities = extractEntities(s)

    entities.forEach(ent => {
      if (ent.type === primaryType && ent.value.toLowerCase() === lowerPrimary) return

      const map = result[ent.type === 'ip' ? 'ips' : ent.type === 'user' ? 'users' : 'hosts']
      if (map) {
        map.set(ent.value, (map.get(ent.value) || 0) + 1)
      }
    })
  })

  const formatMap = (map) => {
    return Array.from(map.entries())
      .map(([value, count]) => ({ value, count }))
      .sort((a, b) => b.count - a.count)
  }

  return {
    ips: formatMap(result.ips),
    users: formatMap(result.users),
    hosts: formatMap(result.hosts)
  }
}

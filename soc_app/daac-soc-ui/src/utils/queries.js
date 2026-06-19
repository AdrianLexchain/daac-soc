import { normalizeEntities, buildCrossSourceShould } from './entities'

export const summaryCountsQuery = (timeRange) => ({
  size: 0,
  query: { range: { timestamp: { gte: timeRange } } },
  aggs: {
    by_severity: {
      range: {
        field: 'rule.level',
        ranges: [
          { key: 'low', from: 1, to: 7 },
          { key: 'medium', from: 7, to: 11 },
          { key: 'high', from: 11, to: 15 },
          { key: 'critical', from: 15 }
        ]
      }
    }
  }
})

export const alertVolumeQuery = (timeRange) => {
  const interval = timeRange === 'now-1h' ? '5m' : timeRange === 'now-4h' ? '15m' : '1h'
  return {
    size: 0,
    query: {
      bool: {
        must: [
          { range: { timestamp: { gte: timeRange } } }
        ]
      }
    },
    aggs: {
      over_time: {
        date_histogram: {
          field: 'timestamp',
          calendar_interval: interval,
          min_doc_count: 0
        },
        aggs: {
          by_level: {
            range: {
              field: 'rule.level',
              ranges: [
                { key: 'medium', from: 7, to: 11 },
                { key: 'high', from: 11, to: 15 },
                { key: 'critical', from: 15 }
              ]
            }
          }
        }
      }
    }
  }
}

export const topSourceIPsQuery = (timeRange) => ({
  size: 0,
  query: {
    bool: {
      must: [
        { range: { timestamp: { gte: timeRange } } },
        { range: { 'rule.level': { gte: 7 } } }
      ]
    }
  },
  aggs: {
    top_ips: { terms: { field: 'data.srcip', size: 10, execution_hint: 'map', shard_size: 25 } }
  }
})

export const topRuleCategoriesQuery = (timeRange) => ({
  size: 0,
  query: {
    bool: {
      must: [
        { range: { timestamp: { gte: timeRange } } },
        { range: { 'rule.level': { gte: 7 } } }
      ]
    }
  },
  aggs: {
    by_group: { terms: { field: 'rule.groups', size: 8 } }
  }
})

const FORTIGATE_SUBTYPES = ['webfilter', 'ips', 'virus', 'appctrl', 'anomaly', 'emailfilter']

export const SOURCE_FILTERS = {
  fortigate: {
    bool: {
      should: [
        { terms: { 'data.subtype': FORTIGATE_SUBTYPES } },
        { wildcard: { 'data.extra_data': '*FG*' } },
        { wildcard: { 'data.extra_data': '*forti*' } },
        { term: { location: '192.168.200.25' } },
        { terms: { 'data.type': ['utm', 'traffic', 'event'] } }
      ],
      minimum_should_match: 1
    }
  },
  checkpoint: {
    bool: {
      should: [
        { term: { location: '192.168.200.100' } },
        { wildcard: { 'rule.description': '*checkpoint*' } },
        { wildcard: { 'rule.description': '*Checkpoint*' } }
      ],
      minimum_should_match: 1
    }
  },
  exchange: {
    bool: {
      should: [
        { prefix: { 'agent.name': 'dsiexch' } },
        {
          bool: {
            must: [
              { term: { 'rule.groups': 'windows' } },
              { wildcard: { 'data.win.system.computer': '*exch*' } }
            ]
          }
        }
      ],
      minimum_should_match: 1
    }
  },
  ad: {
    bool: {
      should: [
        { prefix: { 'agent.name': 'dsi-dc' } },
        { prefix: { 'agent.name': 'dc' } },
        {
          bool: {
            must: [
              { term: { 'rule.groups': 'windows' } },
              { terms: { 'rule.groups': ['authentication', 'security'] } }
            ],
            must_not: [
              { wildcard: { 'data.win.system.computer': '*exch*' } }
            ]
          }
        }
      ],
      minimum_should_match: 1
    }
  },
  windows: {
    bool: {
      must: [
        { term: { 'rule.groups': 'windows' } }
      ],
      must_not: [
        { prefix: { 'agent.name': 'dsiexch' } },
        { prefix: { 'agent.name': 'dsi-dc' } },
        { prefix: { 'agent.name': 'dc' } },
        { wildcard: { 'data.win.system.computer': '*exch*' } },
        { terms: { 'rule.groups': ['authentication', 'security'] } }
      ]
    }
  },
  linux: {
    bool: {
      must: [
        { term: { 'rule.groups': 'syslog' } }
      ],
      must_not: [
        { term: { 'rule.groups': 'windows' } },
        { wildcard: { 'rule.description': '*checkpoint*' } },
        { wildcard: { 'rule.description': '*Checkpoint*' } }
      ]
    }
  }
}

export const incidentFeedQuery = (timeRange, filters = {}) => {
  const must = [
    { range: { timestamp: { gte: timeRange } } }
  ]
  
  if (filters.source && SOURCE_FILTERS[filters.source]) {
    must.push(SOURCE_FILTERS[filters.source])
  }
  
  if (filters.ruleId) {
    must.push({ term: { 'rule.id': filters.ruleId } })
  }

  if (filters.search) {
    must.push({
      multi_match: {
        query: filters.search,
        fields: ['rule.description', 'data.srcip', 'agent.name', 'data.dstuser', 'data.win.eventdata.TargetUserName']
      }
    })
  }
  const query = { bool: { must } }
  if (filters.level) {
    query.bool.filter = [{ range: { 'rule.level': { gte: filters.level.min, lt: filters.level.max } } }]
  }
  return {
    size: 50,
    sort: [{ timestamp: { order: 'desc' } }],
    query,
    _source: [
      'timestamp', 'rule.id', 'rule.level', 'rule.description',
      'rule.groups', 'agent.name', 'agent.ip', 'data.srcip', 'data.dstip',
      'data.dstuser', 'data.srcuser', 'data.hostname', 'data.srcname',
      'data.subtype', 'data.extra_data',
      'data.win.system.computer',
      'data.win.eventdata.TargetUserName', 'data.win.eventdata.SubjectUserName',
      'location'
    ]
  }
}

export const incidentTimelineQuery = (incident) => {
  const rawTs = incident._source?.timestamp
  const query = { bool: {} }
  if (rawTs) {
    const ts = new Date(rawTs)
    if (!isNaN(ts.getTime())) {
      const windowStart = new Date(ts.getTime() - 30 * 60 * 1000).toISOString()
      const windowEnd = new Date(ts.getTime() + 30 * 60 * 1000).toISOString()
      query.bool.must = [{ range: { timestamp: { gte: windowStart, lte: windowEnd } } }]
    }
  }

  const normalized = normalizeEntities(incident._source)
  const should = buildCrossSourceShould(normalized)

  if (should.length > 0) {
    query.bool.should = should
    query.bool.minimum_should_match = 1
  }
  return {
    size: 200,
    sort: [{ timestamp: { order: 'asc' } }],
    query,
    _source: ['timestamp', 'rule.id', 'rule.level', 'rule.description', 'rule.groups', 'agent.name', 'location', 'data']
  }
}

export const entityTimelineQuery = (entityType, entityValue, timeRange) => {
  const fieldMap = {
    ip:   ['data.srcip', 'data.dstip', 'agent.ip', 'data.win.eventdata.IpAddress'],
    user: ['data.win.eventdata.TargetUserName', 'data.win.eventdata.SubjectUserName', 'data.dstuser', 'data.srcuser'],
    host: ['data.win.system.computer', 'data.hostname', 'data.srcname']
  }
  const fields = fieldMap[entityType] || fieldMap.host
  return {
    size: 500,
    sort: [{ timestamp: { order: 'desc' } }],
    query: {
      bool: {
        must: [{ range: { timestamp: { gte: timeRange } } }],
        should: fields.map(f => ({ term: { [f]: entityValue } })),
        minimum_should_match: 1
      }
    },
    _source: [
      'timestamp', 'rule.id', 'rule.level', 'rule.description', 'rule.groups',
      'agent.name', 'agent.ip', 'location',
      'data.srcip', 'data.dstip', 'data.dstuser', 'data.srcuser', 'data.hostname', 'data.srcname',
      'data.subtype', 'data.extra_data',
      'data.win.system.computer',
      'data.win.eventdata.TargetUserName', 'data.win.eventdata.SubjectUserName'
    ]
  }
}

export const ruleFireCountsQuery = (timeRange) => ({
  size: 0,
  query: { range: { timestamp: { gte: timeRange } } },
  aggs: {
    by_rule: {
      terms: { field: 'rule.id', size: 200 },
      aggs: {
        rule_level: { max: { field: 'rule.level' } },
        rule_desc:  { top_hits: { size: 1, _source: ['rule.description', 'rule.groups'] } },
        last_fired: { max: { field: 'timestamp' } }
      }
    }
  }
})

export const sourceViewQuery = (sourceKey, timeRange) => ({
  size: 100,
  sort: [{ timestamp: { order: 'desc' } }],
  query: {
    bool: {
      must: [
        { range: { timestamp: { gte: timeRange } } },
        SOURCE_FILTERS[sourceKey]
      ]
    }
  }
})

// ─── DSIEM Alarm Queries ───

export const alarmListQuery = (timeRange, filters = {}) => {
  const must = [{ range: { updated_at: { gte: timeRange } } }]
  if (filters.risk) {
    if (filters.risk === 'critical') must.push({ range: { risk: { gte: 8 } } })
    else if (filters.risk === 'high') must.push({ range: { risk: { gte: 5, lt: 8 } } })
    else if (filters.risk === 'medium') must.push({ range: { risk: { gte: 3, lt: 5 } } })
    else must.push({ range: { risk: { lt: 3 } } })
  }
  if (filters.search) {
    must.push({ multi_match: { query: filters.search, fields: ['name', 'src_ips', 'dst_ips', 'networks'] } })
  }
  if (filters.status) must.push({ term: { status: filters.status } })
  return {
    size: 100,
    sort: [{ updated_at: { order: 'desc' } }],
    query: { bool: { must } }
  }
}

export const alarmSummaryCountsQuery = (timeRange) => ({
  size: 0,
  query: { range: { updated_at: { gte: timeRange } } },
  aggs: {
    by_risk_class: {
      terms: { field: 'risk_class.keyword' }
    },
    by_status: {
      terms: { field: 'status.keyword' }
    }
  }
})

export const alarmVolumeQuery = (timeRange) => {
  const interval = timeRange === 'now-1h' ? '5m' : timeRange === 'now-4h' ? '15m' : '1h'
  return {
    size: 0,
    query: { range: { updated_at: { gte: timeRange } } },
    aggs: {
      over_time: {
        date_histogram: { field: 'updated_at', calendar_interval: interval, min_doc_count: 0 },
        aggs: {
          by_risk: {
            range: { field: 'risk', ranges: [
              { key: 'low', to: 3 }, { key: 'medium', from: 3, to: 5 },
              { key: 'high', from: 5, to: 8 }, { key: 'critical', from: 8 }
            ]}
          }
        }
      }
    }
  }
}

export const alarmTopSourcesQuery = (timeRange) => ({
  size: 0,
  query: { range: { updated_at: { gte: timeRange } } },
  aggs: {
    top_src_ips: { terms: { field: 'src_ips.keyword', size: 10 } },
    by_kingdom: { terms: { field: 'kingdom.keyword', size: 8 } }
  }
})

export const alarmEntityQuery = (entityType, entityValue, timeRange) => {
  const fieldMap = {
    ip: ['src_ips', 'dst_ips'],
    host: ['networks'],
    user: ['custom_data.3']
  }
  const fields = fieldMap[entityType] || fieldMap.ip
  return {
    size: 50,
    sort: [{ updated_at: { order: 'desc' } }],
    query: {
      bool: {
        must: [{ range: { updated_at: { gte: timeRange } } }],
        should: fields.map(f => ({ term: { [`${f}.keyword`]: entityValue } })),
        minimum_should_match: 1
      }
    }
  }
}

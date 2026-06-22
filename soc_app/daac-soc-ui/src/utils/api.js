const BASE = '/api'

async function search(index, body) {
  const res = await fetch(`${BASE}/${index}/_search`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body)
  })
  if (!res.ok) throw new Error(`OpenSearch error: ${res.status}`)
  return res.json()
}

async function getDocument(index, id) {
  const res = await fetch(`${BASE}/${index}/_search`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      query: {
        bool: {
          should: [
            { ids: { values: [id] } },
            { term: { 'alarm_id.keyword': id } }
          ],
          minimum_should_match: 1
        }
      },
      size: 1
    })
  })
  if (!res.ok) return null
  const data = await res.json()
  return data.hits?.hits?.[0] || null
}

async function searchAlarms(body) {
  return search('siem_alarms-*', body)
}

async function patchAlarm(alarmId, fields) {
  const doc = await getDocument('siem_alarms-*', alarmId)
  if (!doc) throw new Error(`Alarm not found: ${alarmId}`)
  const res = await fetch(`${BASE}/${doc._index}/_doc/${doc._id}`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ ...doc._source, ...fields })
  })
  if (!res.ok) throw new Error(`PATCH alarm failed: ${res.status}`)
  return res.json()
}

export const api = { search, getDocument, searchAlarms, patchAlarm }

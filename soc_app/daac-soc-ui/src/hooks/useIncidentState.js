import { useState, useCallback } from 'react'
import { api } from '../utils/api'

/**
 * DSIEM alarm status management.
 * Status is stored in OpenSearch alarm docs via patchAlarm.
 * Local state provides optimistic UI updates until the next data refresh.
 */
export function useIncidentState() {
  const [localOverrides, setLocalOverrides] = useState({})

  const setStatus = useCallback(async (alarmId, status) => {
    setLocalOverrides(prev => ({
      ...prev,
      [alarmId]: { status, updatedAt: new Date().toISOString() }
    }))

    try {
      await api.patchAlarm(alarmId, { status, updated_at: new Date().toISOString() })
    } catch (e) {
      console.error(`Failed to update status for ${alarmId}:`, e)
      setLocalOverrides(prev => {
        const updated = { ...prev }
        delete updated[alarmId]
        return updated
      })
    }
  }, [])

  const getStatus = useCallback((alarmId, docStatus) => {
    return localOverrides[alarmId]?.status || docStatus || 'open'
  }, [localOverrides])

  return { setStatus, getStatus, localOverrides }
}

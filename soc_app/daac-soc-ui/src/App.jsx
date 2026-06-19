import { BrowserRouter, Routes, Route } from 'react-router-dom'
import { useState, useEffect } from 'react'
import TopNav from './components/layout/TopNav'
import Dashboard from './views/Dashboard'
import IncidentDetail from './views/IncidentDetail'
import EntityInvestigation from './views/EntityInvestigation'
import Sources from './views/Sources'
import Rules from './views/Rules'
import Investigate from './views/Investigate'
import { api } from './utils/api'
import { alarmSummaryCountsQuery } from './utils/queries'
import './styles/tokens.css'
import './App.css'

export default function App() {
  const [alertCounts, setAlertCounts] = useState(null)

  useEffect(() => {
    const refresh = () => {
      api.searchAlarms(alarmSummaryCountsQuery('now-24h'))
        .then(res => {
          const buckets = res.aggregations?.by_risk_class?.buckets || []
          const riskMap = {}
          buckets.forEach(b => { riskMap[b.key.toLowerCase()] = b.doc_count })
          setAlertCounts({
            critical: riskMap['critical'] || 0,
            high: riskMap['high'] || 0,
            medium: riskMap['medium'] || 0,
            low: riskMap['low'] || 0
          })
        })
        .catch(() => setAlertCounts({}))
    }
    refresh()
    const interval = setInterval(refresh, 30_000)
    return () => clearInterval(interval)
  }, [])

  return (
    <BrowserRouter>
      <div className="app">
        <TopNav alertCounts={alertCounts} />
        <main className="app-main">
          <Routes>
            <Route path="/" element={<Dashboard />} />
            <Route path="/incident/:id" element={<IncidentDetail />} />
            <Route path="/entity/:type/:value" element={<EntityInvestigation />} />
            <Route path="/sources" element={<Sources />} />
            <Route path="/rules" element={<Rules />} />
            <Route path="/investigate" element={<Investigate />} />
          </Routes>
        </main>
      </div>
    </BrowserRouter>
  )
}

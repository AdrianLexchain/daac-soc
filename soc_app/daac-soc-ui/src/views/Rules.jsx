import { useState, useEffect } from 'react'
import { useNavigate } from 'react-router-dom'
import { format } from 'date-fns'
import { BookOpen, ShieldAlert, Sliders, Play, X, AlertCircle } from 'lucide-react'
import TimeRangePicker from '../components/layout/TimeRangePicker'
import { api } from '../utils/api'
import { ruleFireCountsQuery } from '../utils/queries'
import { SeverityBadge } from '../components/shared/SeverityBadge'

const levelName = (l) => l >= 15 ? 'CRIT' : l >= 11 ? 'HIGH' : l >= 7 ? 'MED' : l >= 4 ? 'LOW' : 'INFO'
const levelClass = (l) => l >= 15 ? 'critical' : l >= 11 ? 'high' : l >= 7 ? 'medium' : l >= 4 ? 'low' : 'info'

// Mock playbooks and MITRE mappings for key rules in the dataset
const RULE_METADATA = {
  '100082': {
    mitre: 'Execution (TA0002) - Command and Scripting Interpreter (T1059)',
    playbook: '1. Identify target service from network connection logs.\n2. Cross-reference source IP against active system administrator lease lists.\n3. Verify if port access matches corporate security whitelist.\n4. Close ticket if standard SSH administration activity.',
    category: 'Network Session'
  },
  '100083': {
    mitre: 'Initial Access (TA0001) - Active Scanning (T1595)',
    playbook: '1. Extract source IP and run external threat intelligence check (e.g. VirusTotal).\n2. Analyze if the source IP is targeting multiple ports consecutively (port scanning).\n3. If source IP is external and scanning, verify block state on edge firewall.\n4. Check if internal hosts responded to the connection.',
    category: 'Firewall Drop'
  },
  '100405': {
    mitre: 'Defense Evasion (TA0005) - Indicator Removal (T1070)',
    playbook: '1. Identify which application logged the warning/error.\n2. Access target Windows host and review Event Viewer Application/System logs.\n3. Check resource metrics (RAM/CPU/Disk space) on the host.\n4. Determine if the error is recurring or a transient service interruption.',
    category: 'Windows Application Log'
  },
  '100201': {
    mitre: 'Credential Access (TA0006) - Brute Force (T1110)',
    playbook: '1. Identify the target account name and authentication protocol (NLA, Kerberos, RDP).\n2. Trace the source IP to locate origin machine.\n3. Determine if source IP is internal (dhcp lease check) or external VPN.\n4. Lock the account temporarily if lock threshold is reached and notify user.\n5. Verify if host is active or if user password recently expired.',
    category: 'Authentication Failure'
  }
}

const DEFAULT_METADATA = {
  mitre: 'Unmapped Tactic / Signature Event',
  playbook: '1. Review raw log event JSON block on the right panel.\n2. Extract key entities (IPs, users, hosts) and execute Entity Investigation pivot.\n3. Determine if this event is isolated or associated with a larger correlated incident.\n4. Consult security documentation for target system type.',
  category: 'System Signatures'
}

export default function Rules() {
  const [timeRange, setTimeRange] = useState('now-24h')
  const [rules, setRules] = useState([])
  const [loading, setLoading] = useState(true)
  const [selectedRule, setSelectedRule] = useState(null)
  
  // Tuning state
  const [isTuning, setIsTuning] = useState(false)
  const [tuningIp, setTuningIp] = useState('')
  const [tuningStatus, setTuningStatus] = useState(null)

  const navigate = useNavigate()

  useEffect(() => { refresh() }, [timeRange])

  const refresh = async () => {
    setLoading(true)
    try {
      const data = await api.search('wazuh-alerts-*', ruleFireCountsQuery(timeRange))
      const buckets = data.aggregations?.by_rule?.buckets || []
      const list = buckets.map(b => ({
        id: b.key,
        count: b.doc_count,
        level: Math.round(b.rule_level?.value || 0),
        description: b.rule_desc?.hits?.hits?.[0]?._source?.rule?.description || '—',
        groups: b.rule_desc?.hits?.hits?.[0]?._source?.rule?.groups || [],
        lastFired: b.last_fired?.value
      })).sort((a, b) => b.count - a.count)
      
      setRules(list)
      // Auto-select first rule if none selected
      if (list.length > 0 && !selectedRule) {
        setSelectedRule(list[0])
      }
    } catch (e) { console.error(e) }
    setLoading(false)
  }

  const handleTune = (e) => {
    e.preventDefault()
    setTuningStatus('saving')
    setTimeout(() => {
      setTuningStatus('success')
      setTimeout(() => {
        setIsTuning(false)
        setTuningStatus(null)
        setTuningIp('')
      }, 1500)
    }, 1000)
  }

  const meta = RULE_METADATA[selectedRule?.id] || DEFAULT_METADATA

  return (
    <div className="rules-view-container">
      <div className="dashboard-toolbar">
        <TimeRangePicker value={timeRange} onChange={setTimeRange} />
        <span className="panel-title">{rules.length} rules fired</span>
      </div>

      <div className="rules-split-layout">
        {/* Left Panel: Rules List Table */}
        <div className={`rules-list-panel panel ${selectedRule ? 'split-active' : 'full-width'}`}>
          {loading ? <div className="loading">Loading rules...</div> : (
            <table className="incident-table rules-table">
              <thead>
                <tr>
                  <th>ID</th>
                  <th>Rule Name</th>
                  <th>Level</th>
                  <th>Count</th>
                  <th>Last Fired</th>
                </tr>
              </thead>
              <tbody>
                {rules.map(r => (
                  <tr 
                    key={r.id} 
                    className={`clickable ${selectedRule?.id === r.id ? 'active-row' : ''}`} 
                    onClick={() => setSelectedRule(r)}
                  >
                    <td>{r.id}</td>
                    <td style={{ fontWeight: 500 }}>{r.description}</td>
                    <td><span className={`sev-badge ${levelClass(r.level)}`}>{levelName(r.level)}</span></td>
                    <td style={{ fontWeight: 600 }}>{r.count}</td>
                    <td>{r.lastFired ? format(new Date(r.lastFired), 'HH:mm:ss') : 'Never'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>

        {/* Right Panel: Rule Details & Playbook Drawer */}
        {selectedRule && (
          <div className="rule-details-drawer panel">
            <div className="drawer-header">
              <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                <BookOpen size={20} className="drawer-icon" />
                <h3 className="drawer-title">Rule {selectedRule.id}</h3>
              </div>
              <button className="btn-close-drawer" onClick={() => setSelectedRule(null)}>
                <X size={16} />
              </button>
            </div>

            <div className="drawer-content">
              {/* Basic metadata */}
              <div className="rule-desc-box">
                <h4>Description</h4>
                <p>{selectedRule.description}</p>
                <div className="rule-tags">
                  <span className={`sev-badge ${levelClass(selectedRule.level)}`}>Level {selectedRule.level}</span>
                  <span className="rule-group-tag">{meta.category}</span>
                </div>
              </div>

              {/* MITRE ATT&CK Mapping */}
              <div className="detail-section">
                <h4 className="section-subtitle">MITRE ATT&CK mapping</h4>
                <div className="mitre-box">
                  <ShieldAlert size={14} className="mitre-icon" />
                  <span>{meta.mitre}</span>
                </div>
              </div>

              {/* Playbook checklist */}
              <div className="detail-section">
                <h4 className="section-subtitle">Actionable Playbook</h4>
                <div className="playbook-box">
                  {meta.playbook.split('\n').map((line, idx) => (
                    <div key={idx} className="playbook-step">
                      {line}
                    </div>
                  ))}
                </div>
              </div>

              {/* Actions row */}
              <div className="drawer-actions">
                <button 
                  className="btn-action btn-view-alarms" 
                  onClick={() => navigate('/', { state: { ruleFilter: selectedRule.id } })}
                >
                  <Play size={13} /> View Alarms
                </button>
                <button 
                  className="btn-action btn-tune-rule" 
                  onClick={() => setIsTuning(!isTuning)}
                >
                  <Sliders size={13} /> Tune / Suppress
                </button>
              </div>

              {/* Tuning Overlay Panel */}
              {isTuning && (
                <div className="tuning-overlay panel">
                  <div className="overlay-header">
                    <h4>Tune Rule {selectedRule.id}</h4>
                    <button className="btn-close-overlay" onClick={() => setIsTuning(false)}>×</button>
                  </div>
                  <form onSubmit={handleTune} className="tuning-form">
                    <p style={{ fontSize: 11, color: 'var(--text-secondary)', marginBottom: 10 }}>
                      Define exclusion criteria (e.g. exclude trusted administrative source IP).
                    </p>
                    <div className="form-group">
                      <label>Exclude Source IP</label>
                      <input 
                        type="text" 
                        placeholder="e.g. 192.168.120.10" 
                        value={tuningIp}
                        onChange={e => setTuningIp(e.target.value)}
                        required
                        className="form-control"
                      />
                    </div>
                    <button type="submit" disabled={tuningStatus !== null} className="btn-action btn-submit-tuning">
                      {tuningStatus === 'saving' ? 'Applying...' : tuningStatus === 'success' ? 'Applied Success!' : 'Save Suppression'}
                    </button>
                  </form>
                </div>
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  )
}

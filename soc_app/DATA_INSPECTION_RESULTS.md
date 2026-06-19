# Data Inspection Results — 2026-05-29

## FortiGate Events
- `location`: `192.168.200.25` (device IP, NOT containing "fortigate")
- `rule.groups`: `['local', 'syslog']`
- `data.subtype`: `webfilter`, `ips` (FortiGate-specific)
- `data.dstuser`: `VALERIA.SCERBINSCHI` ← ACTUAL USER
- `data.srcip`: source attacker IP
- `data.hostname`: DESTINATION hostname (not source)
- `data.extra_data`: `Jaguar_WAN_FG60F` (contains "FG" = FortiGate)

## Windows/AD Events
- `location`: `EventChannel` (NOT "WinEvtLog")
- `rule.groups`: `['windows', 'windows_system']`, `['windows', 'windows_application']`
- `data.win.system.computer`: `dsiexch1.dsi.daacdigital.com` ← ACTUAL HOSTNAME
- Exchange is Windows events from Exchange servers (hostname contains "exch")

## SSH/Linux Events
- `location`: `10.200.131.1` (device IP)
- `rule.groups`: `['syslog', 'sshd', 'authentication_success']`

## Key Entity Fields by Source
- FortiGate: `data.srcip`, `data.dstip`, `data.dstuser`
- Windows: `data.win.system.computer`, `data.win.eventdata.TargetUserName`
- Linux: `data.srcip` (if present)

## Source Detection Logic (FIXED)
```js
if (data.subtype in ['webfilter','ips','virus','appctrl']) → 'fortigate'
if (rule.groups includes 'windows') → 'windows'
if (rule.groups includes 'syslog' and not 'windows') → 'linux'
```

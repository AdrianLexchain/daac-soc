package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
)

// Config holds all runtime configuration, populated from env vars with defaults.
type Config struct {
	RedisAddr      string
	OpenSearchAddr string
	OpenSearchUser string
	OpenSearchPass string
	BatchSize      int
	PollInterval   time.Duration
	InputIndex     string
	OutputIndex    string
	HealthPort     string
	DSIEMAddr      string
}

func loadConfig() Config {
	cfg := Config{
		RedisAddr:      envOr("REDIS_ADDR", "localhost:6379"),
		OpenSearchAddr: envOr("OPENSEARCH_ADDR", "https://localhost:9200"),
		OpenSearchUser: envOr("OPENSEARCH_USER", "admin"),
		OpenSearchPass: envOr("OPENSEARCH_PASS", "SecretPassword"),
		InputIndex:     envOr("INPUT_INDEX", "wazuh-alerts-*"),
		OutputIndex:    envOr("OUTPUT_INDEX", "siem_events"),
		HealthPort:     envOr("HEALTH_PORT", "8081"),
		DSIEMAddr:      envOr("DSIEM_ADDR", "http://localhost:8080"),
	}
	cfg.BatchSize, _ = strconv.Atoi(envOr("BATCH_SIZE", "100"))
	if cfg.BatchSize <= 0 {
		cfg.BatchSize = 100
	}
	pollMs, _ := strconv.Atoi(envOr("POLL_INTERVAL_MS", "2000"))
	if pollMs <= 0 {
		pollMs = 2000
	}
	cfg.PollInterval = time.Duration(pollMs) * time.Millisecond
	return cfg
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// SiemEvent is the enriched event written to the output index.
type SiemEvent struct {
	Timestamp    string `json:"@timestamp"`
	EventTime    string `json:"event_time"`
	Title        string `json:"title"`
	Source       string `json:"source_type"`
	SourceIP     string `json:"src_ip"`
	DestIP       string `json:"dst_ip"`
	User         string `json:"user"`
	Host         string `json:"host"`
	EnrichedUser string `json:"enriched_user"`
	IsEnriched   bool   `json:"is_enriched"`
	RuleID       string `json:"rule_id"`
	RuleLevel    int    `json:"rule_level"`
	Action       string `json:"action"`
	SubType      string `json:"subtype,omitempty"`
	Category     string `json:"category"`
	Domain       string `json:"domain"`
	URL          string `json:"url,omitempty"`
	WinEventID   string `json:"win_event_id,omitempty"`
	Raw          any    `json:"raw_data"`
}

// DsiemNormalizedEvent is the event format expected by DSIEM POST /events.
type DsiemNormalizedEvent struct {
	EventID         string `json:"event_id"`
	Timestamp       string `json:"timestamp"`
	Title           string `json:"title"`
	Sensor          string `json:"sensor"`
	Product         string `json:"product"`
	SrcIP           string `json:"src_ip"`
	DstIP           string `json:"dst_ip"`
	SrcPort         int    `json:"src_port,omitempty"`
	DstPort         int    `json:"dst_port,omitempty"`
	Protocol        string `json:"protocol,omitempty"`
	PluginID        int    `json:"plugin_id"`
	PluginSID       int    `json:"plugin_sid"`
	Category        string `json:"category,omitempty"`
	Subcategory     string `json:"subcategory,omitempty"`
	SrcIndexPattern string `json:"src_index_pattern,omitempty"`
	CustomLabel1    string `json:"custom_label1,omitempty"`
	CustomData1     string `json:"custom_data1,omitempty"`
	CustomLabel2    string `json:"custom_label2,omitempty"`
	CustomData2     string `json:"custom_data2,omitempty"`
	CustomLabel3    string `json:"custom_label3,omitempty"`
	CustomData3     string `json:"custom_data3,omitempty"`
}

// pluginIDMap maps source types to DSIEM plugin IDs.
var pluginIDMap = map[string]int{
	"fortigate": 5001,
	"exchange":  5002,
	"ad":        5003,
	"windows":   5003,
	"generic":   5004,
}

// assignPluginIDs sets plugin_id and plugin_sid on the event based on source type,
// Wazuh rule IDs, and Windows Event IDs for precise directive matching.
func assignPluginIDs(event *SiemEvent) (pluginID, pluginSID int) {
	// Plugin ID from source type
	pluginID, ok := pluginIDMap[event.Source]
	if !ok {
		pluginID = 5004 // generic fallback
	}

	titleLower := strings.ToLower(event.Title)
	urlLower := strings.ToLower(event.URL)
	actionLower := strings.ToLower(event.Action)
	subtypeLower := strings.ToLower(event.SubType)

	switch {

	// ===== FortiGate (plugin_id: 5001) =====

	// SID 3: Remote Access Tool URLs (AnyDesk, TeamViewer, RustDesk, etc.)
	case event.Source == "fortigate" && isRemoteAccessTool(urlLower, titleLower):
		pluginSID = 3

	// SID 4: IPS / Network Attack detected
	case event.Source == "fortigate" && (subtypeLower == "ips" ||
		strings.Contains(titleLower, "network attack") ||
		strings.Contains(titleLower, "attack detected")):
		pluginSID = 4

	// SID 5: Virus / Malware detected
	case event.Source == "fortigate" && (subtypeLower == "virus" ||
		strings.Contains(titleLower, "malicious") ||
		strings.Contains(titleLower, "malware")):
		pluginSID = 5

	// SID 6: VPN events (login failures, disconnects)
	case event.Source == "fortigate" && (subtypeLower == "vpn" ||
		strings.Contains(titleLower, "ssl vpn") ||
		strings.Contains(titleLower, "vpn user")):
		pluginSID = 6

	// SID 7: High-traffic anomaly alerts
	case event.Source == "fortigate" && strings.Contains(titleLower, "high traffic"):
		pluginSID = 7

	// SID 8: Proxy evasion / firewall bypass attempts
	case event.Source == "fortigate" && strings.Contains(titleLower, "proxy evasion"):
		pluginSID = 8

	// SID 2: General blocked/denied (non-webfilter)
	case event.Source == "fortigate" && (subtypeLower == "app-ctrl" ||
		strings.Contains(actionLower, "blocked") ||
		strings.Contains(actionLower, "deny") ||
		strings.Contains(titleLower, "blocked")):
		pluginSID = 2

	// SID 1: General allowed
	case event.Source == "fortigate" && strings.Contains(actionLower, "accept"):
		pluginSID = 1

	// Default FortiGate webfilter → SID 9 (generic webfilter, non-RAT)
	case event.Source == "fortigate":
		pluginSID = 9

	// ===== Windows / AD (plugin_id: 5003) =====

	// Use Windows Event ID for precise classification
	case (event.Source == "windows" || event.Source == "generic") && event.WinEventID != "":
		pluginSID = windowsEventIDToSID(event.WinEventID)

	// Fallback: use rule level for high-severity events
	case (event.Source == "windows" || event.Source == "generic") && event.RuleLevel >= 13:
		pluginSID = 3 // privilege_escalation

	// Fallback: check title for security keywords
	case (event.Source == "windows" || event.Source == "generic") &&
		strings.Contains(titleLower, "lockout"):
		pluginSID = 2
	case (event.Source == "windows" || event.Source == "generic") &&
		strings.Contains(titleLower, "logon"):
		pluginSID = 4

	// ===== Exchange (plugin_id: 5002) =====

	case event.Source == "exchange" && (strings.Contains(actionLower, "forwarding") ||
		strings.Contains(actionLower, "set-mailbox")):
		pluginSID = 2 // forwarding_rule
	case event.Source == "exchange" && (strings.Contains(actionLower, "mailboxexport") ||
		strings.Contains(actionLower, "new-mailboxexportrequest")):
		pluginSID = 1 // mailbox_export
	case event.Source == "exchange" && strings.Contains(actionLower, "logon"):
		pluginSID = 3 // login_failure

	default:
		pluginSID = 1
	}

	if pluginSID == 0 {
		pluginSID = 1
	}
	return pluginID, pluginSID
}

// isRemoteAccessTool checks if a URL/hostname is a known remote access tool.
func isRemoteAccessTool(url, title string) bool {
	ratKeywords := []string{
		"anydesk", "teamviewer", "rustdesk", "ultravnc", "tightvnc",
		"realvnc", "ammyy", "rdp", "supremo", "aweray", "chrome remote",
		"logmein", "gotomypc", "splashtop",
	}
	for _, kw := range ratKeywords {
		if strings.Contains(url, kw) || strings.Contains(title, kw) {
			return true
		}
	}
	return false
}

// windowsEventIDToSID maps Windows Security Event IDs to DSIEM plugin SIDs.
func windowsEventIDToSID(eventID string) int {
	switch eventID {
	// Brute force indicators
	case "4625": // Failed logon
		return 1
	case "4771": // Kerberos pre-auth failure
		return 1

	// Account lockout
	case "4740": // Account locked out
		return 2
	case "4767": // Account unlocked
		return 2

	// Privilege escalation / suspicious
	case "4672": // Special privileges assigned (admin logon)
		return 3
	case "4673": // Privileged service called
		return 3
	case "4674": // Operation on privileged object
		return 3
	case "4720": // User account created
		return 3
	case "4732": // Member added to security-enabled local group
		return 3
	case "4728": // Member added to security-enabled global group
		return 3

	// Logon events
	case "4624": // Successful logon
		return 4
	case "4634": // Logoff
		return 4
	case "4648": // Logon using explicit credentials
		return 4
	case "4778": // RDP session reconnected
		return 4
	case "4779": // RDP session disconnected
		return 4

	// Policy / group changes
	case "4719": // System audit policy changed
		return 5
	case "4739": // Domain policy changed
		return 5

	// Service changes
	case "7045": // New service installed
		return 6
	case "7040": // Service start type changed
		return 6

	default:
		return 1 // generic security event
	}
}

func dsiemEventID(event *SiemEvent) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%s|%s|%s",
		event.Timestamp, event.SourceIP, event.DestIP, event.RuleID, event.Title)))
	return hex.EncodeToString(sum[:16])
}

// postToDsiem sends a normalized event to the DSIEM HTTP ingest endpoint.
// Failures are logged but never block the main pipeline (graceful degradation).
func postToDsiem(event *SiemEvent) {
	if cfg.DSIEMAddr == "" {
		return
	}

	pluginID, pluginSID := assignPluginIDs(event)

	srcIP := event.SourceIP
	if srcIP == "" {
		srcIP = "0.0.0.0"
	}
	dstIP := event.DestIP
	if dstIP == "" {
		dstIP = "0.0.0.0"
	}

	category := event.Category
	if category == "" {
		category = event.Source
	}
	if category == "" {
		category = "generic"
	}

	eventID := dsiemEventID(event)

	ne := DsiemNormalizedEvent{
		EventID:         eventID,
		Timestamp:       event.Timestamp,
		Title:           event.Title,
		Sensor:          "pro-engine",
		Product:         event.Source,
		SrcIP:           srcIP,
		DstIP:           dstIP,
		PluginID:        pluginID,
		PluginSID:       pluginSID,
		Category:        category,
		SrcIndexPattern: "siem_events",
		CustomLabel1:    "enriched_user",
		CustomData1:     event.EnrichedUser,
		CustomLabel2:    "host",
		CustomData2:     event.Host,
		CustomLabel3:    "user",
		CustomData3:     event.User,
	}

	jsonBody, err := json.Marshal(ne)
	if err != nil {
		log.Printf("DSIEM: failed to marshal event: %v", err)
		return
	}

	dsiemURL := cfg.DSIEMAddr + "/events"
	req, err := http.NewRequest("POST", dsiemURL, bytes.NewReader(jsonBody))
	if err != nil {
		log.Printf("DSIEM: failed to create request: %v", err)
		return
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := httpClient.Do(req)
	if err != nil {
		log.Printf("DSIEM: POST failed: %v", err)
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		body, _ := io.ReadAll(resp.Body)
		log.Printf("DSIEM: POST returned HTTP %d: %s", resp.StatusCode, string(body))
	}
}

var (
	cfg        Config
	rdb        *redis.Client
	httpClient *http.Client
	ctx        = context.Background()
)

func main() {
	cfg = loadConfig()
	log.Printf("Starting SOC Identity Sidecar v2.1")
	log.Printf("  OpenSearch: %s", cfg.OpenSearchAddr)
	log.Printf("  Redis:      %s", cfg.RedisAddr)
	log.Printf("  Input:      %s -> Output: %s", cfg.InputIndex, cfg.OutputIndex)
	log.Printf("  DSIEM:      %s", cfg.DSIEMAddr)

	// 1. Init Redis
	rdb = redis.NewClient(&redis.Options{Addr: cfg.RedisAddr})
	if err := rdb.Ping(ctx).Err(); err != nil {
		log.Printf("Warning: Redis not available: %v (continuing without enrichment)", err)
	} else {
		log.Println("  Redis:      connected")
	}

	// 2. Init HTTP client (TLS skip-verify for self-signed certs in Docker)
	httpClient = &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}

	// Verify OpenSearch connection
	if err := pingOpenSearch(); err != nil {
		log.Fatalf("Fatal: Cannot reach OpenSearch: %v", err)
	}
	log.Println("  OpenSearch: connected")

	// Verify DSIEM connectivity (non-fatal; use /ui/ — DSIEM has no /health endpoint)
	if cfg.DSIEMAddr != "" {
		if resp, err := httpClient.Get(cfg.DSIEMAddr + "/ui/"); err != nil {
			log.Printf("  DSIEM:      unreachable (%v) — will still attempt event forwarding", err)
		} else {
			resp.Body.Close()
			if resp.StatusCode < 400 {
				log.Println("  DSIEM:      connected")
			} else {
				log.Printf("  DSIEM:      returned HTTP %d — will still attempt event forwarding", resp.StatusCode)
			}
		}
	} else {
		log.Println("  DSIEM:      disabled (DSIEM_ADDR empty)")
	}

	// 3. Health API
	go startHealthCheck()

	// 4. Processing Loop
	lastCheck := time.Now().UTC().Add(-1 * time.Minute)
	log.Printf("  Streaming alerts since %s", lastCheck.Format(time.RFC3339))
	for {
		count := processRecentLogs(lastCheck)
		if count > 0 {
			lastCheck = time.Now().UTC()
			log.Printf("  Enriched %d events -> %s", count, cfg.OutputIndex)
		}
		time.Sleep(cfg.PollInterval)
	}
}

// pingOpenSearch verifies connectivity to OpenSearch.
func pingOpenSearch() error {
	req, err := http.NewRequest("GET", cfg.OpenSearchAddr, nil)
	if err != nil {
		return err
	}
	req.SetBasicAuth(cfg.OpenSearchUser, cfg.OpenSearchPass)
	resp, err := httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, string(body))
	}
	return nil
}

// osSearch executes a search query against OpenSearch and returns parsed JSON.
func osSearch(index string, body interface{}) (map[string]interface{}, error) {
	jsonBody, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}

	url := fmt.Sprintf("%s/%s/_search", cfg.OpenSearchAddr, index)
	req, err := http.NewRequest("POST", url, bytes.NewReader(jsonBody))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.SetBasicAuth(cfg.OpenSearchUser, cfg.OpenSearchPass)

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		respBody, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, string(respBody))
	}

	var result map[string]interface{}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, err
	}
	return result, nil
}

// osIndex indexes a document into OpenSearch.
func osIndex(index string, doc interface{}) error {
	jsonDoc, err := json.Marshal(doc)
	if err != nil {
		return err
	}

	url := fmt.Sprintf("%s/%s/_doc", cfg.OpenSearchAddr, index)
	req, err := http.NewRequest("POST", url, bytes.NewReader(jsonDoc))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.SetBasicAuth(cfg.OpenSearchUser, cfg.OpenSearchPass)

	resp, err := httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, string(body))
	}
	return nil
}

func startHealthCheck() {
	http.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{
			"status":  "healthy",
			"service": "pro-engine",
			"version": "2.1",
		})
	})
	log.Printf("  Health API on :%s/health", cfg.HealthPort)
	if err := http.ListenAndServe(":"+cfg.HealthPort, nil); err != nil {
		log.Printf("Warning: Health server failed: %v", err)
	}
}

func processRecentLogs(since time.Time) int {
	query := map[string]interface{}{
		"size": cfg.BatchSize,
		"query": map[string]interface{}{
			"range": map[string]interface{}{
				"timestamp": map[string]interface{}{
					"gt": since.Format(time.RFC3339),
				},
			},
		},
		"sort": []map[string]interface{}{
			{"timestamp": map[string]interface{}{"order": "asc"}},
		},
	}

	result, err := osSearch(cfg.InputIndex, query)
	if err != nil {
		log.Printf("Search error: %v", err)
		return 0
	}

	hitsObj, ok := result["hits"].(map[string]interface{})
	if !ok {
		return 0
	}
	hitsArr, ok := hitsObj["hits"].([]interface{})
	if !ok {
		return 0
	}

	enriched := 0
	for _, hit := range hitsArr {
		hitMap, ok := hit.(map[string]interface{})
		if !ok {
			continue
		}
		source, ok := hitMap["_source"].(map[string]interface{})
		if !ok {
			continue
		}
		event := enrichEvent(source)
		if event != nil {
			if err := osIndex(cfg.OutputIndex, event); err != nil {
				log.Printf("Index error: %v", err)
			} else {
				enriched++
				if cfg.DSIEMAddr != "" {
					postToDsiem(event)
				}
			}
		}
	}
	return enriched
}

// enrichEvent safely extracts fields from a wazuh alert and enriches with Redis identity data.
func enrichEvent(alert map[string]interface{}) *SiemEvent {
	event := &SiemEvent{}

	// --- Timestamp (safe) ---
	tsStr, _ := alert["timestamp"].(string)
	if t, err := time.Parse(time.RFC3339, tsStr); err == nil {
		utc := t.UTC().Format(time.RFC3339)
		event.Timestamp = utc
		event.EventTime = utc
	} else {
		event.Timestamp = time.Now().UTC().Format(time.RFC3339)
		event.EventTime = event.Timestamp
	}

	// --- Rule info (safe) ---
	if rule, ok := alert["rule"].(map[string]interface{}); ok {
		event.Title, _ = rule["description"].(string)
		if lvl, ok := rule["level"]; ok {
			switch v := lvl.(type) {
			case float64:
				event.RuleLevel = int(v)
			case int:
				event.RuleLevel = v
			}
		}
		if id, ok := rule["id"]; ok {
			event.RuleID = fmt.Sprintf("%v", id)
		}
	}
	if event.Title == "" {
		event.Title = "Unknown Alert"
	}

	// --- Source detection (safe) ---
	event.Source = detectSource(alert)

	// --- Data extraction (safe, varies by source type) ---
	data, _ := alert["data"].(map[string]interface{})

	switch event.Source {
	case "fortigate":
		event.SourceIP, _ = data["srcip"].(string)
		event.DestIP, _ = data["dstip"].(string)
		event.URL, _ = data["url"].(string)
		event.Host, _ = data["hostname"].(string)
		event.Action, _ = data["action"].(string)
		event.SubType, _ = data["subtype"].(string)
		event.Category = "network"

	case "exchange":
		extractWindowsFields(data, event)
		event.Category = "email"

	default:
		if data["win"] != nil {
			extractWindowsFields(data, event)
			event.Category = "endpoint"
		} else {
			event.SourceIP, _ = data["srcip"].(string)
			event.DestIP, _ = data["dstip"].(string)
			event.Action, _ = data["action"].(string)
			event.Category = "generic"
		}
	}

	// --- Redis Identity Enrichment ---
	if event.SourceIP != "" && rdb != nil {
		val, err := rdb.Get(ctx, "lease:"+event.SourceIP).Result()
		if err == nil && val != "" {
			event.EnrichedUser = val
			event.IsEnriched = true
		}
	}

	// --- Raw data ---
	event.Raw = alert

	return event
}

func extractWindowsFields(data map[string]interface{}, event *SiemEvent) {
	win, ok := data["win"].(map[string]interface{})
	if !ok {
		return
	}
	eventData, ok := win["eventdata"].(map[string]interface{})
	if !ok {
		eventData = map[string]interface{}{}
	}
	sys, _ := win["system"].(map[string]interface{})

	event.User, _ = eventData["TargetUserName"].(string)
	if event.User == "" {
		event.User, _ = eventData["SubjectUserName"].(string)
	}

	event.Host, _ = eventData["WorkstationName"].(string)
	if event.Host == "" && sys != nil {
		event.Host, _ = sys["computer"].(string)
	}

	event.SourceIP, _ = eventData["IpAddress"].(string)
	if event.SourceIP == "" {
		event.SourceIP, _ = data["srcip"].(string)
	}

	// Extract Windows Event ID for precise classification
	if sys != nil {
		if eid, ok := sys["eventID"].(string); ok {
			event.WinEventID = eid
		} else if eidFloat, ok := sys["eventID"].(float64); ok {
			event.WinEventID = fmt.Sprintf("%d", int(eidFloat))
		}
	}

	if msg, ok := eventData["Message"].(string); ok {
		if len(msg) > 500 {
			msg = msg[:500] + "..."
		}
		event.Action = msg
	}
}

func detectSource(alert map[string]interface{}) string {
	if data, ok := alert["data"].(map[string]interface{}); ok && data["win"] != nil {
		return "windows"
	}
	loc, _ := alert["location"].(string)
	loc = strings.ToLower(loc)
	if strings.Contains(loc, "fortigate") {
		return "fortigate"
	}
	if strings.Contains(loc, "exchange") {
		return "exchange"
	}
	if decoder, ok := alert["decoder"].(map[string]interface{}); ok {
		name, _ := decoder["name"].(string)
		name = strings.ToLower(name)
		if strings.Contains(name, "fortigate") {
			return "fortigate"
		}
		if strings.Contains(name, "exchange") {
			return "exchange"
		}
		if strings.Contains(name, "windows") {
			return "windows"
		}
	}
	return "generic"
}

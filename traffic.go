package main

import (
	"encoding/json"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// TrafficBucket is one aggregated traffic bucket (bytes).
type TrafficBucket struct {
	Up   int64 `json:"up"`
	Down int64 `json:"down"`
}

// ClientTraffic holds one client's history in three resolutions, keyed by
// local-time strings that sort lexicographically:
//   - Hourly:  "2006-01-02T15"  (kept ~62 days)
//   - Daily:   "2006-01-02"     (kept ~400 days)
//   - Monthly: "2006-01"        (kept ~24 months)
type ClientTraffic struct {
	Hourly  map[string]*TrafficBucket `json:"hourly,omitempty"`
	Daily   map[string]*TrafficBucket `json:"daily,omitempty"`
	Monthly map[string]*TrafficBucket `json:"monthly,omitempty"`
}

type trafficFile struct {
	Version int                       `json:"version"`
	Clients map[string]*ClientTraffic `json:"clients"`
}

// TrafficStore persists per-client traffic history to a JSON file next to
// panel.json (so it lives in the same mounted Docker volume).
type TrafficStore struct {
	mu   sync.Mutex
	path string
	data trafficFile
}

// TrafficSeriesPoint is one point of a chart series.
type TrafficSeriesPoint struct {
	T     int64  `json:"t"`     // bucket start (unix seconds, local time)
	Label string `json:"label"` // human label, e.g. "12-22 15:00" / "12-22" / "2026-12"
	Up    int64  `json:"up"`
	Down  int64  `json:"down"`
}

func loadTrafficStore(path string) *TrafficStore {
	ts := &TrafficStore{path: path, data: trafficFile{Version: 1, Clients: map[string]*ClientTraffic{}}}
	b, err := os.ReadFile(path)
	if err != nil {
		return ts
	}
	var d trafficFile
	if err := json.Unmarshal(b, &d); err != nil {
		log.Printf("traffic history %s: bad JSON, starting fresh: %v", path, err)
		return ts
	}
	if d.Clients == nil {
		d.Clients = map[string]*ClientTraffic{}
	}
	ts.data = d
	return ts
}

func addTrafficBucket(m *map[string]*TrafficBucket, key string, up, down int64) {
	if *m == nil {
		*m = map[string]*TrafficBucket{}
	}
	b := (*m)[key]
	if b == nil {
		b = &TrafficBucket{}
		(*m)[key] = b
	}
	b.Up += up
	b.Down += down
}

// addUnlockedPoint is a helper used inside locked sections.
func (t *TrafficStore) addPointLocked(clientID string, tm time.Time, up, down int64) {
	ct := t.data.Clients[clientID]
	if ct == nil {
		ct = &ClientTraffic{}
		t.data.Clients[clientID] = ct
	}
	if up != 0 || down != 0 {
		addTrafficBucket(&ct.Hourly, tm.Format("2006-01-02T15"), up, down)
		addTrafficBucket(&ct.Daily, tm.Format("2006-01-02"), up, down)
		addTrafficBucket(&ct.Monthly, tm.Format("2006-01"), up, down)
	}
}

// AddBatch records per-client byte deltas (map clientID -> {up, down}) and
// persists the history file.
func (t *TrafficStore) AddBatch(now int64, deltas map[string][2]int64) {
	if t == nil || len(deltas) == 0 {
		return
	}
	tm := time.Unix(now, 0).In(time.Local)
	t.mu.Lock()
	defer t.mu.Unlock()
	for id, d := range deltas {
		if d[0] == 0 && d[1] == 0 {
			continue
		}
		t.addPointLocked(id, tm, d[0], d[1])
	}
	t.pruneLocked(tm)
	t.saveLocked()
}

func (t *TrafficStore) pruneLocked(now time.Time) {
	hourCut := now.Add(-62 * 24 * time.Hour).Format("2006-01-02T15")
	dayCut := now.AddDate(0, 0, -400).Format("2006-01-02")
	monthCut := now.AddDate(0, -24, 0).Format("2006-01")
	for _, ct := range t.data.Clients {
		if ct == nil {
			continue
		}
		for k := range ct.Hourly {
			if k < hourCut {
				delete(ct.Hourly, k)
			}
		}
		for k := range ct.Daily {
			if k < dayCut {
				delete(ct.Daily, k)
			}
		}
		for k := range ct.Monthly {
			if k < monthCut {
				delete(ct.Monthly, k)
			}
		}
	}
}

func cloneTrafficFile(d trafficFile) trafficFile {
	b, err := json.Marshal(&d)
	if err != nil {
		return trafficFile{Version: 1, Clients: map[string]*ClientTraffic{}}
	}
	var out trafficFile
	if err := json.Unmarshal(b, &out); err != nil || out.Clients == nil {
		out.Clients = map[string]*ClientTraffic{}
	}
	if out.Version == 0 {
		out.Version = 1
	}
	return out
}

// Snapshot returns a deep copy of the traffic history for backups / rollbacks.
func (t *TrafficStore) Snapshot() trafficFile {
	if t == nil {
		return trafficFile{Version: 1, Clients: map[string]*ClientTraffic{}}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return cloneTrafficFile(t.data)
}

// Replace atomically writes and swaps the whole traffic history. It returns an
// error without changing in-memory data if the file cannot be written.
func (t *TrafficStore) Replace(d trafficFile) error {
	if t == nil {
		return nil
	}
	if d.Version == 0 {
		d.Version = 1
	}
	if d.Clients == nil {
		d.Clients = map[string]*ClientTraffic{}
	}
	if err := t.writeFile(&d); err != nil {
		return err
	}
	t.mu.Lock()
	t.data = d
	t.mu.Unlock()
	return nil
}

// RenameClient moves traffic history from an old client ID to a new one
// (used when rotating credentials so charts keep continuity).
func (t *TrafficStore) RenameClient(oldID, newID string) {
	if t == nil || oldID == "" || newID == "" || oldID == newID {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	ct := t.data.Clients[oldID]
	if ct == nil {
		return
	}
	delete(t.data.Clients, oldID)
	if dst := t.data.Clients[newID]; dst == nil {
		t.data.Clients[newID] = ct
	} else {
		mergeClientTraffic(dst, ct)
	}
	t.saveLocked()
}

func mergeClientTraffic(dst, src *ClientTraffic) {
	if dst == nil || src == nil {
		return
	}
	merge := func(d, s map[string]*TrafficBucket) map[string]*TrafficBucket {
		for k, b := range s {
			if b == nil {
				continue
			}
			if d == nil {
				d = map[string]*TrafficBucket{}
			}
			if cur := d[k]; cur == nil {
				cp := *b
				d[k] = &cp
			} else {
				cur.Up += b.Up
				cur.Down += b.Down
			}
		}
		return d
	}
	dst.Hourly = merge(dst.Hourly, src.Hourly)
	dst.Daily = merge(dst.Daily, src.Daily)
	dst.Monthly = merge(dst.Monthly, src.Monthly)
}

func (t *TrafficStore) writeFile(d *trafficFile) error {
	if t.path == "" {
		return nil
	}
	b, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return err
	}
	tmp := t.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, t.path)
}

func (t *TrafficStore) saveLocked() {
	if err := t.writeFile(&t.data); err != nil {
		log.Printf("traffic history: save %s: %v", t.path, err)
	}
}

func localHourStart(t time.Time) time.Time {
	return time.Date(t.Year(), t.Month(), t.Day(), t.Hour(), 0, 0, 0, t.Location())
}

func localDayStart(t time.Time) time.Time {
	return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, t.Location())
}

func localMonthStart(t time.Time) time.Time {
	return time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, t.Location())
}

// Query aggregates history for the given client IDs over a range:
//
//	1d     - last 24 hours, hourly buckets
//	3d     - last 72 hours, hourly buckets
//	7d     - last 7 days, daily buckets
//	30d    - last 30 days, daily buckets
//	month  - current calendar month to date, daily buckets
//	months - last 12 calendar months, monthly buckets
func (t *TrafficStore) Query(clientIDs []string, rangeKey string, now time.Time) ([]TrafficSeriesPoint, TrafficBucket) {
	now = now.In(time.Local)
	t.mu.Lock()
	defer t.mu.Unlock()

	sum := func(kind string, key string) (int64, int64) {
		var up, down int64
		for _, id := range clientIDs {
			ct := t.data.Clients[id]
			if ct == nil {
				continue
			}
			var m map[string]*TrafficBucket
			switch kind {
			case "hour":
				m = ct.Hourly
			case "day":
				m = ct.Daily
			case "month":
				m = ct.Monthly
			}
			if m == nil {
				continue
			}
			if b := m[key]; b != nil {
				up += b.Up
				down += b.Down
			}
		}
		return up, down
	}

	points := make([]TrafficSeriesPoint, 0, 72)
	var total TrafficBucket
	appendPoint := func(ts time.Time, key, label, kind string) {
		up, down := sum(kind, key)
		points = append(points, TrafficSeriesPoint{T: ts.Unix(), Label: label, Up: up, Down: down})
		total.Up += up
		total.Down += down
	}

	switch rangeKey {
	case "3d":
		start := localHourStart(now).Add(-71 * time.Hour)
		for i := 0; i < 72; i++ {
			ts := start.Add(time.Duration(i) * time.Hour)
			appendPoint(ts, ts.Format("2006-01-02T15"), ts.Format("01-02 15:00"), "hour")
		}
	case "7d":
		start := localDayStart(now).AddDate(0, 0, -6)
		for i := 0; i < 7; i++ {
			ts := start.AddDate(0, 0, i)
			appendPoint(ts, ts.Format("2006-01-02"), ts.Format("01-02"), "day")
		}
	case "30d":
		start := localDayStart(now).AddDate(0, 0, -29)
		for i := 0; i < 30; i++ {
			ts := start.AddDate(0, 0, i)
			appendPoint(ts, ts.Format("2006-01-02"), ts.Format("01-02"), "day")
		}
	case "month":
		start := localMonthStart(now)
		days := localDayStart(now).Day()
		for i := 0; i < days; i++ {
			ts := start.AddDate(0, 0, i)
			appendPoint(ts, ts.Format("2006-01-02"), ts.Format("01-02"), "day")
		}
	case "months":
		start := localMonthStart(now).AddDate(0, -11, 0)
		for i := 0; i < 12; i++ {
			ts := start.AddDate(0, i, 0)
			appendPoint(ts, ts.Format("2006-01"), ts.Format("2006-01"), "month")
		}
	default: // "1d"
		rangeKey = "1d"
		start := localHourStart(now).Add(-23 * time.Hour)
		for i := 0; i < 24; i++ {
			ts := start.Add(time.Duration(i) * time.Hour)
			appendPoint(ts, ts.Format("2006-01-02T15"), ts.Format("01-02 15:00"), "hour")
		}
	}
	return points, total
}

// handleTraffic serves
// GET /api/traffic?range=1d|3d|7d|30d|month|months&line=all|<lineID>&client=all|<id>.
// Data aggregates the local master line and every remote node line. Remote
// client history is accumulated on the master from node report increments.
func (p *Panel) handleTraffic(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if p.traffic == nil {
		writeErr(w, http.StatusInternalServerError, "流量统计未启用")
		return
	}
	q := r.URL.Query()
	rangeKey := strings.ToLower(strings.TrimSpace(q.Get("range")))
	switch rangeKey {
	case "1d", "3d", "7d", "30d", "month", "months":
	default:
		rangeKey = "1d"
	}
	lineParam := strings.TrimSpace(q.Get("line"))
	if lineParam == "" {
		lineParam = "all"
	}
	clientParam := strings.TrimSpace(q.Get("client"))
	if clientParam == "" {
		clientParam = "all"
	}

	now := time.Now()
	type trafficClientRef struct {
		id, name, lineID, lineName, lineType string
	}
	type trafficLineRef struct {
		id, name, lineType, host string
		online, conflict         bool
		xray                     XrayStatus
		clientIDs                []string
	}
	lines := make([]trafficLineRef, 0, 2)
	clients := make([]trafficClientRef, 0, len(p.State.Clients)+4)

	p.mu.Lock()
	localName := p.effectiveLineNameLocked()
	localLine := trafficLineRef{
		id: LocalLineID, name: localName, lineType: "local",
		host: nodeHostForSettings(p.State.Settings), online: true,
		xray: p.xray.Status(),
	}
	for _, c := range orderedClients(p.State.Clients) {
		if c == nil {
			continue
		}
		localLine.clientIDs = append(localLine.clientIDs, c.ID)
		clients = append(clients, trafficClientRef{c.ID, c.Name, LocalLineID, localName, "local"})
	}
	lines = append(lines, localLine)
	if p.State.Federation != nil {
		for _, n := range p.State.Federation.Nodes {
			if n == nil {
				continue
			}
			nl := trafficLineRef{
				id: n.ID, name: strings.TrimSpace(n.Name), lineType: "node",
				host: nodeHostForNode(n), online: nodeOnline(n, now.Unix()),
				conflict: n.Conflict, xray: n.Xray,
			}
			for _, c := range orderedClients(n.Clients) {
				if c == nil {
					continue
				}
				nl.clientIDs = append(nl.clientIDs, c.ID)
				clients = append(clients, trafficClientRef{c.ID, c.Name, n.ID, nl.name, "node"})
			}
			lines = append(lines, nl)
		}
	}
	p.mu.Unlock()

	lineExists := false
	for _, ln := range lines {
		if ln.id == lineParam {
			lineExists = true
			break
		}
	}
	if lineParam != "all" && !lineExists {
		writeErr(w, http.StatusBadRequest, "线路不存在")
		return
	}

	filterClients := make([]trafficClientRef, 0, len(clients))
	for _, c := range clients {
		if lineParam == "all" || c.lineID == lineParam {
			filterClients = append(filterClients, c)
		}
	}
	if clientParam != "all" {
		found := false
		for _, c := range filterClients {
			if c.id == clientParam {
				found = true
				break
			}
		}
		if !found {
			writeErr(w, http.StatusBadRequest, "客户端不存在或不在所选线路")
			return
		}
	}

	ids := make([]string, 0, len(filterClients))
	if clientParam == "all" {
		for _, c := range filterClients {
			ids = append(ids, c.id)
		}
	} else {
		ids = []string{clientParam}
	}
	points, total := p.traffic.Query(ids, rangeKey, now)
	monthly, _ := p.traffic.Query(ids, "months", now)

	rows := make([]map[string]any, 0, len(filterClients))
	for _, c := range filterClients {
		_, s := p.traffic.Query([]string{c.id}, rangeKey, now)
		_, ms := p.traffic.Query([]string{c.id}, "month", now)
		rows = append(rows, map[string]any{
			"id": c.id, "name": c.name,
			"line_id": c.lineID, "line_name": c.lineName, "line_type": c.lineType,
			"up": s.Up, "down": s.Down, "total": s.Up + s.Down,
			"month_total": ms.Up + ms.Down,
		})
	}

	lineRows := make([]map[string]any, 0, len(lines))
	for _, ln := range lines {
		_, ls := p.traffic.Query(ln.clientIDs, rangeKey, now)
		_, lms := p.traffic.Query(ln.clientIDs, "month", now)
		active := 0
		if len(ln.clientIDs) > 0 {
			active = len(ln.clientIDs)
		}
		lineRows = append(lineRows, map[string]any{
			"id": ln.id, "name": ln.name, "line_type": ln.lineType, "host": ln.host,
			"online": ln.online, "conflict": ln.conflict, "xray": ln.xray,
			"client_count": active,
			"up":           ls.Up, "down": ls.Down, "total": ls.Up + ls.Down,
			"month_total": lms.Up + lms.Down,
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"range":  rangeKey,
		"line":   lineParam,
		"client": clientParam,
		"now":    now.Unix(),
		"points": points,
		"summary": map[string]any{
			"up": total.Up, "down": total.Down, "total": total.Up + total.Down,
		},
		"clients": rows,
		"lines":   lineRows,
		"monthly": monthly,
	})
}

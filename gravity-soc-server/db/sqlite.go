package db

import (
	"database/sql"
	"errors"
	"log"
	"os"
	"time"

	"gravity-soc-server/models"

	_ "modernc.org/sqlite"
)

var DB *sql.DB

// formatoFecha es como se guardan todas las fechas: UTC y ordenables como texto.
const formatoFecha = "2006-01-02T15:04:05Z"

func fecha(t time.Time) string { return t.UTC().Format(formatoFecha) }

// inicioDelDia devuelve la medianoche de hoy en la hora local del servidor.
func inicioDelDia(ahora time.Time) time.Time {
	a, m, d := ahora.Date()
	return time.Date(a, m, d, 0, 0, 0, 0, ahora.Location())
}

// InitDB abre la base de datos y la pone al dia
func InitDB(filepath string) {
	// Se crea antes para que solo pueda leerla el usuario del servidor
	if f, err := os.OpenFile(filepath, os.O_CREATE|os.O_RDWR, 0o600); err != nil {
		log.Fatalf("Error abriendo DB: %v", err)
	} else {
		f.Close()
	}

	var err error
	DB, err = sql.Open("sqlite", filepath+"?_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=busy_timeout(5000)")
	if err != nil {
		log.Fatalf("Error abriendo DB: %v", err)
	}

	// Una sola conexion: SQLite solo admite un escritor
	DB.SetMaxOpenConns(1)

	if err := migrar(DB); err != nil {
		log.Fatalf("Error preparando la DB: %v", err)
	}
	log.Println("[DB] SQLite (WAL) inicializada. Tablas: events, correlations, agents, api_keys")
}

// InsertEvent guarda un evento individual
func InsertEvent(e models.Event) error {
	sysmonID := 0
	if e.Payload.SysmonEventID != nil {
		sysmonID = *e.Payload.SysmonEventID
	}
	_, err := DB.Exec(`INSERT INTO events (timestamp, agent_id, os, event_type, severity, source_ip, source_host, source_user,
			destination_ip, destination_port, domain, process_name, process_guid, process_id, command_line, hash_sha256,
			parent_image, dns_query_type, sysmon_event_id, raw_message)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		fecha(e.Timestamp), e.AgentID, e.OS, e.EventType, e.Severity, e.Source.IP, e.Source.Hostname, e.Source.User,
		e.Destination.IP, e.Destination.Port, e.Destination.Domain, e.Process.Name, e.Process.ProcessGuid, e.Process.ID,
		e.Process.CommandLine, e.Process.HashSHA256, e.Process.ParentImage, e.Payload.DNSQueryType, sysmonID, e.RawMessage)
	return err
}

// CorrelationRecord es una amenaza confirmada para guardar
type CorrelationRecord struct {
	Timestamp    time.Time
	Domain       string
	EndpointHost string
	EndpointIP   string
	ProcessName  string
	ProcessGUID  string
	AgentID      string
	Sources      []string // por que se considera maliciosa
}

// SaveCorrelation guarda una amenaza. Si la misma (dominio, equipo y proceso)
// se vio hace menos que ventana, suma una vez a la que ya existe en lugar de
// crear otra. Devuelve true si es nueva.
func SaveCorrelation(c CorrelationRecord, ventana time.Duration) (bool, error) {
	tx, err := DB.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()

	var id int64
	var fuentes string
	err = tx.QueryRow(`SELECT id, sources FROM correlations
		WHERE domain = ? AND agent_id = ? AND endpoint_host = ? AND endpoint_ip = ? AND process_name = ? AND last_seen >= ? AND timestamp <= ?
			AND status <> 'cerrada' -- si vuelve tras cerrarla, es una alerta nueva
		ORDER BY id DESC LIMIT 1`,
		c.Domain, c.AgentID, c.EndpointHost, c.EndpointIP, c.ProcessName, fecha(c.Timestamp.Add(-ventana)), fecha(c.Timestamp.Add(ventana))).Scan(&id, &fuentes)
	switch {
	case err == nil:
		if _, err := tx.Exec(`UPDATE correlations SET hits = hits + 1, last_seen = MAX(last_seen, ?), timestamp = MIN(timestamp, ?), sources = ? WHERE id = ?`,
			fecha(c.Timestamp), fecha(c.Timestamp), textoFuentes(unir(leeFuentes(fuentes), c.Sources)), id); err != nil {
			return false, err
		}
		return false, tx.Commit()
	case !errors.Is(err, sql.ErrNoRows):
		return false, err
	}

	if _, err := tx.Exec(`INSERT INTO correlations
			(timestamp, last_seen, hits, domain, endpoint_host, endpoint_ip, process_name, process_guid, agent_id, sources)
		VALUES (?, ?, 1, ?, ?, ?, ?, ?, ?, ?)`,
		fecha(c.Timestamp), fecha(c.Timestamp), c.Domain, c.EndpointHost, c.EndpointIP, c.ProcessName, c.ProcessGUID, c.AgentID, textoFuentes(c.Sources)); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

// StatsDaily representa las metricas diarias
type StatsDaily struct {
	TotalEvents   int `json:"total_events"`
	NetworkAlerts int `json:"network_alerts"`
	HostAlerts    int `json:"host_alerts"`
	Correlations  int `json:"correlations"`
}

// CorrelationMatch es una amenaza confirmada tal como la devuelve la API.
// Timestamp es la primera vez que se vio.
type CorrelationMatch struct {
	ID        int64  `json:"id"`
	Timestamp string `json:"timestamp"`
	LastSeen  string `json:"last_seen"`
	Hits      int    `json:"hits"`
	Domain    string `json:"domain"`
	Host      string `json:"host"`
	IP        string `json:"ip"`
	Process   string `json:"process"`
	AgentID   string `json:"agent_id"`
	EventType string `json:"event_type"`
}

// RecentEvent es un evento tal como lo devuelve la API
type RecentEvent struct {
	ID              int    `json:"id"`
	Timestamp       string `json:"timestamp"`
	AgentID         string `json:"agent_id"`
	OSType          string `json:"os"`
	EventType       string `json:"event_type"`
	Severity        string `json:"severity"`
	SourceIP        string `json:"source_ip"`
	SourceHost      string `json:"source_host"`
	SourceUser      string `json:"source_user"`
	DestinationIP   string `json:"destination_ip"`
	DestinationPort int    `json:"destination_port"`
	Domain          string `json:"domain"`
	ProcessName     string `json:"process_name"`
	ProcessGUID     string `json:"process_guid"`
	ProcessID       int    `json:"process_id"`
	CommandLine     string `json:"command_line"`
	HashSHA256      string `json:"hash_sha256"`
	ParentImage     string `json:"parent_image"`
	DNSQueryType    string `json:"dns_query_type"`
	SysmonEventID   int    `json:"sysmon_event_id"`
	RawMessage      string `json:"raw_message"`
}

// GetDailyStats obtiene las metricas de hoy (hora local del servidor)
func GetDailyStats() (StatsDaily, error) {
	var s StatsDaily
	hoy := fecha(inicioDelDia(time.Now()))
	err := DB.QueryRow(`SELECT COUNT(*),
			COALESCE(SUM(event_type = 'dns_alert'), 0),
			COALESCE(SUM(os = 'windows' AND severity IN ('high', 'critical')), 0)
		FROM events WHERE timestamp >= ?`, hoy).Scan(&s.TotalEvents, &s.NetworkAlerts, &s.HostAlerts)
	if err != nil {
		return s, err
	}
	err = DB.QueryRow(`SELECT COUNT(*) FROM correlations WHERE last_seen >= ?`, hoy).Scan(&s.Correlations)
	return s, err
}

// GetDailyCorrelations devuelve las amenazas vistas hoy, la mas reciente primero
func GetDailyCorrelations(limit int) ([]CorrelationMatch, error) {
	rows, err := DB.Query(`SELECT id, COALESCE(timestamp, ''), last_seen, hits, COALESCE(domain, ''), COALESCE(endpoint_host, ''),
			COALESCE(endpoint_ip, ''), COALESCE(process_name, ''), COALESCE(agent_id, ''), 'consolidated_alert'
		FROM correlations WHERE last_seen >= ? ORDER BY last_seen DESC, id DESC LIMIT ?`,
		fecha(inicioDelDia(time.Now())), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	matches := []CorrelationMatch{}
	for rows.Next() {
		var m CorrelationMatch
		if err := rows.Scan(&m.ID, &m.Timestamp, &m.LastSeen, &m.Hits, &m.Domain, &m.Host, &m.IP, &m.Process, &m.AgentID, &m.EventType); err != nil {
			return nil, err
		}
		matches = append(matches, m)
	}
	return matches, rows.Err()
}

// GetRecentEvents devuelve los ultimos N eventos para la API
func GetRecentEvents(limit int) ([]RecentEvent, error) {
	return consultaEventos(`ORDER BY id DESC LIMIT ?`, limit)
}

func consultaEventos(condicion string, args ...any) ([]RecentEvent, error) {
	rows, err := DB.Query(`SELECT id, COALESCE(timestamp, ''), COALESCE(agent_id, ''), COALESCE(os, ''), COALESCE(event_type, ''),
			COALESCE(severity, ''), COALESCE(source_ip, ''), source_host, source_user, COALESCE(destination_ip, ''), destination_port,
			COALESCE(domain, ''), COALESCE(process_name, ''), COALESCE(process_guid, ''), process_id, command_line, hash_sha256,
			parent_image, dns_query_type, sysmon_event_id, COALESCE(raw_message, '')
		FROM events `+condicion, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	events := []RecentEvent{}
	for rows.Next() {
		var e RecentEvent
		if err := rows.Scan(&e.ID, &e.Timestamp, &e.AgentID, &e.OSType, &e.EventType, &e.Severity, &e.SourceIP, &e.SourceHost,
			&e.SourceUser, &e.DestinationIP, &e.DestinationPort, &e.Domain, &e.ProcessName, &e.ProcessGUID, &e.ProcessID,
			&e.CommandLine, &e.HashSHA256, &e.ParentImage, &e.DNSQueryType, &e.SysmonEventID, &e.RawMessage); err != nil {
			return nil, err
		}
		events = append(events, e)
	}
	return events, rows.Err()
}

// Agent es un sensor conocido
type Agent struct {
	ID        string
	OS        string
	Hostname  string
	FirstSeen time.Time
	LastSeen  time.Time
}

// SaveAgent guarda la ultima senal de un sensor
func SaveAgent(a Agent) error {
	_, err := DB.Exec(`INSERT INTO agents (agent_id, os, hostname, first_seen, last_seen) VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(agent_id) DO UPDATE SET os = excluded.os, last_seen = excluded.last_seen,
			hostname = CASE WHEN excluded.hostname = '' THEN agents.hostname ELSE excluded.hostname END`,
		a.ID, a.OS, a.Hostname, fecha(a.FirstSeen), fecha(a.LastSeen))
	if err != nil {
		return err
	}
	_, err = DB.Exec(`INSERT OR IGNORE INTO agent_signal (agent_id, slot) VALUES (?, ?)`, a.ID, a.LastSeen.Unix()/SlotSeconds)
	return err
}

// GetAgents devuelve todos los sensores conocidos
func GetAgents() ([]Agent, error) {
	rows, err := DB.Query(`SELECT agent_id, os, hostname, first_seen, last_seen FROM agents ORDER BY agent_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var agentes []Agent
	for rows.Next() {
		var a Agent
		var primera, ultima string
		if err := rows.Scan(&a.ID, &a.OS, &a.Hostname, &primera, &ultima); err != nil {
			return nil, err
		}
		if a.FirstSeen, err = time.Parse(formatoFecha, primera); err != nil {
			return nil, err
		}
		if a.LastSeen, err = time.Parse(formatoFecha, ultima); err != nil {
			return nil, err
		}
		agentes = append(agentes, a)
	}
	return agentes, rows.Err()
}

// PurgeOldEvents elimina eventos y amenazas mas antiguos que los dias indicados
func PurgeOldEvents(days int) (int64, error) {
	corte := time.Now().AddDate(0, 0, -days)
	limite := fecha(corte)
	for q, arg := range map[string]any{
		`DELETE FROM agent_signal WHERE slot < ?`:                                                     corte.Unix() / SlotSeconds,
		`DELETE FROM sessions WHERE expires_at < ?`:                                                   fecha(time.Now()),
		`DELETE FROM alert_notes WHERE alert_id IN (SELECT id FROM correlations WHERE last_seen < ?)`: limite,
	} {
		if _, err := DB.Exec(q, arg); err != nil {
			return 0, err
		}
	}
	var total int64
	for _, q := range []string{`DELETE FROM events WHERE timestamp < ?`, `DELETE FROM correlations WHERE last_seen < ?`} {
		r, err := DB.Exec(q, limite)
		if err != nil {
			return total, err
		}
		n, err := r.RowsAffected()
		if err != nil {
			return total, err
		}
		total += n
	}
	return total, nil
}

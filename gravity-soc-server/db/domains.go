package db

import (
	"encoding/json"
	"slices"
	"time"
)

// Domain es un dominio que el usuario ha permitido o ha puesto en vigilancia
type Domain struct {
	Name      string `json:"domain"`
	Kind      string `json:"kind"` // "permitido" o "vigilado"
	Note      string `json:"note"`
	User      string `json:"user"`
	CreatedAt string `json:"created_at"`
}

// SetDomain guarda o cambia un dominio propio
func SetDomain(d Domain) error {
	_, err := DB.Exec(`INSERT INTO domains (domain, kind, note, user, created_at) VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(domain) DO UPDATE SET kind = excluded.kind, note = excluded.note, user = excluded.user, created_at = excluded.created_at`,
		d.Name, d.Kind, d.Note, d.User, fecha(time.Now()))
	return err
}

// DeleteDomain quita un dominio propio
func DeleteDomain(nombre string) error {
	r, err := DB.Exec(`DELETE FROM domains WHERE domain = ?`, nombre)
	if err != nil {
		return err
	}
	if n, err := r.RowsAffected(); err != nil || n > 0 {
		return err
	}
	return ErrNotFound
}

// ListDomains devuelve los dominios propios
func ListDomains() ([]Domain, error) {
	rows, err := DB.Query(`SELECT domain, kind, note, user, created_at FROM domains ORDER BY domain`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	l := []Domain{}
	for rows.Next() {
		var d Domain
		if err := rows.Scan(&d.Name, &d.Kind, &d.Note, &d.User, &d.CreatedAt); err != nil {
			return nil, err
		}
		l = append(l, d)
	}
	return l, rows.Err()
}

// DismissAllowed marca como falso positivo las alertas abiertas de un dominio
// que se acaba de permitir, y de sus subdominios
func DismissAllowed(dominio, usuario string) (int, error) {
	l, err := consultaAlertas(`WHERE `+abiertas+` AND (domain = ? OR substr(domain, -length(?) - 1) = '.' || ?)`, dominio, dominio, dominio)
	if err != nil {
		return 0, err
	}
	for _, a := range l {
		if err := SetAlert(a.ID, "falso_positivo", "Dominio permitido: "+dominio, usuario); err != nil {
			return 0, err
		}
	}
	return len(l), nil
}

// SeenDomains devuelve todos los dominios que hay en los eventos guardados
func SeenDomains() ([]string, error) {
	return columna(`SELECT DISTINCT domain FROM events WHERE domain <> ''`)
}

// Sighting resume las veces que un programa de un equipo consulto un dominio
type Sighting struct {
	CorrelationRecord
	Last time.Time
	Hits int
}

// Sightings busca quien consulto un dominio desde una fecha
func Sightings(dominio string, desde time.Time) ([]Sighting, error) {
	rows, err := DB.Query(`SELECT COALESCE(agent_id, ''), source_host, COALESCE(source_ip, ''), COALESCE(process_name, ''), COALESCE(MAX(process_guid), ''),
			MIN(substr(timestamp, 1, 20)), MAX(MAX(substr(timestamp, 1, 20), last_seen)), SUM(hits)
		FROM events WHERE domain = ? AND domain <> '' AND timestamp >= ? AND event_type IN ('network_dns', 'network_connection')
		GROUP BY 1, 2, 3, 4`, dominio, fecha(desde))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var l []Sighting
	for rows.Next() {
		s := Sighting{CorrelationRecord: CorrelationRecord{Domain: dominio}}
		var primera, ultima string
		if err := rows.Scan(&s.AgentID, &s.EndpointHost, &s.EndpointIP, &s.ProcessName, &s.ProcessGUID, &primera, &ultima, &s.Hits); err != nil {
			return nil, err
		}
		if s.Timestamp, err = time.Parse(formatoFecha, primera); err != nil {
			return nil, err
		}
		if s.Last, err = time.Parse(formatoFecha, ultima); err != nil {
			return nil, err
		}
		l = append(l, s)
	}
	return l, rows.Err()
}

// SavePast guarda una amenaza encontrada al revisar eventos anteriores. No
// hace nada si ya hubo una alerta de lo mismo, este abierta o no.
func SavePast(s Sighting, ventana time.Duration) (bool, error) {
	r, err := DB.Exec(`INSERT INTO correlations
			(timestamp, last_seen, hits, domain, endpoint_host, endpoint_ip, process_name, process_guid, agent_id, sources, past)
		SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1 WHERE NOT EXISTS (SELECT 1 FROM correlations
			WHERE domain = ? AND agent_id = ? AND endpoint_host = ? AND endpoint_ip = ? AND process_name = ? AND last_seen >= ?)`,
		fecha(s.Timestamp), fecha(s.Last), s.Hits, s.Domain, s.EndpointHost, s.EndpointIP, s.ProcessName, s.ProcessGUID, s.AgentID, textoFuentes(s.Sources),
		s.Domain, s.AgentID, s.EndpointHost, s.EndpointIP, s.ProcessName, fecha(s.Last.Add(-ventana)))
	if err != nil {
		return false, err
	}
	n, err := r.RowsAffected()
	return n > 0, err
}

func textoFuentes(l []string) string {
	if len(l) == 0 {
		return "[]"
	}
	b, _ := json.Marshal(l)
	return string(b)
}

func leeFuentes(s string) []string {
	l := []string{}
	_ = json.Unmarshal([]byte(s), &l) // si no se entiende, como si no hubiera
	return l
}

func unir(a, b []string) []string {
	for _, x := range b {
		if !slices.Contains(a, x) {
			a = append(a, x)
		}
	}
	return a
}

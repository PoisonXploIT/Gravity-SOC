package db

import (
	"cmp"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// SlotSeconds es el tramo en que se resume la actividad: 10 minutos
const SlotSeconds = 600

// AlertStatus son los estados por los que pasa una alerta
var AlertStatus = map[string]bool{"nueva": true, "en_curso": true, "cerrada": true, "falso_positivo": true}

const abiertas = `status IN ('nueva', 'en_curso')`

// Alert es una amenaza confirmada, con su estado
type Alert struct {
	CorrelationMatch
	ProcessGUID string   `json:"process_guid"`
	Status      string   `json:"status"`
	Sources     []string `json:"sources"` // listas o sensores que la marcan
	Past        bool     `json:"past"`    // encontrada al revisar eventos anteriores
	Kind        string   `json:"kind"`    // "dominio" o "programa"
	Severity    string   `json:"severity"`
	Signature   string   `json:"-"`
	Detail      string   `json:"-"` // el caso, en JSON
}

// Note es un cambio de estado o un comentario de una alerta
type Note struct {
	Timestamp string `json:"timestamp"`
	User      string `json:"user"`
	Status    string `json:"status"`
	Note      string `json:"note"`
}

// ErrNotFound indica que lo pedido no existe
var ErrNotFound = errors.New("no existe")

// contiene prepara un texto para LIKE, sin que % y _ hagan de comodin
func contiene(s string) string {
	return "%" + strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s) + "%"
}

func filtroTexto(q string, columnas ...string) (string, []any) {
	var partes []string
	var args []any
	for _, c := range columnas {
		partes = append(partes, c+` LIKE ? ESCAPE '\'`)
		args = append(args, contiene(q))
	}
	return "(" + strings.Join(partes, " OR ") + ")", args
}

func consultaAlertas(condicion string, args ...any) ([]Alert, error) {
	rows, err := DB.Query(`SELECT id, COALESCE(timestamp, ''), last_seen, hits, COALESCE(domain, ''), COALESCE(endpoint_host, ''),
			COALESCE(endpoint_ip, ''), COALESCE(process_name, ''), COALESCE(process_guid, ''), COALESCE(agent_id, ''), status, sources, past,
			kind, title, severity, signature, detail
		FROM correlations `+condicion, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	l := []Alert{}
	for rows.Next() {
		var a Alert
		var fuentes string
		if err := rows.Scan(&a.ID, &a.Timestamp, &a.LastSeen, &a.Hits, &a.Domain, &a.Host, &a.IP, &a.Process, &a.ProcessGUID,
			&a.AgentID, &a.Status, &fuentes, &a.Past, &a.Kind, &a.Title, &a.Severity, &a.Signature, &a.Detail); err != nil {
			return nil, err
		}
		a.Sources = leeFuentes(fuentes)
		a.EventType = "consolidated_alert"
		l = append(l, a)
	}
	return l, rows.Err()
}

// ListAlerts devuelve una pagina de alertas y cuantas hay en total. estado
// puede ser uno de AlertStatus, "abiertas" o "" para todas.
func ListAlerts(estado, q string, limite, desde int) ([]Alert, int, error) {
	cond, args := "1", []any{}
	if estado == "abiertas" {
		cond = abiertas
	} else if estado != "" {
		cond, args = "status = ?", append(args, estado)
	}
	if q != "" {
		f, a := filtroTexto(q, "domain", "title", "endpoint_host", "endpoint_ip", "process_name", "agent_id")
		cond, args = cond+" AND "+f, append(args, a...)
	}
	var total int
	if err := DB.QueryRow(`SELECT COUNT(*) FROM correlations WHERE `+cond, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	l, err := consultaAlertas(`WHERE `+cond+` ORDER BY last_seen DESC, id DESC LIMIT ? OFFSET ?`, append(args, limite, desde)...)
	return l, total, err
}

// GetAlert devuelve una alerta, sus notas y los eventos que la explican: los
// del mismo dominio alrededor de ella y los del mismo proceso.
func GetAlert(id int64) (a Alert, notas []Note, eventos []RecentEvent, err error) {
	l, err := consultaAlertas(`WHERE id = ?`, id)
	if err != nil {
		return a, nil, nil, err
	}
	if len(l) == 0 {
		return a, nil, nil, ErrNotFound
	}
	a = l[0]

	notas = []Note{}
	rows, err := DB.Query(`SELECT timestamp, user, status, note FROM alert_notes WHERE alert_id = ? ORDER BY id`, id)
	if err != nil {
		return a, nil, nil, err
	}
	for rows.Next() {
		var n Note
		if err := rows.Scan(&n.Timestamp, &n.User, &n.Status, &n.Note); err != nil {
			rows.Close()
			return a, nil, nil, err
		}
		notas = append(notas, n)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return a, nil, nil, err
	}

	args, err := a.argumentos()
	if err != nil {
		return a, nil, nil, err
	}
	if eventos, err = consultaEventos(`WHERE id IN (`+pruebas+`)`, args...); err != nil {
		return a, nil, nil, err
	}
	err = a.separa(eventos)
	return a, notas, eventos, err
}

// separa saca de las lineas agrupadas lo que hizo el proceso de la alerta: es
// identico al resto, pero con su hora y su numero de proceso.
func (a Alert) separa(eventos []RecentEvent) error {
	p := resume(a.AgentID, a.ProcessGUID)
	rows, err := DB.Query(`SELECT event_id, process_id, seen FROM process_refs WHERE process = ? ORDER BY event_id LIMIT 100`, p[:])
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id, pid int
		var visto int64
		if err := rows.Scan(&id, &pid, &visto); err != nil {
			return err
		}
		for i := range eventos {
			if e := &eventos[i]; e.ID == id {
				e.ProcessGUID, e.ProcessID, e.Timestamp, e.Hits, e.LastSeen = a.ProcessGUID, pid, fecha(time.Unix(visto, 0)), 1, ""
			}
		}
	}
	slices.SortStableFunc(eventos, func(x, y RecentEvent) int {
		return cmp.Or(cmp.Compare(x.Timestamp, y.Timestamp), cmp.Compare(x.ID, y.ID))
	})
	return rows.Err()
}

// SetAlert cambia el estado de una alerta y guarda la nota de quien lo hizo
func SetAlert(id int64, estado, nota, usuario string) error {
	if !AlertStatus[estado] {
		return fmt.Errorf("estado no valido: %q", estado)
	}
	tx, err := DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	r, err := tx.Exec(`UPDATE correlations SET status = ? WHERE id = ?`, estado, id)
	if err != nil {
		return err
	}
	if n, err := r.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrNotFound
	}
	if _, err := tx.Exec(`INSERT INTO alert_notes (alert_id, timestamp, user, status, note) VALUES (?, ?, ?, ?, ?)`,
		id, fecha(time.Now()), usuario, estado, nota); err != nil {
		return err
	}
	return tx.Commit()
}

// EventFilter son los filtros de la pantalla de eventos
type EventFilter struct {
	Text, Agent, Type, Severity string
	From, To                    time.Time
	Before                      int64 // solo eventos con id menor, para paginar
	Limit                       int
}

// SearchEvents busca eventos, el mas reciente primero
func SearchEvents(f EventFilter) ([]RecentEvent, error) {
	cond, args := []string{"1"}, []any{}
	suma := func(c string, a ...any) { cond, args = append(cond, c), append(args, a...) }
	for columna, v := range map[string]string{"agent_id": f.Agent, "event_type": f.Type, "severity": f.Severity} {
		if v != "" {
			suma(columna+" = ?", v)
		}
	}
	if f.Text != "" {
		c, a := filtroTexto(f.Text, "domain", "process_name", "command_line", "source_host", "source_ip", "destination_ip", "hash_sha256", "raw_message")
		suma(c, a...)
	}
	if !f.From.IsZero() {
		// Una linea agrupada empieza hasta 10 minutos antes de su ultima vez
		suma("timestamp >= ? AND MAX(timestamp, last_seen) >= ?", fecha(f.From.Add(-SlotSeconds*time.Second)), fecha(f.From))
	}
	if !f.To.IsZero() {
		suma("timestamp <= ?", fecha(f.To))
	}
	if f.Before > 0 {
		suma("id < ?", f.Before)
	}
	return consultaEventos(`WHERE `+strings.Join(cond, " AND ")+` ORDER BY id DESC LIMIT ?`, append(args, f.Limit)...)
}

// EventTypes devuelve los tipos de evento que hay guardados
func EventTypes() ([]string, error) {
	return columna(`SELECT DISTINCT event_type FROM events WHERE event_type <> '' ORDER BY 1`)
}

func columna(q string, args ...any) ([]string, error) {
	rows, err := DB.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	l := []string{}
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		l = append(l, s)
	}
	return l, rows.Err()
}

// Count es un nombre con su recuento
type Count struct {
	Name  string `json:"name"`
	Total int    `json:"total"`
}

// Overview son los datos de la pantalla de resumen
type Overview struct {
	New        int                      `json:"new"`
	InProgress int                      `json:"in_progress"`
	Since      int64                    `json:"since"`       // primer tramo de las series
	SignalFrom int64                    `json:"signal_from"` // desde cuando se apunta la senal
	Events     map[string]map[int64]int `json:"events"`
	Signal     map[string][]int64       `json:"signal"`
	Alerts     []Alert                  `json:"alerts"` // las de las ultimas 24 h
	Domains    []Count                  `json:"domains"`
	Hosts      []Count                  `json:"hosts"`
}

// GetOverview resume las ultimas 24 horas y los 7 dias anteriores
func GetOverview(ahora time.Time) (Overview, error) {
	tramo := ahora.Unix()/SlotSeconds - 143
	o := Overview{Since: tramo, Events: map[string]map[int64]int{}, Signal: map[string][]int64{}}
	inicio := fecha(time.Unix(tramo*SlotSeconds, 0))

	err := DB.QueryRow(`SELECT COALESCE(SUM(status = 'nueva'), 0), COALESCE(SUM(status = 'en_curso'), 0) FROM correlations WHERE `+abiertas).
		Scan(&o.New, &o.InProgress)
	if err != nil {
		return o, err
	}
	err = recorrer(`SELECT agent_id, slot, total FROM activity_slots WHERE slot >= ?`,
		func(agente string, t int64, n int) {
			if o.Events[agente] == nil {
				o.Events[agente] = map[int64]int{}
			}
			o.Events[agente][t] = n
		}, tramo)
	if err != nil {
		return o, err
	}
	err = recorrer(`SELECT agent_id, slot, 0 FROM agent_signal WHERE slot >= ? ORDER BY slot`,
		func(agente string, t int64, _ int) { o.Signal[agente] = append(o.Signal[agente], t) }, tramo)
	if err != nil {
		return o, err
	}
	if err := DB.QueryRow(`SELECT COALESCE(MIN(slot), 0) FROM agent_signal`).Scan(&o.SignalFrom); err != nil {
		return o, err
	}
	if o.Alerts, err = consultaAlertas(`WHERE last_seen >= ? ORDER BY last_seen DESC LIMIT 200`, inicio); err != nil {
		return o, err
	}
	semana := fecha(ahora.AddDate(0, 0, -7))
	for columna, destino := range map[string]*[]Count{"domain": &o.Domains, "endpoint_host": &o.Hosts} {
		*destino = []Count{}
		err := recorrer(`SELECT `+columna+`, SUM(hits), 0 FROM correlations WHERE last_seen >= ? AND `+columna+` <> '' AND status <> 'falso_positivo'
			GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 5`,
			func(n string, total int64, _ int) { *destino = append(*destino, Count{n, int(total)}) }, semana)
		if err != nil {
			return o, err
		}
	}
	return o, nil
}

func recorrer(q string, f func(string, int64, int), args ...any) error {
	rows, err := DB.Query(q, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var s string
		var a sql.NullInt64
		var b int
		if err := rows.Scan(&s, &a, &b); err != nil {
			return err
		}
		f(s, a.Int64, b)
	}
	return rows.Err()
}

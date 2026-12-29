package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"time"
)

// ProgramAlert es una alerta por lo que ha hecho un programa
type ProgramAlert struct {
	ID          int64 // la que ya existe, o 0
	First, Last time.Time
	Title       string
	Severity    string
	AgentID     string
	Host        string
	Process     string
	ProcessGUID string
	Signature   string
	Detail      string
}

// SaveProgramAlert guarda una alerta o actualiza la que ya existe. Si la misma
// tarea ya dio una hace menos que ventana, suma una vez mas a esa. Devuelve su
// numero y si es nueva.
func SaveProgramAlert(a ProgramAlert, ventana time.Duration) (int64, bool, error) {
	tx, err := DB.Begin()
	if err != nil {
		return 0, false, err
	}
	defer tx.Rollback()
	if a.ID != 0 {
		// Ha empeorado: lo que se dio por visto hay que volver a mirarlo
		r, err := tx.Exec(`UPDATE correlations SET title = ?, severity = ?, detail = ?, last_seen = MAX(last_seen, ?),
			status = CASE WHEN status IN ('cerrada', 'falso_positivo') THEN 'nueva' ELSE status END WHERE id = ?`, a.Title, a.Severity, a.Detail, fecha(a.Last), a.ID)
		if err != nil {
			return 0, false, err
		}
		if n, err := r.RowsAffected(); err != nil || n > 0 {
			return a.ID, false, errors.Join(err, tx.Commit())
		}
	}
	var id int64
	err = tx.QueryRow(`SELECT id FROM correlations WHERE signature = ? AND signature <> '' AND title = ? AND agent_id = ? AND last_seen >= ? AND timestamp <= ?
		AND status <> 'cerrada' ORDER BY id DESC LIMIT 1`, a.Signature, a.Title, a.AgentID, fecha(a.First.Add(-ventana)), fecha(a.First.Add(ventana))).Scan(&id)
	switch {
	case err == nil:
		if _, err := tx.Exec(`UPDATE correlations SET hits = hits + 1, last_seen = MAX(last_seen, ?), timestamp = MIN(timestamp, ?) WHERE id = ?`, fecha(a.Last), fecha(a.First), id); err != nil {
			return 0, false, err
		}
		return id, false, tx.Commit()
	case !errors.Is(err, sql.ErrNoRows):
		return 0, false, err
	}
	r, err := tx.Exec(`INSERT INTO correlations (timestamp, last_seen, hits, domain, endpoint_host, endpoint_ip, process_name, process_guid, agent_id,
			sources, kind, title, severity, signature, detail) VALUES (?, ?, 1, '', ?, '', ?, ?, ?, '[]', 'programa', ?, ?, ?, ?)`,
		fecha(a.First), fecha(a.Last), a.Host, a.Process, a.ProcessGUID, a.AgentID, a.Title, a.Severity, a.Signature, a.Detail)
	if err != nil {
		return 0, false, err
	}
	if id, err = r.LastInsertId(); err != nil {
		return 0, false, err
	}
	return id, true, tx.Commit()
}

// Exception es algo que el usuario ha dado por normal
type Exception struct {
	ID        int64    `json:"id"`
	Signature string   `json:"-"`
	Rules     []string `json:"rules"`
	Program   string   `json:"program"`
	Title     string   `json:"title"`
	Note      string   `json:"note"`
	User      string   `json:"user"`
	CreatedAt string   `json:"created_at"`
}

// RulesOf son las reglas que explican una alerta
func RulesOf(a Alert) (l []string) {
	var d struct{ Indicios []struct{ Regla string } }
	if json.Unmarshal([]byte(a.Detail), &d) == nil {
		for _, i := range d.Indicios {
			l = append(l, i.Regla)
		}
	}
	return l
}

// AddException da por normal lo que explica una alerta, y marca como falso
// positivo las abiertas que son lo mismo. Las que tienen algun indicio mas se
// quedan como estan.
func AddException(x Exception) (int, error) {
	if _, err := DB.Exec(`INSERT INTO exceptions (signature, rules, program, title, note, user, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		x.Signature, textoFuentes(x.Rules), x.Program, x.Title, x.Note, x.User, fecha(time.Now())); err != nil {
		return 0, err
	}
	l, err := consultaAlertas(`WHERE `+abiertas+` AND signature = ?`, x.Signature)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, a := range l {
		if slices.ContainsFunc(RulesOf(a), func(r string) bool { return !slices.Contains(x.Rules, r) }) {
			continue
		}
		if err := SetAlert(a.ID, "falso_positivo", "Dado por normal", x.User); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

// DeleteException quita una excepcion
func DeleteException(id int64) error {
	r, err := DB.Exec(`DELETE FROM exceptions WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, err := r.RowsAffected(); err != nil || n > 0 {
		return err
	}
	return ErrNotFound
}

// ListExceptions devuelve las excepciones, la ultima primero
func ListExceptions() ([]Exception, error) {
	rows, err := DB.Query(`SELECT id, signature, rules, program, title, note, user, created_at FROM exceptions ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	l := []Exception{}
	for rows.Next() {
		var x Exception
		var reglas string
		if err := rows.Scan(&x.ID, &x.Signature, &reglas, &x.Program, &x.Title, &x.Note, &x.User, &x.CreatedAt); err != nil {
			return nil, err
		}
		x.Rules = leeFuentes(reglas)
		l = append(l, x)
	}
	return l, rows.Err()
}

// KnownPrograms devuelve los programas que se han visto en cada equipo, solo de
// los que llevan al menos tres dias: antes todo es nuevo
func KnownPrograms() (map[string][]string, error) {
	m := map[string][]string{}
	err := recorrer(`SELECT agent_id || char(10) || process_name, 0, 0 FROM activity WHERE event_type = 'process_creation' AND agent_id IN
		(SELECT agent_id FROM activity GROUP BY agent_id HAVING COUNT(DISTINCT day) >= 3) GROUP BY 1`, func(s string, _ int64, _ int) {
		for i := range s {
			if s[i] == '\n' {
				m[s[:i]] = append(m[s[:i]], s[i+1:])
				return
			}
		}
	})
	return m, err
}

// EachEvent recorre los eventos guardados, del mas antiguo al mas reciente
func EachEvent(f func(RecentEvent)) error {
	desde := 0
	for {
		l, err := consultaEventos(`WHERE id > ? ORDER BY id LIMIT 2000`, desde)
		if err != nil || len(l) == 0 {
			return err
		}
		for _, e := range l {
			f(e)
		}
		desde = l[len(l)-1].ID
	}
}

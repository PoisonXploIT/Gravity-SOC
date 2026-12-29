package db

import (
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"sync"
	"time"

	"gravity-soc-server/models"
)

/* ---------- guardar sin repetir ---------- */

type huella [16]byte

func resume(partes ...any) huella {
	b, _ := json.Marshal(partes) // solo textos y numeros: no puede fallar
	s := sha256.Sum256(b)
	return huella(s[:16])
}

type linea struct {
	id      int64
	proceso huella
}

// grupos recuerda en que linea se guardo cada evento reciente, para que los
// identicos sumen una vez en lugar de ocupar otra. Si el servidor se reinicia
// se empieza de cero: solo se pierde algo de ahorro.
type grupos struct {
	mu               sync.Mutex
	tramo            int64
	actual, anterior map[huella]linea
}

const maxGrupos = 20000

var recientes grupos

func (g *grupos) vaciar() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.actual, g.anterior, g.tramo = map[huella]linea{}, nil, 0
}

func (g *grupos) busca(k huella) (linea, bool) {
	if t := time.Now().Unix() / SlotSeconds; t != g.tramo || len(g.actual) >= maxGrupos {
		g.anterior, g.actual, g.tramo = g.actual, map[huella]linea{}, t
	}
	l, hay := g.actual[k]
	if !hay {
		l, hay = g.anterior[k]
	}
	return l, hay
}

func grave(gravedad string) bool { return gravedad == "high" || gravedad == "critical" }

// InsertEvent guarda un evento. Los identicos dentro del mismo tramo de 10
// minutos van a la misma linea, que cuenta las veces y la ultima hora. De
// cada uno se conserva ademas que proceso fue, para poder explicar una alerta.
// Los graves se guardan siempre uno a uno.
func InsertEvent(e models.Event) error {
	recientes.mu.Lock()
	defer recientes.mu.Unlock()

	sysmonID := 0
	if e.Payload.SysmonEventID != nil {
		sysmonID = *e.Payload.SysmonEventID
	}
	cuando, tramo := fecha(e.Timestamp), e.Timestamp.Unix()/SlotSeconds
	proceso := resume(e.AgentID, e.Process.ProcessGuid)

	tx, err := DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	agrupar := politica.Agrupar && !grave(e.Severity)
	var k huella
	var l linea
	hay := false
	if agrupar {
		k = resume(tramo, e.AgentID, e.OS, e.EventType, e.Severity, e.Source.IP, e.Source.Hostname, e.Source.User, e.Destination.IP,
			e.Destination.Port, e.Destination.Domain, e.Process.Name, e.Process.CommandLine, e.Process.HashSHA256, e.Process.ParentImage,
			e.Payload.DNSQueryType, sysmonID, e.RawMessage)
		if l, hay = recientes.busca(k); hay {
			r, err := tx.Exec(`UPDATE events SET hits = hits + 1, last_seen = MAX(last_seen, timestamp, ?), timestamp = MIN(timestamp, ?) WHERE id = ?`, cuando, cuando, l.id)
			if err != nil {
				return err
			}
			n, err := r.RowsAffected()
			if err != nil {
				return err
			}
			hay = n > 0 // puede haberse borrado ya
		}
	}
	if hay {
		if e.Process.ProcessGuid != "" && proceso != l.proceso {
			if _, err := tx.Exec(`INSERT OR IGNORE INTO process_refs (process, event_id, process_id, seen) VALUES (?, ?, ?, ?)`,
				proceso[:], l.id, e.Process.ID, e.Timestamp.Unix()); err != nil {
				return err
			}
		}
	} else {
		r, err := tx.Exec(`INSERT INTO events (timestamp, agent_id, os, event_type, severity, source_ip, source_host, source_user,
				destination_ip, destination_port, domain, process_name, process_guid, process_id, command_line, hash_sha256,
				parent_image, dns_query_type, sysmon_event_id, raw_message)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			cuando, e.AgentID, e.OS, e.EventType, e.Severity, e.Source.IP, e.Source.Hostname, e.Source.User,
			e.Destination.IP, e.Destination.Port, e.Destination.Domain, e.Process.Name, e.Process.ProcessGuid, e.Process.ID,
			e.Process.CommandLine, e.Process.HashSHA256, e.Process.ParentImage, e.Payload.DNSQueryType, sysmonID, e.RawMessage)
		if err != nil {
			return err
		}
		if l.id, err = r.LastInsertId(); err != nil {
			return err
		}
		l.proceso = proceso
	}

	// Los recuentos no dependen del detalle: siguen ahi cuando este se borra
	if _, err := tx.Exec(`INSERT INTO activity (day, agent_id, event_type, process_name, total, severe) VALUES (?, ?, ?, ?, 1, ?)
		ON CONFLICT DO UPDATE SET total = total + 1, severe = severe + excluded.severe`,
		dia(e.Timestamp), e.AgentID, e.EventType, e.Process.Name, grave(e.Severity)); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO activity_slots (agent_id, slot, total) VALUES (?, ?, 1) ON CONFLICT DO UPDATE SET total = total + 1`,
		e.AgentID, tramo); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if agrupar && !hay {
		recientes.actual[k] = l
	}
	return nil
}

/* ---------- borrar ---------- */

// ligero es lo que ocupa poco y hace falta mas tiempo: el repaso de las listas
// mira los dominios de los ultimos 7 dias, y lo raro conviene poder revisarlo
const ligero = `(event_type IN ('network_dns', 'network_connection', 'dns_alert', 'create_remote_thread', 'driver_load', 'process_tampering', 'wmi_persistence')
	OR severity IN ('high', 'critical'))`

const porTanda = 2000 // se borra poco a poco para no parar la entrada de eventos

// pruebas son los eventos que explican una alerta: los del mismo dominio
// alrededor de ella y los del mismo proceso
const pruebas = `SELECT id FROM (SELECT id FROM events WHERE domain = ? AND domain <> '' AND timestamp BETWEEN ? AND ? ORDER BY id LIMIT 100)
	UNION SELECT id FROM (SELECT id FROM events WHERE process_guid = ? AND process_guid <> '' AND agent_id = ? ORDER BY id LIMIT 100)
	UNION SELECT event_id FROM (SELECT event_id FROM process_refs WHERE process = ? ORDER BY event_id LIMIT 100)`

func (a Alert) argumentos() ([]any, error) {
	desde, err := time.Parse(formatoFecha, a.Timestamp)
	if err != nil {
		return nil, err
	}
	hasta, err := time.Parse(formatoFecha, a.LastSeen)
	if err != nil {
		return nil, err
	}
	p := resume(a.AgentID, a.ProcessGUID)
	return []any{a.Domain, fecha(desde.Add(-10 * time.Minute)), fecha(hasta.Add(10 * time.Minute)), a.ProcessGUID, a.AgentID, p[:]}, nil
}

// protege aparta las pruebas de las alertas para que no se borren con el resto
func protege() error {
	l, err := consultaAlertas(`WHERE last_seen >= ? AND status <> 'falso_positivo'`, fecha(haceDias(max(politica.Detalle, politica.Red)+1)))
	if err != nil {
		return err
	}
	for _, a := range l {
		args, err := a.argumentos()
		if err != nil {
			continue // una fecha rara no debe parar la limpieza
		}
		if _, err := DB.Exec(`UPDATE events SET keep = 1 WHERE keep = 0 AND id IN (`+pruebas+`)`, args...); err != nil {
			return err
		}
	}
	return nil
}

func borraEventos(condicion string, args ...any) (int64, error) {
	var total int64
	for {
		n, err := borraTanda(condicion, args...)
		total += n
		if err != nil || n < porTanda {
			return total, err
		}
	}
}

func borraTanda(condicion string, args ...any) (int64, error) {
	r, err := DB.Exec(`DELETE FROM events WHERE id IN (SELECT id FROM events WHERE `+condicion+` ORDER BY timestamp LIMIT ?)`, append(args, porTanda)...)
	if err != nil {
		return 0, err
	}
	return r.RowsAffected()
}

// Purgar borra lo que ya ha cumplido su plazo y devuelve el sitio al disco.
// Dice cuantas lineas de eventos ha quitado.
func Purgar() (int64, error) {
	if err := protege(); err != nil {
		return 0, err
	}
	alertas := haceDias(politica.Alertas)
	var total int64
	for _, x := range []struct {
		condicion string
		corte     time.Time
	}{
		{`timestamp < ? AND keep = 0 AND NOT ` + ligero, haceDias(politica.Detalle)},
		{`timestamp < ? AND keep = 0`, haceDias(politica.Red)},
		{`timestamp < ?`, alertas},
	} {
		n, err := borraEventos(x.condicion, fecha(x.corte))
		total += n
		if err != nil {
			return total, err
		}
	}
	for _, x := range []struct {
		q   string
		arg any
	}{
		{`DELETE FROM alert_notes WHERE alert_id IN (SELECT id FROM correlations WHERE last_seen < ?)`, fecha(alertas)},
		{`DELETE FROM correlations WHERE last_seen < ?`, fecha(alertas)},
		{`DELETE FROM activity WHERE day < ?`, dia(alertas)},
		{`DELETE FROM agent_signal WHERE slot < ?`, alertas.Unix() / SlotSeconds},
		{`DELETE FROM activity_slots WHERE slot < ?`, haceDias(7).Unix() / SlotSeconds},
		{`DELETE FROM sessions WHERE expires_at < ?`, fecha(time.Now())},
	} {
		if _, err := DB.Exec(x.q, x.arg); err != nil {
			return total, err
		}
	}
	return total, compactar()
}

var recorte struct {
	sync.Mutex
	ultimo time.Time
	lleno  bool // ni borrando el detalle se baja del tope
}

// Recortar mantiene la base de datos por debajo del tope: quita primero el
// detalle mas antiguo y despues la red. Las alertas y sus pruebas, nunca.
func Recortar() (int64, error) {
	if politica.TopeMB == 0 {
		return 0, nil
	}
	tope := int64(politica.TopeMB) << 20
	usado, err := ocupado()
	if err != nil || usado < tope*9/10 {
		if err == nil {
			recorte.Lock()
			recorte.lleno = false
			recorte.Unlock()
		}
		return 0, err
	}
	if err := protege(); err != nil {
		return 0, err
	}
	var total int64
	for _, condicion := range []string{`keep = 0 AND NOT ` + ligero, `keep = 0`} {
		for usado >= tope*8/10 {
			n, err := borraTanda(condicion)
			total += n
			if err != nil {
				return total, err
			}
			if n == 0 {
				break
			}
			if err := borraReferencias(); err != nil {
				return total, err
			}
			if usado, err = ocupado(); err != nil {
				return total, err
			}
		}
	}
	lleno := usado >= tope*9/10
	recorte.Lock()
	recorte.ultimo, recorte.lleno = time.Now(), lleno
	recorte.Unlock()
	if lleno {
		log.Printf("[ESPACIO] AVISO: solo quedan alertas y sus pruebas, y ocupan %d MB de %d. Sube GRAVITY_DB_MAX_MB", usado>>20, politica.TopeMB)
	}
	return total, compactar()
}

func borraReferencias() error {
	_, err := DB.Exec(`DELETE FROM process_refs WHERE event_id NOT IN (SELECT id FROM events)`)
	return err
}

func pragma(nombre string) (n int64, err error) {
	err = DB.QueryRow(`PRAGMA ` + nombre).Scan(&n)
	return n, err
}

// ocupado son los bytes con datos, sin contar el sitio ya libre dentro del fichero
func ocupado() (int64, error) {
	var v [3]int64
	for i, n := range []string{"page_count", "freelist_count", "page_size"} {
		var err error
		if v[i], err = pragma(n); err != nil {
			return 0, err
		}
	}
	return (v[0] - v[1]) * v[2], nil
}

// compactar devuelve al disco el sitio que ha quedado libre. SQLite, por si
// solo, lo guarda para reutilizarlo y el fichero no encoge nunca.
func compactar() error {
	if err := borraReferencias(); err != nil {
		return err
	}
	if modo, err := pragma("auto_vacuum"); err != nil {
		return err
	} else if modo != 2 { // base de datos nueva o de una version anterior: una sola vez
		if _, err := DB.Exec(`PRAGMA auto_vacuum = 2`); err != nil {
			return err
		}
		if _, err := DB.Exec(`VACUUM`); err != nil {
			return fmt.Errorf("no se puede compactar la base de datos, hace falta tanto sitio libre como ocupa: %w", err)
		}
	}
	for _, q := range []string{`PRAGMA incremental_vacuum`, `PRAGMA wal_checkpoint(TRUNCATE)`} {
		if err := agota(q); err != nil {
			return err
		}
	}
	return nil
}

// agota ejecuta una orden que trabaja paso a paso hasta el final
func agota(q string) error {
	rows, err := DB.Query(q)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
	}
	return rows.Err()
}

/* ---------- lo que se ve en la interfaz ---------- */

// Almacen es cuanto se guarda y cuanto ocupa
type Almacen struct {
	Modo         string `json:"modo"`
	Bytes        int64  `json:"bytes"`
	TopeMB       int    `json:"tope_mb"`
	Detalle      int    `json:"dias_detalle"`
	Red          int    `json:"dias_red"`
	Alertas      int    `json:"dias_alertas"`
	DetalleDesde string `json:"detalle_desde"` // evento con detalle mas antiguo
	Recortado    bool   `json:"recortado"`     // el tope ha borrado detalle en las ultimas 24 h
	Lleno        bool   `json:"lleno"`
}

// GetAlmacen mide la base de datos
func GetAlmacen() (Almacen, error) {
	a := Almacen{Modo: politica.Modo, TopeMB: politica.TopeMB, Detalle: politica.Detalle, Red: politica.Red, Alertas: politica.Alertas}
	for _, sufijo := range []string{"", "-wal"} {
		if f, err := os.Stat(rutaFichero + sufijo); err == nil {
			a.Bytes += f.Size()
		}
	}
	recorte.Lock()
	a.Recortado, a.Lleno = time.Since(recorte.ultimo) < 24*time.Hour, recorte.lleno
	recorte.Unlock()
	err := DB.QueryRow(`SELECT timestamp FROM events WHERE keep = 0 AND NOT ` + ligero + ` ORDER BY timestamp LIMIT 1`).Scan(&a.DetalleDesde)
	if err == sql.ErrNoRows {
		err = nil
	}
	return a, err
}

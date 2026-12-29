package db

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"gravity-soc-server/models"
)

// con abre una base de datos nueva y aplica una politica solo en esta prueba
func con(t *testing.T, p Politica) {
	t.Helper()
	antes := politica
	Usar(p)
	t.Cleanup(func() { Usar(antes) })
	abre(t)
}

func programa(cuando time.Time, n int) models.Event {
	return models.Event{Timestamp: cuando, AgentID: "pc", OS: "windows", EventType: "process_creation", Severity: "info",
		Process: models.Process{ID: 1000 + n, Name: `C:\a.exe`, CommandLine: "a.exe /x", HashSHA256: "abc", ProcessGuid: fmt.Sprintf("{%d}", n)}}
}

func consultaDNS(cuando time.Time, dominio string, n int) models.Event {
	return models.Event{Timestamp: cuando, AgentID: "pc", OS: "windows", EventType: "network_dns", Severity: "medium",
		Destination: models.Destination{Domain: dominio}, Process: models.Process{ID: 1000 + n, Name: `C:\a.exe`, ProcessGuid: fmt.Sprintf("{%d}", n)}}
}

func guarda(t *testing.T, l ...models.Event) {
	t.Helper()
	for _, e := range l {
		if err := InsertEvent(e); err != nil {
			t.Fatal(err)
		}
	}
}

func cuenta(t *testing.T, q string, args ...any) (n int) {
	t.Helper()
	if err := DB.QueryRow(q, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func amenaza(t *testing.T, cuando time.Time, dominio string, n int) {
	t.Helper()
	if _, err := SaveCorrelation(CorrelationRecord{Timestamp: cuando, Domain: dominio, AgentID: "pc", ProcessName: `C:\a.exe`, ProcessGUID: fmt.Sprintf("{%d}", n)}, time.Hour); err != nil {
		t.Fatal(err)
	}
}

// tramoLleno es un momento reciente con minutos de sobra en su tramo
func tramoLleno() time.Time {
	return time.Unix((time.Now().Unix()/SlotSeconds-3)*SlotSeconds, 0).UTC()
}

func TestPolitica(t *testing.T) {
	lee := func(v map[string]string) (Politica, error) {
		return LeerPolitica(func(k string) string { return v[k] })
	}
	for _, x := range []struct {
		v      map[string]string
		quiero Politica
	}{
		{nil, Politica{"personal", 1, 7, 90, 200, true}},
		{map[string]string{"GRAVITY_MODE": "empresa"}, Politica{"empresa", 365, 365, 1095, 0, false}},
		{map[string]string{"GRAVITY_RETENTION_DAYS": "30"}, Politica{"personal", 30, 30, 90, 200, true}},
		{map[string]string{"GRAVITY_RETENTION_DAYS": "3", "GRAVITY_ALERT_DAYS": "2", "GRAVITY_DB_MAX_MB": "0"}, Politica{"personal", 3, 7, 7, 0, true}},
		{map[string]string{"GRAVITY_MODE": "empresa", "GRAVITY_RETENTION_DAYS": "2000", "GRAVITY_DB_MAX_MB": "50000"}, Politica{"empresa", 2000, 2000, 2000, 50000, false}},
	} {
		if p, err := lee(x.v); err != nil || p != x.quiero {
			t.Errorf("%v: %+v, error %v", x.v, p, err)
		}
	}
	// Una errata no puede acabar borrando datos
	for _, v := range []map[string]string{{"GRAVITY_MODE": "Empresa "}, {"GRAVITY_RETENTION_DAYS": "0"}, {"GRAVITY_RETENTION_DAYS": "30d"},
		{"GRAVITY_ALERT_DAYS": "-1"}, {"GRAVITY_DB_MAX_MB": "5"}, {"GRAVITY_DB_MAX_MB": "mucho"}} {
		if p, err := lee(v); err == nil {
			t.Errorf("%v se acepta: %+v", v, p)
		}
	}
}

func TestLoIdenticoOcupaUnaLinea(t *testing.T) {
	con(t, modos["personal"])
	t0 := tramoLleno()
	for i := range 300 {
		guarda(t, programa(t0.Add(time.Duration(i)*time.Second), i))
	}
	l, err := GetRecentEvents(10)
	if err != nil || len(l) != 1 || l[0].Hits != 300 || l[0].Timestamp != fecha(t0) || l[0].LastSeen != fecha(t0.Add(299*time.Second)) {
		t.Fatalf("eventos %+v, error %v", l, err)
	}
	otro := programa(t0, 1)
	otro.Process.CommandLine = "a.exe /y"
	grave := programa(t0, 1)
	grave.Severity = "high"
	guarda(t, otro, grave, grave, programa(t0.Add(SlotSeconds*time.Second), 1))
	if n := cuenta(t, `SELECT COUNT(*) FROM events`); n != 5 {
		t.Errorf("%d lineas, se esperaban 5: distinta orden, dos graves y otro tramo van aparte", n)
	}
	if s, err := GetDailyStats(); err != nil || s.HostAlerts != 2 && dia(t0) == dia(time.Now()) {
		t.Errorf("recuentos %+v, error %v", s, err)
	}
	// Buscar desde la mitad del tramo encuentra la linea que empezo antes
	if l, err := SearchEvents(EventFilter{From: t0.Add(200 * time.Second), To: t0.Add(250 * time.Second), Limit: 10}); err != nil || len(l) != 1 {
		t.Errorf("busqueda por hora: %+v, error %v", l, err)
	}
}

func TestEnEmpresaCadaEventoVaAparte(t *testing.T) {
	con(t, modos["empresa"])
	t0 := tramoLleno()
	for i := range 20 {
		guarda(t, programa(t0, i))
	}
	if n := cuenta(t, `SELECT COUNT(*) FROM events`); n != 20 {
		t.Errorf("%d lineas de 20", n)
	}
	guarda(t, programa(time.Now().AddDate(0, 0, -300), 1))
	if n, err := Purgar(); err != nil || n != 0 {
		t.Errorf("se han borrado %d en modo empresa, error %v", n, err)
	}
	if n, err := Recortar(); err != nil || n != 0 {
		t.Errorf("se han recortado %d sin tope, error %v", n, err)
	}
}

// Aunque un proceso quede agrupado con otros identicos, su alerta tiene que
// decir cual fue, con su hora y su numero.
func TestLaAlertaEncuentraUnProcesoAgrupado(t *testing.T) {
	con(t, modos["personal"])
	t0 := tramoLleno()
	for i := range 50 {
		guarda(t, programa(t0.Add(time.Duration(i)*time.Second), i))
	}
	guarda(t, consultaDNS(t0.Add(41*time.Second), "malo.invalid", 40))
	amenaza(t, t0.Add(41*time.Second), "malo.invalid", 40)
	_, _, ev, err := GetAlert(1)
	if err != nil || len(ev) != 2 {
		t.Fatalf("eventos %+v, error %v", ev, err)
	}
	p := ev[0]
	if p.EventType != "process_creation" || p.ProcessGUID != "{40}" || p.ProcessID != 1040 || p.Timestamp != fecha(t0.Add(40*time.Second)) || p.Hits != 1 || p.HashSHA256 != "abc" {
		t.Errorf("proceso de la alerta: %+v", p)
	}
}

// Dos partes distintas nunca dan la misma huella, tampoco si son numeros grandes
func TestHuellasDistintas(t *testing.T) {
	vistas := map[huella]bool{}
	for _, p := range [][]any{{int64(2978000), "a"}, {int64(2978001), "a"}, {"ab", ""}, {"a", "b"}, {"", "ab"}, {80}, {"80"}} {
		if h := resume(p...); vistas[h] {
			t.Errorf("huella repetida para %v", p)
		} else {
			vistas[h] = true
		}
	}
}

func TestCadaCosaTieneSuPlazo(t *testing.T) {
	con(t, modos["personal"])
	hace := func(d int) time.Time { return time.Now().UTC().AddDate(0, 0, -d).Add(-time.Hour) }
	guarda(t, programa(hace(0), 1), programa(hace(2), 2), consultaDNS(hace(2), "dos.invalid", 2), consultaDNS(hace(8), "ocho.invalid", 8),
		programa(hace(5), 5), consultaDNS(hace(5), "malo.invalid", 5), programa(hace(100), 100))
	amenaza(t, hace(5), "malo.invalid", 5)
	amenaza(t, hace(100), "antiguo.invalid", 100)
	if _, err := Purgar(); err != nil {
		t.Fatal(err)
	}
	for q, quiero := range map[string]int{
		`SELECT COUNT(*) FROM events`:                                                             4,
		`SELECT COUNT(*) FROM events WHERE process_guid = '{1}'`:                                  1, // detalle de hoy
		`SELECT COUNT(*) FROM events WHERE process_guid = '{2}'`:                                  1, // solo su consulta DNS
		`SELECT COUNT(*) FROM events WHERE process_guid = '{5}'`:                                  2, // pruebas de una alerta
		`SELECT COUNT(*) FROM correlations`:                                                       1,
		`SELECT SUM(total) FROM activity`:                                                         6, // los recuentos siguen
		`SELECT COUNT(*) FROM activity WHERE day = '` + dia(hace(100)) + `'`:                      0,
		`SELECT COUNT(*) FROM process_refs WHERE event_id NOT IN (SELECT id FROM events)`:         0,
		`SELECT COUNT(*) FROM events WHERE domain = 'dos.invalid' AND event_type = 'network_dns'`: 1,
	} {
		if n := cuenta(t, q); n != quiero {
			t.Errorf("%s = %d, se esperaba %d", q, n, quiero)
		}
	}
	// El informe de un dia cuyo detalle ya no esta
	i, err := GetInforme(hace(2))
	if err != nil || i.Total != 2 || len(i.Programs) != 1 || i.Previous != 2 || len(i.New) != 0 {
		t.Errorf("informe %+v, error %v", i, err)
	}
	// Una alerta marcada como falso positivo deja de guardar sus pruebas nuevas
	guarda(t, programa(hace(3), 33))
	amenaza(t, hace(3), "falso.invalid", 33)
	if err := SetAlert(3, "falso_positivo", "", "ana"); err != nil {
		t.Fatal(err)
	}
	if n, err := Purgar(); err != nil || n != 1 {
		t.Errorf("purgados %d, error %v", n, err)
	}
}

func tamano(t *testing.T) int64 {
	t.Helper()
	var n int64
	for _, s := range []string{"", "-wal"} {
		if f, err := os.Stat(rutaFichero + s); err == nil {
			n += f.Size()
		}
	}
	return n
}

func TestNoSePasaDelTope(t *testing.T) {
	p := modos["personal"]
	p.TopeMB = 3
	con(t, p)
	t0 := time.Now().UTC().Add(-3 * time.Hour)
	guarda(t, programa(t0, 7), consultaDNS(t0, "malo.invalid", 7), consultaDNS(t0, "normal.invalid", 8))
	amenaza(t, t0, "malo.invalid", 7)
	if _, err := DB.Exec(`BEGIN`); err != nil { // una sola conexion: acelera la carga
		t.Fatal(err)
	}
	for i := range 16000 {
		if _, err := DB.Exec(`INSERT INTO events (timestamp, agent_id, event_type, severity, process_name, process_guid, command_line) VALUES (?, 'pc', 'process_creation', 'info', 'b.exe', ?, ?)`,
			fecha(t0.Add(time.Duration(i)*time.Second/2)), fmt.Sprintf("{b%d}", i), fmt.Sprintf("b.exe --con-una-linea-de-comandos-bastante-larga-para-que-ocupe-lo-normal-en-un-equipo-con-windows %d", i)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := DB.Exec(`COMMIT`); err != nil {
		t.Fatal(err)
	}
	antes := tamano(t)
	if antes < 3<<20 {
		t.Fatalf("la prueba no llena el tope: %d bytes", antes)
	}
	n, err := Recortar()
	if err != nil || n == 0 {
		t.Fatalf("recortados %d, error %v", n, err)
	}
	if d := tamano(t); d >= 3<<20 {
		t.Errorf("el fichero ocupa %d bytes (antes %d)", d, antes)
	}
	for q, quiero := range map[string]int{
		`SELECT COUNT(*) FROM events WHERE process_guid = '{7}'`:      2, // las pruebas siguen
		`SELECT COUNT(*) FROM events WHERE domain = 'normal.invalid'`: 1, // la red se quita despues
		`SELECT COUNT(*) FROM events WHERE process_guid = '{b15999}'`: 1, // y se quita lo mas antiguo
		`SELECT COUNT(*) FROM events WHERE process_guid = '{b0}'`:     0,
	} {
		if n := cuenta(t, q); n != quiero {
			t.Errorf("%s = %d, se esperaba %d", q, n, quiero)
		}
	}
	a, err := GetAlmacen()
	if err != nil || !a.Recortado || a.Lleno || a.DetalleDesde <= fecha(t0) {
		t.Errorf("almacen %+v, error %v", a, err)
	}
	if n, err := Recortar(); err != nil || n != 0 {
		t.Errorf("por debajo del tope se recortan %d, error %v", n, err)
	}
}

// Una base de datos de la version anterior conserva los recuentos y devuelve
// al disco lo que ya no hace falta.
func TestActualizaDesdeLaVersionAnterior(t *testing.T) {
	ruta := filepath.Join(t.TempDir(), "v5.db")
	vieja, err := sql.Open("sqlite", ruta)
	if err != nil {
		t.Fatal(err)
	}
	vieja.SetMaxOpenConns(1)
	for _, m := range migraciones[:5] {
		if _, err := vieja.Exec(m); err != nil {
			t.Fatal(err)
		}
	}
	hace3 := time.Now().UTC().AddDate(0, 0, -3)
	if _, err := vieja.Exec(`PRAGMA user_version = 5; WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 9000)
		INSERT INTO events (timestamp, agent_id, os, event_type, severity, process_name, process_guid, command_line)
		SELECT '` + fecha(hace3) + `', 'pc', 'windows', 'process_creation', 'info', 'a.exe', '{' || i || '}', hex(randomblob(60)) FROM n`); err != nil {
		t.Fatal(err)
	}
	vieja.Close()

	antes := politica
	Usar(modos["personal"])
	t.Cleanup(func() { Usar(antes) })
	InitDB(ruta)
	t.Cleanup(func() { DB.Close() })
	lleno := tamano(t)
	if n, err := Purgar(); err != nil || n != 9000 {
		t.Fatalf("purgados %d, error %v", n, err)
	}
	if d := tamano(t); d > lleno/5 {
		t.Errorf("el fichero no encoge: %d bytes, antes %d", d, lleno)
	}
	if l, err := ListReportDays(); err != nil || len(l) != 1 || l[0].Eventos != 9000 {
		t.Errorf("dias %+v, error %v", l, err)
	}
	// Y a partir de ahora encoge sin rehacer el fichero entero
	if n, err := pragma("auto_vacuum"); err != nil || n != 2 {
		t.Errorf("auto_vacuum = %d, error %v", n, err)
	}
}

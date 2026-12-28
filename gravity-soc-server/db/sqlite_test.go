package db

import (
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	"gravity-soc-server/models"
)

func TestPurgaSoloLoAntiguo(t *testing.T) {
	InitDB(filepath.Join(t.TempDir(), "prueba.db"))
	t.Cleanup(func() { DB.Close() })

	ahora := time.Now().UTC()
	for dominio, dias := range map[string]int{"viejo.invalid": -40, "reciente.invalid": -20, "hoy.invalid": 0} {
		e := models.Event{Timestamp: ahora.AddDate(0, 0, dias), AgentID: "a", EventType: "network_dns",
			Destination: models.Destination{Domain: dominio}}
		if err := InsertEvent(e); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := PurgeOldEvents(30); err != nil || n != 1 {
		t.Fatalf("purgados %d, error %v", n, err)
	}
	quedan, err := GetRecentEvents(10)
	if err != nil || len(quedan) != 2 {
		t.Fatalf("quedan %+v, error %v", quedan, err)
	}
	for _, e := range quedan {
		if e.Domain == "viejo.invalid" {
			t.Error("el evento de hace 40 dias sigue ahi")
		}
	}
}

func abre(t *testing.T) {
	t.Helper()
	InitDB(filepath.Join(t.TempDir(), "prueba.db"))
	t.Cleanup(func() { DB.Close() })
}

func TestAmenazaRepetidaSeAgrupa(t *testing.T) {
	abre(t)
	ahora := time.Now().UTC()
	c := CorrelationRecord{Timestamp: ahora, Domain: "malo.invalid", EndpointHost: "PC", ProcessName: "a.exe", AgentID: "w"}
	guarda := func(c CorrelationRecord, quiero bool) {
		t.Helper()
		if nueva, err := SaveCorrelation(c, time.Hour); err != nil || nueva != quiero {
			t.Errorf("nueva = %v, se esperaba %v (error %v)", nueva, quiero, err)
		}
	}
	guarda(c, true)
	guarda(c, false)
	guarda(c, false)
	otroProceso := c
	otroProceso.ProcessName = "b.exe"
	guarda(otroProceso, true)
	tarde := c
	tarde.Timestamp = ahora.Add(2 * time.Hour)
	guarda(tarde, true)

	var hits int
	if err := DB.QueryRow(`SELECT hits FROM correlations ORDER BY id LIMIT 1`).Scan(&hits); err != nil || hits != 3 {
		t.Errorf("veces = %d, error %v", hits, err)
	}
}

func TestPurgaAmenazasAntiguas(t *testing.T) {
	abre(t)
	for i, dias := range []int{-40, 0} {
		c := CorrelationRecord{Timestamp: time.Now().AddDate(0, 0, dias), Domain: []string{"viejo.invalid", "nuevo.invalid"}[i]}
		if _, err := SaveCorrelation(c, time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := PurgeOldEvents(30); err != nil || n != 1 {
		t.Errorf("purgadas %d, error %v", n, err)
	}
	if l, err := GetDailyCorrelations(10); err != nil || len(l) != 1 || l[0].Domain != "nuevo.invalid" {
		t.Errorf("quedan %+v, error %v", l, err)
	}
}

func TestSensoresGuardados(t *testing.T) {
	abre(t)
	t0 := time.Now().UTC().Truncate(time.Second)
	for i, h := range []string{"PC", ""} {
		a := Agent{ID: "w", OS: "windows", Hostname: h, FirstSeen: t0.Add(time.Duration(i) * time.Minute), LastSeen: t0.Add(time.Duration(i) * time.Minute)}
		if err := SaveAgent(a); err != nil {
			t.Fatal(err)
		}
	}
	l, err := GetAgents()
	if err != nil || len(l) != 1 || l[0].Hostname != "PC" || !l[0].FirstSeen.Equal(t0) || !l[0].LastSeen.Equal(t0.Add(time.Minute)) {
		t.Errorf("sensores %+v, error %v", l, err)
	}
}

// Una base de datos creada por la version 2.0 se actualiza sin perder nada.
func TestActualizaBaseDeDatosAntigua(t *testing.T) {
	ruta := filepath.Join(t.TempDir(), "vieja.db")
	vieja, err := sql.Open("sqlite", ruta)
	if err != nil {
		t.Fatal(err)
	}
	ts := time.Now().UTC().Format(formatoFecha)
	for _, q := range []string{migraciones[0],
		`INSERT INTO events (timestamp, agent_id, os, event_type, domain) VALUES ('` + ts + `', 'a', 'windows', 'network_dns', 'antes.invalid')`,
		`INSERT INTO correlations (timestamp, domain, endpoint_host) VALUES ('` + ts + `', 'antes.invalid', 'PC')`} {
		if _, err := vieja.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	vieja.Close()

	for vez := 1; vez <= 2; vez++ { // la segunda comprueba que no se repite
		InitDB(ruta)
		ev, err := GetRecentEvents(10)
		if err != nil || len(ev) != 1 || ev[0].Domain != "antes.invalid" {
			t.Errorf("vez %d: eventos %+v, error %v", vez, ev, err)
		}
		co, err := GetDailyCorrelations(10)
		if err != nil || len(co) != 1 || co[0].Hits != 1 || co[0].LastSeen != ts {
			t.Errorf("vez %d: amenazas %+v, error %v", vez, co, err)
		}
		DB.Close()
	}
}

func TestInicioDelDiaEsHoraLocal(t *testing.T) {
	madrid := time.FixedZone("prueba", 3600)
	// 00:30 en Madrid es todavia el dia anterior en UTC
	got := fecha(inicioDelDia(time.Date(2020, 1, 2, 0, 30, 0, 0, madrid)))
	if got != "2020-01-01T23:00:00Z" {
		t.Errorf("inicio del dia = %s", got)
	}
}

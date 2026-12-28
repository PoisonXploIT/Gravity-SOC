package db

import (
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

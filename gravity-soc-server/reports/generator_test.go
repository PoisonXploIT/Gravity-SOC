package reports

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"

	"gravity-soc-server/db"
	"gravity-soc-server/models"
)

func TestInformePDF(t *testing.T) {
	dir := t.TempDir()
	antes, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	db.InitDB(filepath.Join(dir, "prueba.db"))
	t.Cleanup(func() { db.DB.Close(); os.Chdir(antes) })

	if err := db.InsertEvent(models.Event{Timestamp: time.Now().UTC(), AgentID: "a", EventType: "dns_alert"}); err != nil {
		t.Fatal(err)
	}
	ruta, err := GenerateDailyReport()
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(ruta)
	if err != nil || !bytes.HasPrefix(b, []byte("%PDF-")) {
		t.Errorf("no es un PDF (%d bytes, error %v)", len(b), err)
	}
}

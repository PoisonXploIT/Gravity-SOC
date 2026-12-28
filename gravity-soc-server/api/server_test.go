package api

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gravity-soc-server/db"
	"gravity-soc-server/models"
)

const clave = "clave-de-prueba"

func TestMain(m *testing.M) {
	log.SetOutput(io.Discard)
	os.Exit(m.Run())
}

func prepara(t *testing.T) http.Handler {
	t.Helper()
	t.Setenv("GRAVITY_API_KEY", clave)
	t.Setenv("GRAVITY_WEBHOOK_URL", "")
	db.InitDB(filepath.Join(t.TempDir(), "prueba.db"))
	t.Cleanup(func() { db.DB.Close() })
	return NewHandler()
}

func pide(h http.Handler, metodo, ruta, clave, cuerpo string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(metodo, ruta, strings.NewReader(cuerpo))
	if clave != "" {
		r.Header.Set("X-API-Key", clave)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func evento(t *testing.T, agente, so, tipo, gravedad, dominio string) string {
	t.Helper()
	b, err := json.Marshal(models.Event{Timestamp: time.Now().UTC(), AgentID: agente, OS: so, EventType: tipo,
		Severity: gravedad, Source: models.Source{IP: "192.0.2.10", Hostname: "PC-INVENTADO"},
		Destination: models.Destination{Domain: dominio}})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func lee(t *testing.T, w *httptest.ResponseRecorder, v any) {
	t.Helper()
	if w.Code != http.StatusOK {
		t.Fatalf("HTTP %d: %s", w.Code, w.Body)
	}
	if err := json.Unmarshal(w.Body.Bytes(), v); err != nil {
		t.Fatal(err)
	}
}

func TestHealth(t *testing.T) {
	if w := pide(prepara(t), "GET", "/api/v1/health", "", ""); w.Code != 200 || w.Body.String() != `{"status":"up"}` {
		t.Errorf("HTTP %d %s", w.Code, w.Body)
	}
}

func TestRutasExigenClave(t *testing.T) {
	h := prepara(t)
	rutas := map[string]string{"/api/v1/events": "POST", "/api/v1/stats": "GET", "/api/v1/correlations": "GET",
		"/api/v1/events/recent": "GET", "/api/v1/reports/daily": "GET", "/api/v1/reports/daily.pdf": "GET"}
	for ruta, metodo := range rutas {
		for _, c := range []string{"", "otra"} {
			if w := pide(h, metodo, ruta, c, "{}"); w.Code != http.StatusUnauthorized {
				t.Errorf("%s con clave %q: HTTP %d", ruta, c, w.Code)
			}
		}
	}
}

func TestIngestaRechazaLoInvalido(t *testing.T) {
	h := prepara(t)
	for nombre, cuerpo := range map[string]string{"no es JSON": "hola", "faltan campos": `{"agent_id":"a"}`,
		"mas de 1 MB": `{"agent_id":"` + strings.Repeat("a", 1<<20) + `"}`} {
		if w := pide(h, "POST", "/api/v1/events", clave, cuerpo); w.Code != http.StatusBadRequest {
			t.Errorf("%s: HTTP %d", nombre, w.Code)
		}
	}
	if w := pide(h, "GET", "/api/v1/events", clave, ""); w.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET: HTTP %d", w.Code)
	}
}

func TestIngestaYLectura(t *testing.T) {
	h := prepara(t)
	for _, d := range []string{"uno.invalid", "dos.invalid"} {
		if w := pide(h, "POST", "/api/v1/events", clave, evento(t, "a1", "windows", "network_dns", "medium", d)); w.Code != http.StatusAccepted {
			t.Fatalf("HTTP %d", w.Code)
		}
	}
	// Los latidos no se guardan como eventos
	pide(h, "POST", "/api/v1/events", clave, evento(t, "a1", "windows", "agent_heartbeat", "info", ""))

	var r struct {
		Total  int
		Events []db.RecentEvent
	}
	lee(t, pide(h, "GET", "/api/v1/events/recent", clave, ""), &r)
	if r.Total != 2 || r.Events[0].Domain != "dos.invalid" || r.Events[1].Domain != "uno.invalid" {
		t.Errorf("recientes: %+v", r)
	}
	lee(t, pide(h, "GET", "/api/v1/events/recent?limit=1", clave, ""), &r)
	if r.Total != 1 {
		t.Errorf("limit=1 devuelve %d", r.Total)
	}
}

func TestCorrelacionAlertaYConsulta(t *testing.T) {
	h := prepara(t)
	pide(h, "POST", "/api/v1/events", clave, evento(t, "pi", "linux", "dns_alert", "high", "malo-api.invalid"))
	pide(h, "POST", "/api/v1/events", clave, evento(t, "pc", "windows", "network_dns", "medium", "MALO-api.invalid."))
	pide(h, "POST", "/api/v1/events", clave, evento(t, "pc", "windows", "network_dns", "medium", "bueno-api.invalid"))

	var r struct {
		Total        int
		Correlations []db.CorrelationMatch
	}
	lee(t, pide(h, "GET", "/api/v1/correlations", clave, ""), &r)
	if r.Total != 1 || r.Correlations[0].Domain != "malo-api.invalid" || r.Correlations[0].Host != "PC-INVENTADO" {
		t.Errorf("correlaciones: %+v", r)
	}
}

func TestNoSePierdenCampos(t *testing.T) {
	h := prepara(t)
	id := 1
	b, _ := json.Marshal(models.Event{AgentID: "sensor-win-PC", OS: "windows", EventType: "process_creation",
		Source:      models.Source{IP: "192.0.2.10", Hostname: "PC", User: "inventado"},
		Destination: models.Destination{IP: "192.0.2.99", Port: 443},
		Process: models.Process{ID: 42, Name: "a.exe", CommandLine: "a.exe --x", HashSHA256: "SHA256=00",
			ProcessGuid: "{1}", ParentImage: "padre.exe"},
		Payload: models.Payload{SysmonEventID: &id, DNSQueryType: "A"}, RawMessage: "crudo"})
	if w := pide(h, "POST", "/api/v1/events", clave, string(b)); w.Code != http.StatusAccepted {
		t.Fatalf("HTTP %d", w.Code)
	}
	var r struct{ Events []db.RecentEvent }
	lee(t, pide(h, "GET", "/api/v1/events/recent", clave, ""), &r)
	e := r.Events[0]
	if ts, err := time.Parse(time.RFC3339, e.Timestamp); err != nil || time.Since(ts) > time.Minute {
		t.Errorf("sin fecha deberia usarse la de llegada, y es %q", e.Timestamp)
	}
	e.ID, e.Timestamp = 0, ""
	quiero := db.RecentEvent{AgentID: "sensor-windows-PC", OSType: "windows", EventType: "process_creation", SourceIP: "192.0.2.10",
		SourceHost: "PC", SourceUser: "inventado", DestinationIP: "192.0.2.99", DestinationPort: 443, ProcessName: "a.exe",
		ProcessGUID: "{1}", ProcessID: 42, CommandLine: "a.exe --x", HashSHA256: "SHA256=00", ParentImage: "padre.exe",
		DNSQueryType: "A", SysmonEventID: 1, RawMessage: "crudo"}
	if e != quiero {
		t.Errorf("\n hay    %+v\n quiero %+v", e, quiero)
	}
}

func TestSiNoSeGuardaPideReintento(t *testing.T) {
	h := prepara(t)
	db.DB.Close()
	w := pide(h, "POST", "/api/v1/events", clave, evento(t, "a1", "windows", "network_dns", "medium", "x.invalid"))
	if w.Code != http.StatusServiceUnavailable {
		t.Errorf("con la base de datos cerrada responde HTTP %d", w.Code)
	}
}

func TestListasVaciasNoSonNull(t *testing.T) {
	h := prepara(t)
	for _, ruta := range []string{"/api/v1/events/recent", "/api/v1/correlations"} {
		if w := pide(h, "GET", ruta, clave, ""); strings.Contains(w.Body.String(), "null") {
			t.Errorf("%s: %s", ruta, w.Body)
		}
	}
}

func TestDescargaPDF(t *testing.T) {
	w := pide(prepara(t), "GET", "/api/v1/reports/daily.pdf", clave, "")
	if w.Code != 200 || w.Header().Get("Content-Type") != "application/pdf" || !strings.HasPrefix(w.Body.String(), "%PDF-") {
		t.Errorf("HTTP %d, tipo %q, %d bytes", w.Code, w.Header().Get("Content-Type"), w.Body.Len())
	}
}

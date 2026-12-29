package api

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"gravity-soc-server/correlator"
	"gravity-soc-server/db"
	"gravity-soc-server/models"
)

type navegador struct {
	t       *testing.T
	h       http.Handler
	galleta *http.Cookie
}

func (n *navegador) pide(metodo, ruta, cuerpo string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(metodo, ruta, strings.NewReader(cuerpo))
	r.Header.Set("X-Gravity", "1")
	if n.galleta != nil {
		r.AddCookie(n.galleta)
	}
	w := httptest.NewRecorder()
	n.h.ServeHTTP(w, r)
	for _, c := range w.Result().Cookies() {
		n.galleta = c
	}
	return w
}

func (n *navegador) quiero(codigo int, metodo, ruta, cuerpo string) *httptest.ResponseRecorder {
	n.t.Helper()
	w := n.pide(metodo, ruta, cuerpo)
	if w.Code != codigo {
		n.t.Fatalf("%s %s: HTTP %d, se esperaba %d: %s", metodo, ruta, w.Code, codigo, w.Body)
	}
	return w
}

func credenciales(u, c string) string {
	b, _ := json.Marshal(map[string]string{"usuario": u, "contrasena": c})
	return string(b)
}

func dentro(t *testing.T) (*navegador, string) {
	t.Helper()
	h := prepara(t)
	c, err := db.CreateUser("ana")
	if err != nil {
		t.Fatal(err)
	}
	n := &navegador{t: t, h: h}
	n.quiero(200, "POST", "/api/v1/ui/entrar", credenciales("ana", c))
	return n, c
}

var rutasSesion = []string{"yo", "resumen", "alertas", "alertas/1", "eventos", "eventos.csv", "sensores", "listas"}

func TestLaInterfazExigeSesion(t *testing.T) {
	h := prepara(t)
	n := &navegador{t: t, h: h}
	for _, galleta := range []*http.Cookie{nil, {Name: cookieSesion, Value: "inventada"}} {
		n.galleta = galleta
		for _, r := range rutasSesion {
			n.quiero(401, "GET", "/api/v1/ui/"+r, "")
		}
		n.quiero(401, "POST", "/api/v1/ui/claves", `{"nombre":"x","tipo":"agente"}`)
		n.quiero(401, "DELETE", "/api/v1/ui/claves/x", "")
		n.quiero(401, "POST", "/api/v1/ui/listas/actualizar", "")
		n.quiero(401, "POST", "/api/v1/ui/dominios", `{"dominio":"a.invalid","tipo":"permitido"}`)
		n.quiero(401, "DELETE", "/api/v1/ui/dominios/a.invalid", "")
		n.quiero(401, "GET", "/api/v1/stats", "")
	}
	// Una clave de API no abre la interfaz
	if w := pide(h, "GET", "/api/v1/ui/resumen", clave, ""); w.Code != 401 {
		t.Errorf("con clave de API: HTTP %d", w.Code)
	}
}

func TestEntrarYSalir(t *testing.T) {
	n, contrasena := dentro(t)
	if c := n.galleta; !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Secure {
		t.Errorf("cookie sin TLS: %+v", c)
	}
	if c := (&servidor{o: Options{Secure: true}}).cookie("x", time.Hour); !c.Secure {
		t.Error("con TLS la cookie debe ser Secure")
	}
	n.quiero(200, "GET", "/api/v1/ui/yo", "")
	n.quiero(200, "GET", "/api/v1/stats", "") // y vale para descargar el informe
	vieja := n.galleta
	n.quiero(204, "POST", "/api/v1/ui/salir", "")
	n.galleta = vieja
	n.quiero(401, "GET", "/api/v1/ui/yo", "")

	for _, c := range []string{credenciales("ana", "mala"), credenciales("nadie", contrasena), credenciales("", "")} {
		n.quiero(401, "POST", "/api/v1/ui/entrar", c)
	}
}

func TestOtraWebNoPuedeHacerCambios(t *testing.T) {
	n, _ := dentro(t)
	r := httptest.NewRequest("POST", "/api/v1/ui/claves", strings.NewReader(`{"nombre":"intruso","tipo":"agente"}`))
	r.AddCookie(n.galleta) // como si el navegador la enviara
	w := httptest.NewRecorder()
	n.h.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Errorf("sin la cabecera propia: HTTP %d", w.Code)
	}
}

func TestLimiteDeIntentosAlEntrar(t *testing.T) {
	h := prepara(t)
	n := &navegador{t: t, h: h}
	for i := 0; i < maxFallos; i++ {
		n.quiero(401, "POST", "/api/v1/ui/entrar", credenciales("nombre con espacios", "x")) // no llega a calcular
	}
	n.quiero(429, "POST", "/api/v1/ui/entrar", credenciales("ana", "x"))
}

func TestCambiarContrasena(t *testing.T) {
	n, vieja := dentro(t)
	otro := &navegador{t: t, h: n.h}
	otro.quiero(200, "POST", "/api/v1/ui/entrar", credenciales("ana", vieja))

	n.quiero(403, "POST", "/api/v1/ui/contrasena", `{"actual":"mala","nueva":"una frase larga"}`)
	n.quiero(400, "POST", "/api/v1/ui/contrasena", `{"actual":"`+vieja+`","nueva":"corta"}`)
	n.quiero(200, "POST", "/api/v1/ui/contrasena", `{"actual":"`+vieja+`","nueva":"una frase larga"}`)
	n.quiero(200, "GET", "/api/v1/ui/yo", "")
	otro.quiero(401, "GET", "/api/v1/ui/yo", "")
	otro.quiero(401, "POST", "/api/v1/ui/entrar", credenciales("ana", vieja))
	otro.quiero(200, "POST", "/api/v1/ui/entrar", credenciales("ana", "una frase larga"))
}

func mete(t *testing.T, h http.Handler, e models.Event) {
	t.Helper()
	if e.Timestamp.IsZero() {
		e.Timestamp = time.Now().UTC()
	}
	b, _ := json.Marshal(e)
	if w := pide(h, "POST", "/api/v1/events", clave, string(b)); w.Code != 202 {
		t.Fatalf("HTTP %d", w.Code)
	}
}

func TestUnaAlertaDePrincipioAFin(t *testing.T) {
	n, _ := dentro(t)
	pc := models.Source{Hostname: "PC", IP: "192.0.2.10"}
	mete(t, n.h, models.Event{AgentID: "pc-ui", OS: "windows", EventType: "process_creation", Source: pc, Process: models.Process{Name: "a.exe", ProcessGuid: "{9}", CommandLine: "a.exe --x"}})
	consulta := models.Event{AgentID: "pc-ui", OS: "windows", EventType: "network_dns", Source: pc, Destination: models.Destination{Domain: "malo-ui.invalid"}, Process: models.Process{Name: "a.exe", ProcessGuid: "{9}"}}
	mete(t, n.h, models.Event{AgentID: "pi-ui", OS: "linux", EventType: "dns_alert", Severity: "high", Destination: consulta.Destination})
	mete(t, n.h, consulta)

	var l struct {
		Total   int
		Alertas []db.Alert
	}
	lee(t, n.pide("GET", "/api/v1/ui/alertas?estado=abiertas&q=MALO-ui", ""), &l)
	if l.Total != 1 || l.Alertas[0].Status != "nueva" {
		t.Fatalf("%+v", l)
	}
	ruta := fmt.Sprintf("/api/v1/ui/alertas/%d", l.Alertas[0].ID)
	var d struct {
		Alerta  db.Alert
		Notas   []db.Note
		Eventos []db.RecentEvent
	}
	lee(t, n.pide("GET", ruta, ""), &d)
	if len(d.Eventos) != 3 || d.Eventos[0].CommandLine != "a.exe --x" || len(d.Notas) != 0 {
		t.Errorf("detalle: %+v", d)
	}

	n.quiero(400, "POST", ruta, `{"estado":"inventado"}`)
	n.quiero(404, "POST", "/api/v1/ui/alertas/999", `{"estado":"cerrada"}`)
	n.quiero(404, "GET", "/api/v1/ui/alertas/999", "")
	n.quiero(204, "POST", ruta, `{"estado":"cerrada","nota":" limpio "}`)
	lee(t, n.pide("GET", ruta, ""), &d)
	if d.Alerta.Status != "cerrada" || len(d.Notas) != 1 || d.Notas[0].Note != "limpio" || d.Notas[0].User != "ana" {
		t.Errorf("tras cerrar: %+v", d)
	}

	mete(t, n.h, consulta) // vuelve a pasar: tiene que ser una alerta nueva
	lee(t, n.pide("GET", "/api/v1/ui/alertas?estado=abiertas", ""), &l)
	if l.Total != 1 || l.Alertas[0].ID == d.Alerta.ID {
		t.Errorf("una amenaza que vuelve queda oculta: %+v", l)
	}

	var r struct {
		New    int
		Events map[string]map[string]int
		Signal map[string][]int64
		Agents []struct{ AgentID string }
	}
	lee(t, n.pide("GET", "/api/v1/ui/resumen", ""), &r)
	total := 0
	for _, x := range r.Events["pc-ui"] {
		total += x
	}
	if r.New != 1 || total != 3 {
		t.Errorf("resumen: %+v", r)
	}
}

func TestBuscarYExportarEventos(t *testing.T) {
	n, _ := dentro(t)
	for i := 0; i < 105; i++ {
		mete(t, n.h, models.Event{AgentID: "a", EventType: "network_dns", Severity: "info", Destination: models.Destination{Domain: fmt.Sprintf("n%d.invalid", i)}})
	}
	mete(t, n.h, models.Event{AgentID: "b", EventType: "process_creation", Severity: "high", Process: models.Process{Name: "=HYPERLINK(1)", CommandLine: "100% raro_x"}})
	mete(t, n.h, models.Event{AgentID: "b", EventType: "network_dns", Timestamp: time.Now().AddDate(0, 0, -2), Destination: models.Destination{Domain: "antiguo.invalid"}})

	cuenta := func(q string, quiero int) []db.RecentEvent {
		t.Helper()
		var r struct {
			Eventos []db.RecentEvent
			Mas     bool
		}
		lee(t, n.pide("GET", "/api/v1/ui/eventos?"+q, ""), &r)
		if len(r.Eventos) != quiero {
			t.Errorf("%q: %d eventos, se esperaban %d", q, len(r.Eventos), quiero)
		}
		return r.Eventos
	}
	l := cuenta("", 100)
	cuenta(fmt.Sprintf("antes=%d", l[99].ID), 7)
	cuenta("q=100%25", 1)
	cuenta("q=raro_x", 1)
	cuenta("q=raroyx", 0) // _ no es un comodin
	cuenta("sensor=b&gravedad=high", 1)
	cuenta("tipo=process_creation", 1)
	cuenta("hasta="+time.Now().AddDate(0, 0, -1).UTC().Format(time.RFC3339), 1)
	cuenta("sensor=b&desde="+time.Now().AddDate(0, 0, -1).UTC().Format(time.RFC3339), 1)
	n.quiero(400, "GET", "/api/v1/ui/eventos?desde=ayer", "")

	w := n.quiero(200, "GET", "/api/v1/ui/eventos.csv?sensor=b", "")
	filas, err := csv.NewReader(w.Body).ReadAll()
	if err != nil || len(filas) != 3 {
		t.Fatalf("%d filas, error %v", len(filas), err)
	}
	for _, f := range filas[1:] {
		for _, c := range f {
			if strings.HasPrefix(c, "=") {
				t.Errorf("celda que se ejecutaria como formula: %q", c)
			}
		}
	}
}

func TestAltaDeSensoresDesdeLaInterfaz(t *testing.T) {
	n, _ := dentro(t)
	var c struct{ Clave string }
	lee(t, n.quiero(200, "POST", "/api/v1/ui/claves", `{"nombre":"pc-alta","tipo":"agente"}`), &c)
	n.quiero(400, "POST", "/api/v1/ui/claves", `{"nombre":"pc-alta","tipo":"agente"}`)
	n.quiero(400, "POST", "/api/v1/ui/claves", `{"nombre":"con espacio","tipo":"agente"}`)
	n.quiero(400, "POST", "/api/v1/ui/claves", `{"nombre":"x","tipo":"maestra"}`)
	estado := func() (status, key string) {
		t.Helper()
		w := n.quiero(200, "GET", "/api/v1/ui/sensores", "")
		if strings.Contains(w.Body.String(), c.Clave) {
			t.Error("la clave vuelve a salir")
		}
		var r struct {
			Sensores []struct {
				AgentID string `json:"agent_id"`
				Status  string
				Key     string
			}
		}
		lee(t, w, &r)
		for _, s := range r.Sensores {
			if s.AgentID == "pc-alta" {
				return s.Status, s.Key
			}
		}
		return "", ""
	}
	if s, k := estado(); s != "waiting" || k != "activa" {
		t.Errorf("recien creado: %s %s", s, k)
	}
	if w := pide(n.h, "POST", "/api/v1/events", c.Clave, `{"event_type":"agent_heartbeat"}`); w.Code != 202 {
		t.Errorf("latido: HTTP %d", w.Code)
	}
	if s, _ := estado(); s != "online" {
		t.Errorf("tras el latido: %s", s)
	}
	n.quiero(204, "DELETE", "/api/v1/ui/claves/pc-alta", "")
	n.quiero(404, "DELETE", "/api/v1/ui/claves/pc-alta", "")
	if _, k := estado(); k != "anulada" {
		t.Errorf("tras anular: %s", k)
	}
}

func TestLaPaginaNoEjecutaNadaAjeno(t *testing.T) {
	h := prepara(t)
	w := pide(h, "GET", "/", "", "")
	csp := w.Header().Get("Content-Security-Policy")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Gravity SOC") || !strings.Contains(csp, "script-src 'self'") || strings.Contains(csp, "unsafe") {
		t.Errorf("HTTP %d, CSP %q", w.Code, csp)
	}
	for _, f := range []string{"app.js", "estilo.css", "letra.woff2", "letra-mono.woff2", "icono.svg", "tema.js", "guia.js"} {
		if w := pide(h, "GET", "/"+f, "", ""); w.Code != 200 || w.Body.Len() == 0 {
			t.Errorf("%s: HTTP %d", f, w.Code)
		}
	}
	for _, f := range []string{"/app.js", "/guia.js"} {
		js := pide(h, "GET", f, "", "").Body.String()
		for _, mal := range []string{".innerHTML", "insertAdjacentHTML", "document.write", "eval("} {
			if strings.Contains(js, mal) {
				t.Errorf("%s usa %s", f, mal)
			}
		}
	}
	if w := pide(h, "POST", "/", "", ""); w.Code != 405 {
		t.Errorf("POST /: HTTP %d", w.Code)
	}
}

func TestDominiosPropiosYRepaso(t *testing.T) {
	n, _ := dentro(t)
	t.Cleanup(func() { correlator.UseLists(func(string) []string { return nil }) })
	alertas := func(estado string) []db.Alert {
		t.Helper()
		var l struct{ Alertas []db.Alert }
		lee(t, n.pide("GET", "/api/v1/ui/alertas?estado="+estado, ""), &l)
		return l.Alertas
	}
	pc := models.Source{Hostname: "PC"}
	consulta := func(d string, hace time.Duration) {
		mete(t, n.h, models.Event{AgentID: "pc-l", OS: "windows", EventType: "network_dns", Source: pc, Timestamp: time.Now().Add(-hace).UTC(), Destination: models.Destination{Domain: d}})
	}
	// Se consulta antes de que nadie sepa que es malicioso
	consulta("tarde.malo-l.invalid", 5*time.Hour)
	consulta("tarde.malo-l.invalid", 4*time.Hour)
	consulta("muy-viejo.malo-l.invalid", 10*24*time.Hour)
	if l := alertas("abiertas"); len(l) != 0 {
		t.Fatalf("%+v", l)
	}
	correlator.UseLists(func(d string) []string {
		if strings.HasSuffix(d, "malo-l.invalid") {
			return []string{"Lista A", "Lista B"}
		}
		return nil
	})
	correlator.Review()
	correlator.Review() // no repite
	l := alertas("abiertas")
	if len(l) != 1 || l[0].Domain != "tarde.malo-l.invalid" || l[0].Hits != 2 || !l[0].Past || len(l[0].Sources) != 2 {
		t.Fatalf("repaso: %+v", l)
	}
	consulta("ahora.malo-l.invalid", 0)
	if l := alertas("abiertas"); len(l) != 2 || l[0].Past {
		t.Errorf("en directo: %+v", l)
	}

	for _, mal := range []string{`{"dominio":"https://a.invalid/x","tipo":"permitido"}`, `{"dominio":"com","tipo":"permitido"}`, `{"dominio":"a.invalid","tipo":"otro"}`} {
		n.quiero(400, "POST", "/api/v1/ui/dominios", mal)
	}
	var r struct {
		Dominio  string
		Cerradas int
	}
	lee(t, n.quiero(200, "POST", "/api/v1/ui/dominios", `{"dominio":"Malo-L.invalid.","tipo":"permitido"}`), &r)
	if r.Dominio != "malo-l.invalid" || r.Cerradas != 2 || len(alertas("falso_positivo")) != 2 {
		t.Errorf("permitir: %+v", r)
	}
	consulta("otro.malo-l.invalid", 0)
	correlator.Review()
	if l := alertas("abiertas"); len(l) != 0 {
		t.Errorf("un dominio permitido da alertas: %+v", l)
	}
	n.quiero(204, "DELETE", "/api/v1/ui/dominios/malo-l.invalid", "")
	n.quiero(404, "DELETE", "/api/v1/ui/dominios/malo-l.invalid", "")
	consulta("otro.malo-l.invalid", 0)
	if l := alertas("abiertas"); len(l) != 1 {
		t.Errorf("al quitarlo no vuelve a avisar: %+v", l)
	}
}

func TestInformesDeCadaDia(t *testing.T) {
	n, _ := dentro(t)
	ayer := time.Now().AddDate(0, 0, -1)
	mete(t, n.h, models.Event{Timestamp: ayer, AgentID: "pc", OS: "windows", EventType: "file_creation", Process: models.Process{Name: "a.exe"}})

	var r struct {
		Dias    []db.DiaInformes
		Almacen db.Almacen
	}
	lee(t, n.quiero(200, "GET", "/api/v1/ui/informes", ""), &r)
	if len(r.Dias) != 1 || r.Dias[0].Dia != ayer.Format("2006-01-02") || r.Dias[0].Eventos != 1 || r.Almacen.Bytes == 0 || r.Almacen.Modo != "personal" {
		t.Errorf("informes = %+v", r)
	}
	w := n.quiero(200, "GET", "/api/v1/ui/informes/"+r.Dias[0].Dia, "")
	if !strings.HasPrefix(w.Body.String(), "%PDF-") || !strings.Contains(w.Header().Get("Content-Disposition"), r.Dias[0].Dia) {
		t.Errorf("no es el PDF de ese dia: %v", w.Header())
	}
	n.quiero(400, "GET", "/api/v1/ui/informes/ayer", "")
	n.galleta = nil
	n.quiero(401, "GET", "/api/v1/ui/informes", "")
	n.quiero(401, "GET", "/api/v1/ui/informes/"+r.Dias[0].Dia, "")
}

func TestUnProgramaSospechoso(t *testing.T) {
	n, _ := dentro(t)
	if err := correlator.UseRules("", ""); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { correlator.UseRules("off", "") })
	orden := func(guid, orden string) {
		mete(t, n.h, models.Event{Timestamp: time.Now().UTC(), AgentID: "pc", OS: "windows", EventType: "process_creation", Severity: "info", Source: models.Source{Hostname: "PC"},
			Process: models.Process{Name: `C:\Windows\System32\cmd.exe`, ProcessGuid: guid, CommandLine: orden, ParentImage: `C:\Program Files\Office\WINWORD.EXE`}})
	}
	orden("{1}", "cmd /c copiar 1")
	var l struct {
		Total   int
		Alertas []db.Alert
	}
	lee(t, n.quiero(200, "GET", "/api/v1/ui/alertas?estado=abiertas", ""), &l)
	if l.Total != 1 || l.Alertas[0].Kind != "programa" || l.Alertas[0].Severity != "alta" || l.Alertas[0].Title == "" {
		t.Fatalf("alertas: %+v", l)
	}
	id := fmt.Sprint(l.Alertas[0].ID)
	var d struct {
		Caso    struct{ Cadena []string }
		Eventos []db.RecentEvent
	}
	lee(t, n.quiero(200, "GET", "/api/v1/ui/alertas/"+id, ""), &d)
	if len(d.Caso.Cadena) != 2 || d.Caso.Cadena[0] != "WINWORD.EXE" || len(d.Eventos) != 1 {
		t.Errorf("detalle: %+v", d)
	}
	// Repetido, suma a la misma. Dado por normal, se calla; otra orden, no
	orden("{2}", "cmd /c copiar 2")
	lee(t, n.quiero(200, "GET", "/api/v1/ui/alertas?estado=abiertas", ""), &l)
	if l.Total != 1 || l.Alertas[0].Hits != 2 {
		t.Errorf("la misma tarea crea otra alerta: %+v", l)
	}
	n.quiero(200, "POST", "/api/v1/ui/excepciones", `{"alerta":`+id+`,"nota":"es la copia diaria"}`)
	orden("{3}", "cmd /c copiar 3")
	lee(t, n.quiero(200, "GET", "/api/v1/ui/alertas?estado=abiertas", ""), &l)
	if l.Total != 0 {
		t.Errorf("sigue avisando: %+v", l)
	}
	orden("{4}", "cmd /c borrar todo")
	lee(t, n.quiero(200, "GET", "/api/v1/ui/alertas?estado=abiertas", ""), &l)
	if l.Total != 1 {
		t.Errorf("otra orden se cuela por la excepcion: %+v", l)
	}
	var r struct {
		Umbral      int
		Reglas      []struct{ ID string }
		Excepciones []db.Exception
	}
	lee(t, n.quiero(200, "GET", "/api/v1/ui/reglas", ""), &r)
	if r.Umbral != 60 || len(r.Reglas) < 50 || len(r.Excepciones) != 1 || r.Excepciones[0].Note == "" {
		t.Errorf("reglas: umbral %d, %d reglas, %+v", r.Umbral, len(r.Reglas), r.Excepciones)
	}
	n.quiero(204, "DELETE", fmt.Sprintf("/api/v1/ui/excepciones/%d", r.Excepciones[0].ID), "")
	n.quiero(404, "DELETE", fmt.Sprintf("/api/v1/ui/excepciones/%d", r.Excepciones[0].ID), "")
	n.quiero(404, "POST", "/api/v1/ui/excepciones", `{"alerta":999}`)
	n.quiero(200, "GET", "/api/v1/ui/informes/"+time.Now().Format("2006-01-02"), "")
	if err := correlator.UseRules("", "mucha"); err == nil {
		t.Error("acepta una sensibilidad que no existe")
	}
}

func TestAvisosDeEscritorio(t *testing.T) {
	n, _ := dentro(t)
	pide := func(clave, ruta string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", ruta, nil)
		r.Header.Set("X-API-Key", clave)
		w := httptest.NewRecorder()
		n.h.ServeHTTP(w, r)
		return w
	}
	var k struct{ Clave string }
	if err := json.Unmarshal(n.quiero(200, "POST", "/api/v1/ui/claves", `{"nombre":"avisos-pc","tipo":"avisos"}`).Body.Bytes(), &k); err != nil {
		t.Fatal(err)
	}
	// Esa clave no sirve para nada mas, y las otras no sirven para esto
	for _, r := range []string{"/api/v1/stats", "/api/v1/events/recent", "/api/v1/correlations"} {
		if w := pide(k.Clave, r); w.Code != 403 {
			t.Errorf("%s con una clave de avisos: HTTP %d", r, w.Code)
		}
	}
	lector, err := db.CreateKey("panel", db.RoleReader)
	if err != nil {
		t.Fatal(err)
	}
	if w := pide(lector, "/api/v1/avisos"); w.Code != 403 {
		t.Errorf("avisos con otra clave: HTTP %d", w.Code)
	}
	if w := pide("", "/api/v1/avisos"); w.Code != 401 {
		t.Errorf("avisos sin clave: HTTP %d", w.Code)
	}

	id, _, err := db.SaveProgramAlert(db.ProgramAlert{First: time.Now(), Last: time.Now(), Title: "Algo raro", Severity: "critica", AgentID: "pc", Host: "PC", Process: `C:\x.exe`, Detail: `{"orden":"secreto"}`}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	w := pide(k.Clave, "/api/v1/avisos")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"titulo":"Algo raro"`) || !strings.Contains(w.Body.String(), `"total":1`) {
		t.Errorf("no cuenta la alerta: %d %s", w.Code, w.Body)
	}
	if strings.Contains(w.Body.String(), "secreto") {
		t.Error("los avisos no deben llevar el detalle")
	}
	n.quiero(204, "POST", fmt.Sprintf("/api/v1/ui/alertas/%d", id), `{"estado":"en_curso","nota":""}`)
	if w := pide(k.Clave, "/api/v1/avisos"); !strings.Contains(w.Body.String(), `"alertas":[]`) {
		t.Errorf("sigue avisando de una alerta revisada: %s", w.Body)
	}
}

func TestLoDelicadoNoEsGraveDePorSi(t *testing.T) {
	h := prepara(t)
	clave, err := db.CreateKey("pc", db.RoleAgent)
	if err != nil {
		t.Fatal(err)
	}
	for _, tipo := range []string{"process_access", "dns_alert"} {
		r := httptest.NewRequest("POST", "/api/v1/events", strings.NewReader(`{"event_type":"`+tipo+`","severity":"high","os":"windows"}`))
		r.Header.Set("X-API-Key", clave)
		w := httptest.NewRecorder()
		if h.ServeHTTP(w, r); w.Code != 202 {
			t.Fatalf("HTTP %d", w.Code)
		}
	}
	d, err := db.GetInforme(time.Now())
	if err != nil || d.Total != 2 || d.Severe != 1 {
		t.Errorf("total %d, graves %d, error %v", d.Total, d.Severe, err)
	}
}

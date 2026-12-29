package api

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"gravity-soc-server/correlator"
	"gravity-soc-server/db"
	"gravity-soc-server/listas"
	"gravity-soc-server/reports"
)

func (s *servidor) rutasUI(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/v1/ui/entrar", s.entrar)
	mux.HandleFunc("POST /api/v1/ui/salir", conSesion(s.salir))
	mux.HandleFunc("POST /api/v1/ui/contrasena", conSesion(s.cambiaContrasena))
	mux.HandleFunc("GET /api/v1/ui/yo", conSesion(func(w http.ResponseWriter, _ *http.Request, u string) {
		enviaJSON(w, map[string]string{"usuario": u})
	}))
	mux.HandleFunc("GET /api/v1/ui/resumen", conSesion(s.resumen))
	mux.HandleFunc("GET /api/v1/ui/alertas", conSesion(alertas))
	mux.HandleFunc("GET /api/v1/ui/alertas/{id}", conSesion(alerta))
	mux.HandleFunc("POST /api/v1/ui/alertas/{id}", conSesion(cambiaAlerta))
	mux.HandleFunc("GET /api/v1/ui/eventos", conSesion(eventos))
	mux.HandleFunc("GET /api/v1/ui/eventos.csv", conSesion(eventosCSV))
	mux.HandleFunc("GET /api/v1/ui/informes", conSesion(informes))
	mux.HandleFunc("GET /api/v1/ui/informes/{dia}", conSesion(informe))
	mux.HandleFunc("GET /api/v1/ui/sensores", conSesion(s.sensores))
	mux.HandleFunc("POST /api/v1/ui/claves", conSesion(s.creaClave))
	mux.HandleFunc("DELETE /api/v1/ui/claves/{nombre}", conSesion(anulaClave))
	mux.HandleFunc("GET /api/v1/ui/listas", conSesion(s.verListas))
	mux.HandleFunc("POST /api/v1/ui/listas/actualizar", conSesion(s.actualizaListas))
	mux.HandleFunc("GET /api/v1/ui/reglas", conSesion(verReglas))
	mux.HandleFunc("POST /api/v1/ui/excepciones", conSesion(ponExcepcion))
	mux.HandleFunc("DELETE /api/v1/ui/excepciones/{id}", conSesion(quitaExcepcion))
	mux.HandleFunc("POST /api/v1/ui/dominios", conSesion(ponDominio))
	mux.HandleFunc("DELETE /api/v1/ui/dominios/{dominio}", conSesion(quitaDominio))
}

func (s *servidor) resumen(w http.ResponseWriter, _ *http.Request, _ string) {
	o, err := db.GetOverview(time.Now())
	if err != nil {
		falla(w, err)
		return
	}
	al, err := db.GetAlmacen()
	if err != nil {
		falla(w, err)
		return
	}
	enviaJSON(w, struct {
		db.Overview
		Agents  []correlator.AgentInfo `json:"agents"`
		Listas  []listas.Estado        `json:"listas"`
		Espacio db.Almacen             `json:"almacen"`
	}{o, correlator.GetAgentStatus(), s.estadoListas(), al})
}

func informes(w http.ResponseWriter, _ *http.Request, _ string) {
	dias, err := db.ListReportDays()
	if err != nil {
		falla(w, err)
		return
	}
	al, err := db.GetAlmacen()
	if err != nil {
		falla(w, err)
		return
	}
	enviaJSON(w, map[string]any{"dias": dias, "almacen": al})
}

func informe(w http.ResponseWriter, r *http.Request, _ string) {
	dia, err := time.ParseInLocation("2006-01-02", r.PathValue("dia"), time.Local)
	if err != nil {
		mensaje(w, http.StatusBadRequest, "La fecha no es válida.")
		return
	}
	pdf, err := reports.Build(dia)
	if err != nil {
		falla(w, err)
		return
	}
	enviaPDF(w, dia, pdf)
}

func entero(r *http.Request, nombre string, defecto, max int) int {
	n, err := strconv.Atoi(r.URL.Query().Get(nombre))
	if err != nil || n < 0 {
		return defecto
	}
	return min(n, max)
}

func texto(r *http.Request, nombre string) string {
	v := strings.TrimSpace(r.URL.Query().Get(nombre))
	return v[:min(len(v), 200)]
}

func alertas(w http.ResponseWriter, r *http.Request, _ string) {
	estado := texto(r, "estado")
	if estado != "" && estado != "abiertas" && !db.AlertStatus[estado] {
		mensaje(w, http.StatusBadRequest, "Ese estado no existe.")
		return
	}
	l, total, err := db.ListAlerts(estado, texto(r, "q"), 50, entero(r, "desde", 0, 1_000_000))
	if err != nil {
		falla(w, err)
		return
	}
	enviaJSON(w, map[string]any{"total": total, "alertas": l})
}

func alerta(w http.ResponseWriter, r *http.Request, _ string) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	a, notas, ev, err := db.GetAlert(id)
	if errors.Is(err, db.ErrNotFound) {
		mensaje(w, http.StatusNotFound, "Esa alerta no existe o ya se ha purgado.")
		return
	}
	if err != nil {
		falla(w, err)
		return
	}
	caso := json.RawMessage(a.Detail)
	if len(caso) == 0 {
		caso = json.RawMessage("null")
	}
	enviaJSON(w, map[string]any{"alerta": a, "notas": notas, "eventos": ev, "caso": caso})
}

func cambiaAlerta(w http.ResponseWriter, r *http.Request, usuario string) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	var p struct{ Estado, Nota string }
	if !leeJSON(w, r, &p) {
		return
	}
	p.Nota = strings.TrimSpace(p.Nota)
	if !db.AlertStatus[p.Estado] || len(p.Nota) > 4000 {
		mensaje(w, http.StatusBadRequest, "El estado no existe o la nota pasa de 4000 caracteres.")
		return
	}
	switch err := db.SetAlert(id, p.Estado, p.Nota, usuario); {
	case errors.Is(err, db.ErrNotFound):
		mensaje(w, http.StatusNotFound, "Esa alerta no existe o ya se ha purgado.")
	case err != nil:
		falla(w, err)
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

func filtro(r *http.Request) (db.EventFilter, error) {
	f := db.EventFilter{Text: texto(r, "q"), Agent: texto(r, "sensor"), Type: texto(r, "tipo"), Severity: texto(r, "gravedad")}
	if n, err := strconv.ParseInt(texto(r, "antes"), 10, 64); err == nil {
		f.Before = n
	}
	for nombre, t := range map[string]*time.Time{"desde": &f.From, "hasta": &f.To} {
		if v := texto(r, nombre); v != "" {
			var err error
			if *t, err = time.Parse(time.RFC3339, v); err != nil {
				return f, err
			}
		}
	}
	return f, nil
}

func eventos(w http.ResponseWriter, r *http.Request, _ string) {
	f, err := filtro(r)
	if err != nil {
		mensaje(w, http.StatusBadRequest, "La fecha no es válida.")
		return
	}
	f.Limit = 101 // uno de mas para saber si hay otra pagina
	l, err := db.SearchEvents(f)
	if err != nil {
		falla(w, err)
		return
	}
	tipos, err := db.EventTypes()
	if err != nil {
		falla(w, err)
		return
	}
	mas := len(l) > 100
	if mas {
		l = l[:100]
	}
	enviaJSON(w, map[string]any{"eventos": l, "mas": mas, "tipos": tipos})
}

const maxCSV = 10000

// celda evita que una hoja de calculo ejecute como formula un texto que viene
// de un equipo vigilado, quiza atacado.
func celda(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

func eventosCSV(w http.ResponseWriter, r *http.Request, _ string) {
	f, err := filtro(r)
	if err != nil {
		mensaje(w, http.StatusBadRequest, "La fecha no es válida.")
		return
	}
	f.Limit = maxCSV
	l, err := db.SearchEvents(f)
	if err != nil {
		falla(w, err)
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="gravity-eventos-`+time.Now().Format("2006-01-02")+`.csv"`)
	c := csv.NewWriter(w)
	c.Write([]string{"id", "fecha_utc", "sensor", "sistema", "tipo", "gravedad", "equipo", "usuario", "ip_origen", "ip_destino",
		"puerto", "dominio", "proceso", "pid", "linea_de_comandos", "hash", "proceso_padre", "detalle", "veces", "ultima_vez_utc"})
	for _, e := range l {
		fila := []string{strconv.Itoa(e.ID), e.Timestamp, e.AgentID, e.OSType, e.EventType, e.Severity, e.SourceHost, e.SourceUser, e.SourceIP,
			e.DestinationIP, strconv.Itoa(e.DestinationPort), e.Domain, e.ProcessName, strconv.Itoa(e.ProcessID), e.CommandLine, e.HashSHA256,
			e.ParentImage, e.RawMessage, strconv.Itoa(e.Hits), e.LastSeen}
		for i := range fila {
			fila[i] = celda(fila[i])
		}
		c.Write(fila)
	}
	c.Flush()
}

// sensor une lo que se sabe de un agente: su senal y su clave
type sensor struct {
	correlator.AgentInfo
	Key      string `json:"key"` // "activa", "anulada" o "" si usa la clave maestra
	KeySince string `json:"key_since"`
}

func (s *servidor) sensores(w http.ResponseWriter, _ *http.Request, _ string) {
	claves, err := db.ListKeys()
	if err != nil {
		falla(w, err)
		return
	}
	l, donde := []sensor{}, map[string]int{}
	for _, a := range correlator.GetAgentStatus() {
		donde[a.AgentID] = len(l)
		l = append(l, sensor{AgentInfo: a})
	}
	lectores := []map[string]string{}
	for _, k := range claves { // primero las activas
		if k.Role != db.RoleAgent {
			if k.RevokedAt == "" {
				lectores = append(lectores, map[string]string{"name": k.Name, "role": string(k.Role), "created_at": k.CreatedAt, "last_used": k.LastUsed})
			}
			continue
		}
		i, hay := donde[k.Name]
		if !hay {
			if k.RevokedAt != "" {
				continue
			}
			i = len(l)
			donde[k.Name] = i
			l = append(l, sensor{AgentInfo: correlator.AgentInfo{AgentID: k.Name, Status: "waiting"}})
		}
		if l[i].Key == "" {
			l[i].Key, l[i].KeySince = "activa", k.CreatedAt
			if k.RevokedAt != "" {
				l[i].Key, l[i].KeySince = "anulada", k.RevokedAt
			}
		}
	}
	enviaJSON(w, map[string]any{"sensores": l, "lectores": lectores, "huella": s.o.Fingerprint})
}

func (s *servidor) creaClave(w http.ResponseWriter, r *http.Request, usuario string) {
	var p struct{ Nombre, Tipo string }
	if !leeJSON(w, r, &p) {
		return
	}
	clave, err := db.CreateKey(p.Nombre, db.Role(p.Tipo))
	if err != nil {
		var v db.InvalidKey
		if errors.As(err, &v) {
			mensaje(w, http.StatusBadRequest, v.Error())
			return
		}
		falla(w, err)
		return
	}
	if err := db.Audit(usuario, "crear clave", fmt.Sprintf("%s (%s)", p.Nombre, p.Tipo)); err != nil {
		falla(w, err)
		return
	}
	enviaJSON(w, map[string]string{"nombre": p.Nombre, "clave": clave, "huella": s.o.Fingerprint})
}

func anulaClave(w http.ResponseWriter, r *http.Request, usuario string) {
	n := r.PathValue("nombre")
	if err := db.RevokeKey(n); err != nil {
		mensaje(w, http.StatusNotFound, "No hay ninguna clave activa con ese nombre.")
		return
	}
	if err := db.Audit(usuario, "anular clave", n); err != nil {
		falla(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

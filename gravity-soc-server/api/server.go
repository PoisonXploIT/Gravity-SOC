package api

import (
	"encoding/json"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"gravity-soc-server/correlator"
	"gravity-soc-server/db"
	"gravity-soc-server/listas"
	"gravity-soc-server/models"
	"gravity-soc-server/reports"
	"gravity-soc-server/web"
)

// Options es lo que la API necesita saber de como esta montado el servidor
type Options struct {
	Fingerprint string // huella del certificado propio, para dar de alta agentes
	Secure      bool   // hay TLS: la cookie de sesion solo viaja cifrada
	Lists       *listas.Gestor
}

type servidor struct {
	o        Options
	entradas *fallos
}

// NewHandler devuelve las rutas de la API y la interfaz. No hay cabeceras
// CORS: ninguna web ajena puede usar la API desde un navegador.
func NewHandler(o Options) http.Handler {
	mux := http.NewServeMux()
	f := &fallos{ahora: time.Now}
	s := &servidor{o: o, entradas: &fallos{ahora: time.Now}}
	s.rutasUI(mux)

	mux.HandleFunc("GET /api/v1/health", handleHealth)
	mux.HandleFunc("POST /api/v1/events", f.exige(db.RoleAgent, handleEvent))
	mux.HandleFunc("GET /api/v1/avisos", f.exige(db.RoleNotify, avisos))
	for ruta, h := range map[string]http.HandlerFunc{
		"/api/v1/stats":             handleStats,
		"/api/v1/correlations":      handleCorrelations,
		"/api/v1/events/recent":     handleRecentEvents,
		"/api/v1/reports/daily":     handleDailyReport,
		"/api/v1/reports/daily.pdf": handleDailyReportPDF,
	} {
		mux.HandleFunc("GET "+ruta, f.exige(db.RoleReader, h))
	}

	interfaz := web.Handler()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			mux.ServeHTTP(w, r)
			return
		}
		interfaz.ServeHTTP(w, r)
	})
}

// NewServer prepara el servidor HTTP con limites de tiempo y tamano, para que
// una conexion lenta o abandonada no ocupe recursos sin fin.
func NewServer(addr string, o Options) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           NewHandler(o),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    16 << 10,
	}
}

func responde(w http.ResponseWriter, codigo int, cuerpo string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(codigo)
	w.Write([]byte(cuerpo))
}

// handleHealth es un endpoint de estado para diagnosticar si L2 esta vivo
func handleHealth(w http.ResponseWriter, _ *http.Request) {
	responde(w, http.StatusOK, `{"status":"up"}`)
}

// handleEvent recibe el JSON enviado por los Agentes L1 (Pi2W / Windows)
func handleEvent(w http.ResponseWriter, r *http.Request) {
	// Limitar tamano del body a 1MB para prevenir DoS
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)

	var event models.Event
	err := json.NewDecoder(r.Body).Decode(&event)
	if err != nil {
		log.Printf("[API] JSON no valido de %q: %v", quien(r).Name, err)
		responde(w, http.StatusBadRequest, `{"error":"invalid json"}`)
		return
	}

	// Un agente solo puede hablar en su nombre: manda el de su clave, diga lo
	// que diga el evento.
	if k := quien(r); k.Role == db.RoleAgent {
		event.AgentID = k.Name
	} else {
		event.AgentID = models.CanonicalAgentID(event.AgentID)
	}
	if event.AgentID == "" || len(event.AgentID) > 128 || event.EventType == "" {
		responde(w, http.StatusBadRequest, `{"error":"missing or invalid fields: agent_id, event_type"}`)
		return
	}
	event.Destination.Domain = models.NormalizeDomain(event.Destination.Domain)
	if delicado[event.EventType] {
		event.Severity = "medium"
	}
	if event.Timestamp.IsZero() {
		event.Timestamp = time.Now().UTC()
	}

	// 1. Guardar en SQLite (omitir heartbeats). Si falla se responde 503 para
	// que el agente lo reintente: decir que todo va bien perderia el evento.
	if event.EventType != "agent_heartbeat" {
		if err := db.InsertEvent(event); err != nil {
			log.Printf("[DB] Error de insercion, se pide reintento: %v", err)
			responde(w, http.StatusServiceUnavailable, `{"error":"event not stored, retry"}`)
			return
		}
	}

	// 2. Pasar el evento por el motor de correlacion
	correlator.ProcessEvent(event)

	w.WriteHeader(http.StatusAccepted) // HTTP 202
}

// handleDailyReport dispara la generacion del reporte PDF bajo demanda
func handleDailyReport(w http.ResponseWriter, r *http.Request) {
	filePath, err := reports.GenerateDailyReport()
	if err != nil {
		log.Printf("[REPORTS] Error generando el informe: %v", err)
		responde(w, http.StatusInternalServerError, `{"error":"report failed"}`)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]string{
		"status":   "success",
		"message":  "Reporte diario generado exitosamente",
		"file":     filePath,
		"download": "/api/v1/reports/daily.pdf",
	})
}

// handleDailyReportPDF genera el informe de hoy y lo devuelve como descarga
func handleDailyReportPDF(w http.ResponseWriter, r *http.Request) {
	hoy := time.Now()
	pdf, err := reports.Build(hoy)
	if err != nil {
		log.Printf("[REPORTS] Error generando el informe: %v", err)
		responde(w, http.StatusInternalServerError, `{"error":"report failed"}`)
		return
	}
	enviaPDF(w, hoy, pdf)
}

func enviaPDF(w http.ResponseWriter, dia time.Time, pdf []byte) {
	w.Header().Set("Content-Type", "application/pdf")
	w.Header().Set("Content-Disposition", `attachment; filename="gravity-informe-`+dia.Format("2006-01-02")+`.pdf"`)
	w.Header().Set("Content-Length", strconv.Itoa(len(pdf)))
	w.Write(pdf)
}

// handleStats devuelve estadisticas diarias en JSON para sec-dashboard
func handleStats(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	stats, err := db.GetDailyStats()
	if err != nil {
		log.Printf("[DB] Error de consulta: %v", err)
		responde(w, http.StatusInternalServerError, `{"error":"db query failed"}`)
		return
	}

	agentStatus := correlator.GetAgentStatus()

	json.NewEncoder(w).Encode(map[string]interface{}{
		"stats":              stats,
		"agents":             agentStatus,
		"correlation_window": correlator.GetCorrelationWindow(),
	})
}

// handleCorrelations devuelve correlaciones confirmadas en JSON
func handleCorrelations(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	// Filtrar por limite query param (default 100)
	limit := 100
	if l := r.URL.Query().Get("limit"); l != "" {
		if n, err := strconv.Atoi(l); err == nil && n > 0 && n <= 1000 {
			limit = n
		}
	}

	matches, err := db.GetDailyCorrelations(limit)
	if err != nil {
		log.Printf("[DB] Error de consulta: %v", err)
		responde(w, http.StatusInternalServerError, `{"error":"db query failed"}`)
		return
	}

	json.NewEncoder(w).Encode(map[string]interface{}{
		"total":        len(matches),
		"correlations": matches,
	})
}

// handleRecentEvents devuelve los ultimos N eventos para sec-dashboard
func handleRecentEvents(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	limit := 50
	if l := r.URL.Query().Get("limit"); l != "" {
		if n, err := strconv.Atoi(l); err == nil && n > 0 && n <= 500 {
			limit = n
		}
	}

	events, err := db.GetRecentEvents(limit)
	if err != nil {
		log.Printf("[DB] Error de consulta: %v", err)
		responde(w, http.StatusInternalServerError, `{"error":"db query failed"}`)
		return
	}

	json.NewEncoder(w).Encode(map[string]interface{}{
		"total":  len(events),
		"events": events,
	})
}

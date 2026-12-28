package api

import (
	"encoding/json"
	"log"
	"net/http"
	"os"
	"strconv"
	"time"

	"gravity-soc-server/correlator"
	"gravity-soc-server/db"
	"gravity-soc-server/models"
	"gravity-soc-server/reports"
)

// NewHandler devuelve las rutas de la API. Usa un mux propio (no el global de
// net/http) para poder probarlas sin abrir un puerto.
func NewHandler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("/api/v1/events", handleEvent)
	mux.HandleFunc("/api/v1/health", handleHealth)
	mux.HandleFunc("/api/v1/reports/daily", handleDailyReport)
	mux.HandleFunc("/api/v1/reports/daily.pdf", handleDailyReportPDF)

	// Rutas para integracion con sec-dashboard / Splunk
	mux.HandleFunc("/api/v1/stats", handleStats)
	mux.HandleFunc("/api/v1/correlations", handleCorrelations)
	mux.HandleFunc("/api/v1/events/recent", handleRecentEvents)

	// CORS basico para sec-dashboard
	mux.HandleFunc("/api/v1/", corsMiddleware)

	return mux
}

// StartServer levanta un servidor HTTP ligero en el puerto especificado
func StartServer(port string) {
	log.Printf("[API] Receptor L2 escuchando en el puerto %s...", port)

	// En produccion usar ListenAndServeTLS para mTLS
	err := http.ListenAndServe(port, NewHandler())
	if err != nil {
		log.Fatalf("Error critico al iniciar el API Server: %v", err)
	}
}

// getAPIKey devuelve la clave configurada via env o vacio (modo abierto)
func getAPIKey() string {
	return os.Getenv("GRAVITY_API_KEY")
}

// authenticate verifica el header X-API-Key contra la clave configurada
func authenticate(r *http.Request) bool {
	key := getAPIKey()
	if key == "" {
		return true // Sin clave configurada = modo abierto (backward compat)
	}
	provided := r.Header.Get("X-API-Key")
	return provided == key
}

// corsMiddleware anade headers CORS para sec-dashboard
func corsMiddleware(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type, X-API-Key")
	w.WriteHeader(http.StatusOK)
}

// handleHealth es un endpoint de estado para diagnosticar si L2 esta vivo
func handleHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.WriteHeader(http.StatusOK)
	w.Write([]byte(`{"status":"up"}`))
}

// handleEvent recibe el JSON enviado por los Agentes L1 (Pi2W / Windows)
func handleEvent(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	// Autenticacion: API key si esta configurada
	if !authenticate(r) {
		log.Printf("[API] Evento rechazado: API key invalida o ausente")
		w.WriteHeader(http.StatusUnauthorized)
		w.Write([]byte(`{"error":"invalid api key"}`))
		return
	}

	defer r.Body.Close()

	// Limitar tamano del body a 1MB para prevenir DoS
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)

	var event models.Event
	err := json.NewDecoder(r.Body).Decode(&event)
	if err != nil {
		log.Printf("Error decodificando evento: %v", err)
		w.WriteHeader(http.StatusBadRequest)
		w.Write([]byte(`{"error":"invalid json"}`))
		return
	}

	// Validacion basica de campos obligatorios
	if event.AgentID == "" || event.EventType == "" {
		w.WriteHeader(http.StatusBadRequest)
		w.Write([]byte(`{"error":"missing required fields: agent_id, event_type"}`))
		return
	}

	event.AgentID = models.CanonicalAgentID(event.AgentID)
	event.Destination.Domain = models.NormalizeDomain(event.Destination.Domain)
	if event.Timestamp.IsZero() {
		event.Timestamp = time.Now().UTC()
	}

	// 1. Guardar en SQLite (omitir heartbeats). Si falla se responde 503 para
	// que el agente lo reintente: decir que todo va bien perderia el evento.
	if event.EventType != "agent_heartbeat" {
		if err := db.InsertEvent(event); err != nil {
			log.Printf("[DB] Error de insercion, se pide reintento: %v", err)
			w.WriteHeader(http.StatusServiceUnavailable)
			w.Write([]byte(`{"error":"event not stored, retry"}`))
			return
		}
	}

	// 2. Pasar el evento por el motor de correlacion
	correlator.ProcessEvent(event)

	if event.EventType != "agent_heartbeat" {
		log.Printf("[API] Evento procesado: agent=%q type=%q domain=%q", event.AgentID, event.EventType, event.Destination.Domain)
	}

	w.WriteHeader(http.StatusAccepted) // HTTP 202
}

// handleDailyReport dispara la generacion del reporte PDF bajo demanda
func handleDailyReport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !authenticate(r) {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}

	filePath, err := reports.GenerateDailyReport()
	if err != nil {
		http.Error(w, "Error al generar informe: "+err.Error(), http.StatusInternalServerError)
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
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !authenticate(r) {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}

	pdf, err := reports.BuildDailyReport()
	if err != nil {
		log.Printf("[REPORTS] Error generando el informe: %v", err)
		http.Error(w, "Error al generar informe", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/pdf")
	w.Header().Set("Content-Disposition", `attachment; filename="gravity-informe-`+time.Now().Format("2006-01-02")+`.pdf"`)
	w.Header().Set("Content-Length", strconv.Itoa(len(pdf)))
	w.Write(pdf)
}

// handleStats devuelve estadisticas diarias en JSON para sec-dashboard
func handleStats(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !authenticate(r) {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Access-Control-Allow-Origin", "*")

	stats, err := db.GetDailyStats()
	if err != nil {
		http.Error(w, `{"error":"db query failed"}`, http.StatusInternalServerError)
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
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !authenticate(r) {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Access-Control-Allow-Origin", "*")

	// Filtrar por limite query param (default 100)
	limit := 100
	if l := r.URL.Query().Get("limit"); l != "" {
		if n, err := strconv.Atoi(l); err == nil && n > 0 && n <= 1000 {
			limit = n
		}
	}

	matches, err := db.GetDailyCorrelations(limit)
	if err != nil {
		http.Error(w, `{"error":"db query failed"}`, http.StatusInternalServerError)
		return
	}

	json.NewEncoder(w).Encode(map[string]interface{}{
		"total":        len(matches),
		"correlations": matches,
	})
}

// handleRecentEvents devuelve los ultimos N eventos para sec-dashboard
func handleRecentEvents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !authenticate(r) {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Access-Control-Allow-Origin", "*")

	limit := 50
	if l := r.URL.Query().Get("limit"); l != "" {
		if n, err := strconv.Atoi(l); err == nil && n > 0 && n <= 500 {
			limit = n
		}
	}

	events, err := db.GetRecentEvents(limit)
	if err != nil {
		http.Error(w, `{"error":"db query failed"}`, http.StatusInternalServerError)
		return
	}

	json.NewEncoder(w).Encode(map[string]interface{}{
		"total":  len(events),
		"events": events,
	})
}

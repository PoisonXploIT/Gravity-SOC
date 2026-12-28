package correlator

import (
	"log"
	"os"
	"sort"
	"strconv"
	"sync"
	"time"

	"gravity-soc-server/db"
	"gravity-soc-server/models"
	"gravity-soc-server/webhook"
)

const (
	limiteCallado = 60 * time.Second // sin senal: callado
	limiteCaido   = 5 * time.Minute  // sin senal: caido
	guardarAgente = 15 * time.Second // cada cuanto se escribe la senal en disco
	maxConsultas  = 20000            // consultas DNS recordadas a la vez
)

// Estados de un sensor
const (
	EnLinea = "online"
	Callado = "silent"
	Caido   = "down"
)

// AgentInfo es el estado de un sensor para la API
type AgentInfo struct {
	AgentID   string    `json:"agent_id"`
	OS        string    `json:"os"`
	Hostname  string    `json:"hostname"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
	Status    string    `json:"status"`
	Silent    bool      `json:"silent"`
}

type agente struct {
	db.Agent
	guardado time.Time
	avisado  string // ultimo estado escrito en el registro
}

type consulta struct {
	evento models.Event
	caduca time.Time
}

// Engine cruza las alertas DNS de los sensores de borde con las consultas DNS
// de los equipos Windows, en cualquier orden de llegada, y vigila que los
// sensores sigan vivos.
type Engine struct {
	ventana   time.Duration
	agrupar   time.Duration
	ahora     func() time.Time
	guardar   func(db.CorrelationRecord, time.Duration) (bool, error)
	anotar    func(db.Agent) error
	notificar func(webhook.Alert)

	mu         sync.Mutex
	alertas    map[string]time.Time  // dominio -> caducidad
	consultas  map[string][]consulta // dominio -> consultas aun sin alerta
	nConsultas int
	agentes    map[string]*agente
}

func nuevoEngine(ventana, agrupar time.Duration) *Engine {
	return &Engine{
		ventana:   ventana,
		agrupar:   agrupar,
		ahora:     time.Now,
		guardar:   db.SaveCorrelation,
		anotar:    db.SaveAgent,
		notificar: func(webhook.Alert) {},
		alertas:   make(map[string]time.Time),
		consultas: make(map[string][]consulta),
		agentes:   make(map[string]*agente),
	}
}

var motor = func() *Engine {
	e := nuevoEngine(duracion("GRAVITY_CORRELATION_WINDOW", 10*time.Second), duracion("GRAVITY_DEDUP_WINDOW", time.Hour))
	e.notificar = webhook.NewSender().Send
	return e
}()

func duracion(variable string, defecto time.Duration) time.Duration {
	v := os.Getenv(variable)
	if v == "" {
		return defecto
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		log.Printf("[CONFIG] %s=%q no es valida, se usa %s", variable, v, defecto)
		return defecto
	}
	return d
}

// GetCorrelationWindow devuelve la ventana configurada (para API)
func GetCorrelationWindow() string { return motor.ventana.String() }

// GetAgentStatus devuelve el estado de todos los agentes conocidos (para API)
func GetAgentStatus() []AgentInfo { return motor.Agents() }

// ProcessEvent evalua un evento recien llegado
func ProcessEvent(event models.Event) { motor.Process(event) }

// LoadAgents recupera los sensores conocidos antes de un reinicio, para que
// uno que ya no vuelva se vea como caido y no como si nunca hubiera existido.
func LoadAgents() error { return motor.cargar(db.GetAgents) }

func (e *Engine) cargar(leer func() ([]db.Agent, error)) error {
	lista, err := leer()
	if err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, a := range lista {
		if _, hay := e.agentes[a.ID]; !hay {
			e.agentes[a.ID] = &agente{Agent: a, guardado: a.LastSeen, avisado: EnLinea}
		}
	}
	return nil
}

func estado(sinSenal time.Duration) string {
	switch {
	case sinSenal > limiteCaido:
		return Caido
	case sinSenal > limiteCallado:
		return Callado
	}
	return EnLinea
}

// Agents devuelve los sensores ordenados por nombre
func (e *Engine) Agents() []AgentInfo {
	e.mu.Lock()
	defer e.mu.Unlock()
	ahora := e.ahora()
	lista := make([]AgentInfo, 0, len(e.agentes))
	for _, a := range e.agentes {
		s := estado(ahora.Sub(a.LastSeen))
		lista = append(lista, AgentInfo{AgentID: a.ID, OS: a.OS, Hostname: a.Hostname, FirstSeen: a.FirstSeen,
			LastSeen: a.LastSeen, Status: s, Silent: s != EnLinea})
	}
	sort.Slice(lista, func(i, j int) bool { return lista[i].AgentID < lista[j].AgentID })
	return lista
}

// senal apunta que un sensor sigue vivo
func (e *Engine) senal(ev models.Event) {
	e.mu.Lock()
	ahora := e.ahora()
	a, hay := e.agentes[ev.AgentID]
	if !hay {
		a = &agente{Agent: db.Agent{ID: ev.AgentID, FirstSeen: ahora}, avisado: EnLinea}
		e.agentes[ev.AgentID] = a
	}
	if a.avisado != EnLinea {
		log.Printf("[SENSORES] '%s' vuelve a responder tras %v", a.ID, ahora.Sub(a.LastSeen).Round(time.Second))
		a.avisado = EnLinea
	}
	a.LastSeen = ahora
	a.OS = ev.OS
	if ev.Source.Hostname != "" {
		a.Hostname = ev.Source.Hostname
	}
	escribir := ahora.Sub(a.guardado) >= guardarAgente
	if escribir {
		a.guardado = ahora
	}
	copia := a.Agent
	e.mu.Unlock()

	if escribir {
		if err := e.anotar(copia); err != nil {
			log.Printf("[SENSORES] No se pudo guardar la senal de '%s': %v", copia.ID, err)
		}
	}
}

// Process evalua un evento recien llegado
func (e *Engine) Process(ev models.Event) {
	ev.AgentID = models.CanonicalAgentID(ev.AgentID)
	e.senal(ev)
	if ev.EventType == "agent_heartbeat" {
		return
	}
	dominio := models.NormalizeDomain(ev.Destination.Domain)
	if dominio == "" {
		return
	}
	ev.Destination.Domain = dominio

	var confirmadas []models.Event
	e.mu.Lock()
	ahora := e.ahora()
	switch {
	case ev.EventType == "dns_alert" && (ev.Severity == "high" || ev.Severity == "critical"):
		e.alertas[dominio] = ahora.Add(e.ventana)
		// Consultas que llegaron antes que la alerta
		for _, c := range e.consultas[dominio] {
			if ahora.Before(c.caduca) {
				confirmadas = append(confirmadas, c.evento)
			}
		}
		e.nConsultas -= len(e.consultas[dominio])
		delete(e.consultas, dominio)
	case ev.EventType == "network_dns" && ev.OS == "windows":
		if ahora.Before(e.alertas[dominio]) {
			confirmadas = append(confirmadas, ev)
		} else if e.nConsultas < maxConsultas {
			e.consultas[dominio] = append(e.consultas[dominio], consulta{ev, ahora.Add(e.ventana)})
			e.nConsultas++
		} else {
			log.Printf("[CORRELATOR] Demasiadas consultas DNS a la vez: no se recuerda %s", dominio)
		}
	}
	e.mu.Unlock()

	for _, c := range confirmadas {
		e.confirmar(c)
	}
}

// confirmar guarda la amenaza y avisa solo la primera vez
func (e *Engine) confirmar(ev models.Event) {
	cuando := e.ahora().UTC()
	nueva, err := e.guardar(db.CorrelationRecord{
		Timestamp:    cuando,
		Domain:       ev.Destination.Domain,
		EndpointHost: ev.Source.Hostname,
		EndpointIP:   ev.Source.IP,
		ProcessName:  ev.Process.Name,
		ProcessGUID:  ev.Process.ProcessGuid,
		AgentID:      ev.AgentID,
	}, e.agrupar)
	if err != nil {
		// Mejor un aviso repetido que uno perdido
		log.Printf("[CORRELATOR] Error guardando la amenaza en DB: %v", err)
		nueva = true
	}
	if !nueva {
		return
	}
	log.Printf("[ALERTA L2] dominio=%q equipo=%q ip=%q proceso=%q", ev.Destination.Domain, ev.Source.Hostname, ev.Source.IP, ev.Process.Name)
	equipo := ev.Source.Hostname
	if equipo == "" {
		equipo = ev.AgentID
	}
	donde := equipo
	if ev.Source.IP != "" {
		donde += " (" + ev.Source.IP + ")"
	}
	e.notificar(webhook.Alert{
		AlertType: "consolidated_dns_correlation",
		Domain:    ev.Destination.Domain,
		Endpoint:  donde,
		Process:   ev.Process.Name,
		Severity:  "critical",
		Timestamp: cuando.Format(time.RFC3339),
		Text:      "Gravity SOC: " + equipo + " ha consultado el dominio malicioso " + ev.Destination.Domain,
	})
}

func (e *Engine) limpiar() {
	e.mu.Lock()
	defer e.mu.Unlock()
	ahora := e.ahora()
	for d, caduca := range e.alertas {
		if !ahora.Before(caduca) {
			delete(e.alertas, d)
		}
	}
	for d, lista := range e.consultas {
		// Estan en orden de llegada: basta con quitar las primeras
		i := 0
		for i < len(lista) && !ahora.Before(lista[i].caduca) {
			i++
		}
		e.nConsultas -= i
		if i == len(lista) {
			delete(e.consultas, d)
		} else if i > 0 {
			e.consultas[d] = append([]consulta(nil), lista[i:]...)
		}
	}
}

// vigilar escribe en el registro los sensores que cambian a callado o caido
func (e *Engine) vigilar() {
	for _, a := range e.Agents() {
		e.mu.Lock()
		cambia := a.Status != EnLinea && e.agentes[a.AgentID].avisado != a.Status
		if cambia {
			e.agentes[a.AgentID].avisado = a.Status
		}
		e.mu.Unlock()
		if cambia {
			log.Printf("[SENSORES] ALERTA: '%s' esta %s desde %s", a.AgentID,
				map[string]string{Callado: "callado", Caido: "caido"}[a.Status], a.LastSeen.Local().Format("02/01 15:04:05"))
		}
	}
}

// CleanupCache limpia entradas antiguas periodicamente
func CleanupCache() {
	for range time.Tick(2 * time.Second) {
		motor.limpiar()
	}
}

// StartWatchdog monitoriza caidas de agentes
func StartWatchdog() {
	for range time.Tick(15 * time.Second) {
		motor.vigilar()
	}
}

// StartRetentionJob purga cada hora los eventos antiguos
func StartRetentionJob() {
	dias := 30
	if d := os.Getenv("GRAVITY_RETENTION_DAYS"); d != "" {
		if n, err := strconv.Atoi(d); err == nil && n > 0 {
			dias = n
		} else {
			log.Printf("[CONFIG] GRAVITY_RETENTION_DAYS=%q no es valida, se usa %d", d, dias)
		}
	}
	runRetention(dias)
	for range time.Tick(time.Hour) {
		runRetention(dias)
	}
}

func runRetention(days int) {
	deleted, err := db.PurgeOldEvents(days)
	if err != nil {
		log.Printf("[RETENTION] Error en purga: %v", err)
		return
	}
	if deleted > 0 {
		log.Printf("[RETENTION] %d registros purgados (> %d dias)", deleted, days)
	}
}

package correlator

import (
	"log"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"gravity-soc-server/db"
	"gravity-soc-server/models"
	"gravity-soc-server/reglas"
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

// aviso es una alerta de un sensor de red, valida hasta que caduca
type aviso struct {
	sensor string
	caduca time.Time
}

// amenaza es un evento confirmado y quien dice que es malicioso
type amenaza struct {
	evento  models.Event
	fuentes []string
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
	marcas    func(dominio string) []string // listas en las que esta un dominio
	programas *reglas.Motor                 // nil si las reglas estan apagadas
	guardarP  func(db.ProgramAlert, time.Duration) (int64, bool, error)

	mu         sync.Mutex
	propios    map[string]string     // dominio -> "permitido" o "vigilado"
	alertas    map[string]aviso      // dominio -> aviso vivo de un sensor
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
		marcas:    func(string) []string { return nil },
		guardarP:  db.SaveProgramAlert,
		alertas:   make(map[string]aviso),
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

// UseLists conecta las listas de dominios maliciosos
func UseLists(buscar func(string) []string) {
	motor.mu.Lock()
	defer motor.mu.Unlock()
	motor.marcas = buscar
}

// LoadDomains lee los dominios permitidos y vigilados por el usuario
func LoadDomains() error {
	l, err := db.ListDomains()
	if err != nil {
		return err
	}
	m := make(map[string]string, len(l))
	for _, d := range l {
		m[d.Name] = d.Kind
	}
	motor.mu.Lock()
	defer motor.mu.Unlock()
	motor.propios = m
	return nil
}

// Review busca en los eventos ya guardados dominios que ahora estan en las
// listas. Muchos se publican horas despues de empezar a usarse.
func Review() { motor.repasar(db.SeenDomains, db.Sightings, db.SavePast) }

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
	e.senal(ev)
	if ev.EventType == "agent_heartbeat" {
		return
	}
	e.mirarPrograma(ev)
	dominio := models.NormalizeDomain(ev.Destination.Domain)
	if dominio == "" {
		return
	}
	ev.Destination.Domain = dominio

	var confirmadas []amenaza
	e.mu.Lock()
	fuentes, permitido := e.juzgar(dominio)
	if permitido {
		e.mu.Unlock()
		return
	}
	ahora := e.ahora()
	switch ev.EventType {
	case "dns_alert":
		if ev.Severity != "high" && ev.Severity != "critical" {
			break
		}
		e.alertas[dominio] = aviso{ev.AgentID, ahora.Add(e.ventana)}
		// Consultas que llegaron antes que la alerta
		for _, c := range e.consultas[dominio] {
			if ahora.Before(c.caduca) {
				confirmadas = append(confirmadas, amenaza{c.evento, []string{"Sensor " + ev.AgentID}})
			}
		}
		e.nConsultas -= len(e.consultas[dominio])
		delete(e.consultas, dominio)
	case "network_dns", "network_connection":
		if a := e.alertas[dominio]; ahora.Before(a.caduca) && ev.OS == "windows" && ev.EventType == "network_dns" {
			fuentes = append(fuentes, "Sensor "+a.sensor)
		}
		if len(fuentes) > 0 {
			confirmadas = append(confirmadas, amenaza{ev, fuentes})
		} else if ev.OS != "windows" || ev.EventType != "network_dns" {
			break
		} else if e.nConsultas < maxConsultas {
			e.consultas[dominio] = append(e.consultas[dominio], consulta{ev, ahora.Add(e.ventana)})
			e.nConsultas++
		} else {
			log.Printf("[CORRELATOR] Demasiadas consultas DNS a la vez: no se recuerda %q", dominio)
		}
	}
	e.mu.Unlock()

	for _, c := range confirmadas {
		e.confirmar(c)
	}
}

// juzgar dice quien considera malicioso un dominio. Lo que decide el usuario
// manda sobre las listas, y entre dos decisiones suyas, la mas concreta.
func (e *Engine) juzgar(dominio string) (fuentes []string, permitido bool) {
	for d := dominio; d != ""; {
		switch e.propios[d] {
		case "permitido":
			return nil, true
		case "vigilado":
			return append([]string{"Tu lista"}, e.marcas(dominio)...), false
		}
		_, d, _ = strings.Cut(d, ".")
	}
	return e.marcas(dominio), false
}

const (
	repaso    = 7 * 24 * time.Hour
	maxAvisos = 20 // avisos por repaso: el primero puede encontrar muchas
)

func (e *Engine) repasar(vistos func() ([]string, error), quien func(string, time.Time) ([]db.Sighting, error), guardar func(db.Sighting, time.Duration) (bool, error)) {
	l, err := vistos()
	if err != nil {
		log.Printf("[REPASO] No se pueden leer los eventos: %v", err)
		return
	}
	nuevas := 0
	for _, d := range l {
		e.mu.Lock()
		fuentes, _ := e.juzgar(d)
		e.mu.Unlock()
		if len(fuentes) == 0 {
			continue
		}
		casos, err := quien(d, e.ahora().Add(-repaso))
		if err != nil {
			log.Printf("[REPASO] No se pueden leer los eventos de %q: %v", d, err)
			return
		}
		for _, c := range casos {
			c.Sources = fuentes
			nueva, err := guardar(c, e.agrupar)
			if err != nil {
				log.Printf("[REPASO] No se puede guardar la amenaza %q: %v", d, err)
				return
			}
			if !nueva {
				continue
			}
			if nuevas++; nuevas <= maxAvisos {
				e.avisar(c.CorrelationRecord)
			}
		}
	}
	if nuevas > 0 {
		log.Printf("[REPASO] %d amenazas encontradas en eventos anteriores", nuevas)
	}
}

// confirmar guarda la amenaza y avisa solo la primera vez
func (e *Engine) confirmar(a amenaza) {
	ev, cuando := a.evento, e.ahora().UTC()
	// Lo que llega tarde desde la cola de un agente cuenta en su hora real
	if !ev.Timestamp.IsZero() && ev.Timestamp.Before(cuando) {
		cuando = ev.Timestamp.UTC()
	}
	c := db.CorrelationRecord{
		Timestamp:    cuando,
		Domain:       ev.Destination.Domain,
		EndpointHost: ev.Source.Hostname,
		EndpointIP:   ev.Source.IP,
		ProcessName:  ev.Process.Name,
		ProcessGUID:  ev.Process.ProcessGuid,
		AgentID:      ev.AgentID,
		Sources:      a.fuentes,
	}
	nueva, err := e.guardar(c, e.agrupar)
	if err != nil {
		// Mejor un aviso repetido que uno perdido
		log.Printf("[CORRELATOR] Error guardando la amenaza en DB: %v", err)
		nueva = true
	}
	if nueva {
		e.avisar(c)
	}
}

func (e *Engine) avisar(c db.CorrelationRecord) {
	fuentes := strings.Join(c.Sources, ", ")
	log.Printf("[ALERTA L2] dominio=%q equipo=%q ip=%q proceso=%q segun=%q", c.Domain, c.EndpointHost, c.EndpointIP, c.ProcessName, fuentes)
	equipo := c.EndpointHost
	if equipo == "" {
		equipo = c.AgentID
	}
	donde := equipo
	if c.EndpointIP != "" {
		donde += " (" + c.EndpointIP + ")"
	}
	e.notificar(webhook.Alert{
		AlertType: "consolidated_dns_correlation",
		Domain:    c.Domain,
		Endpoint:  donde,
		Process:   c.ProcessName,
		Severity:  "critical",
		Sources:   fuentes,
		Timestamp: c.Timestamp.UTC().Format(time.RFC3339),
		Text:      "Gravity SOC: " + donde + " ha consultado el dominio malicioso " + c.Domain + ", segun " + fuentes,
	})
}

func (e *Engine) limpiar() {
	e.mu.Lock()
	defer e.mu.Unlock()
	ahora := e.ahora()
	for d, a := range e.alertas {
		if !ahora.Before(a.caduca) {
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

// StartRetentionJob borra cada hora lo que ha cumplido su plazo y vigila cada
// minuto que la base de datos no pase de su tope
func StartRetentionJob() {
	for minuto := 0; ; minuto++ {
		if minuto%60 == 0 {
			if n, err := db.Purgar(); err != nil {
				log.Printf("[RETENTION] Error en purga: %v", err)
			} else if n > 0 {
				log.Printf("[RETENTION] %d lineas de eventos purgadas por antiguedad", n)
			}
		}
		if n, err := db.Recortar(); err != nil {
			log.Printf("[ESPACIO] No se puede recortar la base de datos: %v", err)
		} else if n > 0 {
			log.Printf("[ESPACIO] Cerca del tope de %d MB: borradas las %d lineas mas antiguas de detalle", db.PoliticaActual().TopeMB, n)
		}
		time.Sleep(time.Minute)
	}
}

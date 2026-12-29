package correlator

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"gravity-soc-server/db"
	"gravity-soc-server/models"
	"gravity-soc-server/reglas"
	"gravity-soc-server/webhook"
)

// UseRules pone en marcha las reglas sobre programas
func UseRules(activas, sensibilidad string) error {
	if strings.EqualFold(activas, "off") {
		log.Printf("[REGLAS] AVISO: apagadas (GRAVITY_REGLAS=off). Solo se vigilan dominios")
		return nil
	}
	umbral := reglas.Media
	switch strings.ToLower(sensibilidad) {
	case "", "normal":
	case "alta":
		umbral = 40
	default:
		return fmt.Errorf("GRAVITY_SENSIBILIDAD=%q no es valida: usa normal o alta", sensibilidad)
	}
	m := reglas.Nuevo(umbral)
	vistos, err := db.KnownPrograms()
	if err != nil {
		return err
	}
	for equipo, l := range vistos {
		m.Recordar(equipo, l)
	}
	motor.mu.Lock()
	motor.programas = m
	motor.mu.Unlock()
	log.Printf("[REGLAS] %d comportamientos vigilados, se avisa desde %d puntos", len(reglas.Todas()), umbral)
	return LoadExceptions()
}

// RulesThreshold es desde cuantos puntos se avisa; 0 si las reglas estan apagadas
func RulesThreshold() int {
	motor.mu.Lock()
	defer motor.mu.Unlock()
	if motor.programas == nil {
		return 0
	}
	return motor.programas.Umbral
}

// LoadExceptions lee lo que el usuario ha dado por normal
func LoadExceptions() error {
	l, err := db.ListExceptions()
	if err != nil {
		return err
	}
	x := make([]reglas.Excepcion, len(l))
	for i, e := range l {
		x[i] = reglas.Excepcion{Huella: e.Signature, Reglas: e.Rules}
	}
	motor.mu.Lock()
	defer motor.mu.Unlock()
	if motor.programas != nil {
		motor.programas.Excusar(x)
	}
	return nil
}

func (e *Engine) mirarPrograma(ev models.Event) {
	e.mu.Lock()
	m := e.programas
	e.mu.Unlock()
	if m == nil {
		return
	}
	c := m.Evaluar(ev)
	if c == nil {
		return
	}
	detalle, err := json.Marshal(c)
	if err != nil {
		log.Printf("[REGLAS] %v", err)
		return
	}
	a := db.ProgramAlert{ID: c.Alerta, First: c.Inicio, Last: c.Ultimo, Title: c.Titulo(), Severity: reglas.Gravedad(c.Puntos), AgentID: c.AgentID,
		Host: c.Equipo, Process: c.Programa, ProcessGUID: c.Guid, Signature: c.Huella, Detail: string(detalle)}
	id, nueva, err := e.guardarP(a, e.agrupar)
	if err != nil {
		// Mejor un aviso repetido que uno perdido
		log.Printf("[REGLAS] Error guardando la alerta en DB: %v", err)
		nueva = true
	}
	empeora := m.Apunta(c, id) && c.Alerta != 0
	if !nueva && !empeora {
		return
	}
	log.Printf("[ALERTA L2] %q gravedad=%s equipo=%q proceso=%q puntos=%d", a.Title, a.Severity, a.Host, a.Process, c.Puntos)
	if a.Severity == "media" { // se ve en la interfaz, pero no interrumpe a nadie
		return
	}
	equipo := a.Host
	if equipo == "" {
		equipo = a.AgentID
	}
	var porque []string
	for _, i := range c.Indicios {
		porque = append(porque, i.Nombre)
	}
	e.notificar(webhook.Alert{AlertType: "program_behavior", Endpoint: equipo, Process: a.Process, Severity: map[string]string{"alta": "high", "critica": "critical"}[a.Severity],
		Sources: strings.Join(porque, ", "), Timestamp: c.Ultimo.UTC().Format(time.RFC3339),
		Text: "Gravity SOC: " + a.Title + " en " + equipo + " (" + strings.Join(c.Cadena, " → ") + ")"})
}

// ErrNoEsPrograma indica que esa alerta no viene de una regla
var ErrNoEsPrograma = errors.New("esa alerta no es de un programa")

// Excuse da por normal lo que explica una alerta
func Excuse(id int64, nota, usuario string) (int, error) {
	a, _, _, err := db.GetAlert(id)
	if err != nil {
		return 0, err
	}
	r := db.RulesOf(a)
	if a.Kind != "programa" || a.Signature == "" || len(r) == 0 {
		return 0, ErrNoEsPrograma
	}
	n, err := db.AddException(db.Exception{Signature: a.Signature, Rules: r, Program: a.Process, Title: a.Title, Note: nota, User: usuario})
	return n, errors.Join(err, LoadExceptions())
}

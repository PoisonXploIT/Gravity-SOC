package db

import (
	"fmt"
	"strconv"
	"time"
)

// Politica dice cuanto se guarda y durante cuanto tiempo
type Politica struct {
	Modo    string // "personal" o "empresa"
	Detalle int    // dias que se guarda cada evento con todos sus campos
	Red     int    // dias para consultas DNS, conexiones y eventos graves
	Alertas int    // dias para alertas, sus pruebas y los informes
	TopeMB  int    // tamano maximo de la base de datos; 0, sin tope
	Agrupar bool   // los eventos identicos seguidos ocupan una sola linea
}

// Los dos modos. En un equipo personal lo que manda es el sitio; en una
// empresa, no perder nada que haga falta despues en una investigacion.
var modos = map[string]Politica{
	"personal": {Modo: "personal", Detalle: 1, Red: 7, Alertas: 90, TopeMB: 200, Agrupar: true},
	"empresa":  {Modo: "empresa", Detalle: 365, Red: 365, Alertas: 1095},
}

var politica = modos["personal"]

// Usar cambia la politica en vigor
func Usar(p Politica) { politica = p }

// PoliticaActual devuelve la politica en vigor
func PoliticaActual() Politica { return politica }

// LeerPolitica la saca de la configuracion. Un valor que no se entiende es un
// error y no "lo de siempre": aqui equivocarse borra datos.
func LeerPolitica(getenv func(string) string) (Politica, error) {
	modo := getenv("GRAVITY_MODE")
	if modo == "" {
		modo = "personal"
	}
	p, hay := modos[modo]
	if !hay {
		return p, fmt.Errorf("GRAVITY_MODE=%q no es valido: usa personal o empresa", modo)
	}
	entero := func(variable string, minimo int, poner func(int)) error {
		v := getenv(variable)
		if v == "" {
			return nil
		}
		n, err := strconv.Atoi(v)
		if err != nil || n < minimo || n > 1_000_000 {
			return fmt.Errorf("%s=%q no es valido: tiene que ser un numero desde %d", variable, v, minimo)
		}
		poner(n)
		return nil
	}
	if err := entero("GRAVITY_RETENTION_DAYS", 1, func(n int) { p.Detalle, p.Red, p.Alertas = n, max(n, p.Red), max(n, p.Alertas) }); err != nil {
		return p, err
	}
	if err := entero("GRAVITY_ALERT_DAYS", 1, func(n int) { p.Alertas = max(n, p.Red, p.Detalle) }); err != nil {
		return p, err
	}
	if err := entero("GRAVITY_DB_MAX_MB", 0, func(n int) { p.TopeMB = n }); err != nil {
		return p, err
	}
	if p.TopeMB > 0 && p.TopeMB < 20 {
		return p, fmt.Errorf("GRAVITY_DB_MAX_MB=%d es muy poco: el minimo es 20, o 0 para no poner tope", p.TopeMB)
	}
	return p, nil
}

func (p Politica) String() string {
	tope := "sin tope de tamano"
	if p.TopeMB > 0 {
		tope = fmt.Sprintf("tope de %d MB", p.TopeMB)
	}
	return fmt.Sprintf("modo %s: detalle %d dias, red %d dias, alertas e informes %d dias, %s", p.Modo, p.Detalle, p.Red, p.Alertas, tope)
}

func haceDias(n int) time.Time { return time.Now().AddDate(0, 0, -n) }

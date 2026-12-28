package correlator

import (
	"errors"
	"io"
	"log"
	"os"
	"slices"
	"testing"
	"time"

	"gravity-soc-server/db"
	"gravity-soc-server/models"
	"gravity-soc-server/webhook"
)

func TestMain(m *testing.M) {
	log.SetOutput(io.Discard)
	os.Exit(m.Run())
}

type banco struct {
	*Engine
	reloj     time.Time
	guardadas []db.CorrelationRecord
	avisos    []webhook.Alert
	senales   int
	errDB     error
}

func nuevoBanco() *banco {
	b := &banco{Engine: nuevoEngine(10*time.Second, time.Hour), reloj: time.Now()}
	b.ahora = func() time.Time { return b.reloj }
	b.guardar = func(c db.CorrelationRecord, _ time.Duration) (bool, error) {
		if b.errDB != nil {
			return false, b.errDB
		}
		nueva := true
		for _, g := range b.guardadas {
			nueva = nueva && g.Domain != c.Domain
		}
		b.guardadas = append(b.guardadas, c)
		return nueva, nil
	}
	b.anotar = func(db.Agent) error { b.senales++; return nil }
	b.notificar = func(a webhook.Alert) { b.avisos = append(b.avisos, a) }
	return b
}

func alerta(d string) models.Event {
	return models.Event{AgentID: "pi", OS: "linux", EventType: "dns_alert", Severity: "high", Destination: models.Destination{Domain: d}}
}

func consultaDe(equipo, d string) models.Event {
	return models.Event{AgentID: "sensor-windows-" + equipo, OS: "windows", EventType: "network_dns", Severity: "medium",
		Source: models.Source{Hostname: equipo}, Destination: models.Destination{Domain: d}}
}

func (b *banco) quiero(t *testing.T, guardadas, avisos int) {
	t.Helper()
	if len(b.guardadas) != guardadas || len(b.avisos) != avisos {
		t.Errorf("guardadas %d y avisos %d; se esperaban %d y %d", len(b.guardadas), len(b.avisos), guardadas, avisos)
	}
}

func TestCorrelacionaEnLosDosOrdenes(t *testing.T) {
	a, c := alerta("malo.invalid"), consultaDe("PC", "MALO.invalid.")
	for nombre, orden := range map[string][2]models.Event{"alerta primero": {a, c}, "consulta primero": {c, a}} {
		t.Run(nombre, func(t *testing.T) {
			b := nuevoBanco()
			b.Process(orden[0])
			b.reloj = b.reloj.Add(9 * time.Second)
			b.Process(orden[1])
			b.quiero(t, 1, 1)
			if b.guardadas[0].EndpointHost != "PC" || b.guardadas[0].Domain != "malo.invalid" {
				t.Errorf("guardada: %+v", b.guardadas[0])
			}

			tarde := nuevoBanco()
			tarde.Process(orden[0])
			tarde.reloj = tarde.reloj.Add(11 * time.Second)
			tarde.Process(orden[1])
			tarde.quiero(t, 0, 0)
		})
	}
}

func TestAlertaEncuentraTodosLosEquipos(t *testing.T) {
	b := nuevoBanco()
	b.Process(consultaDe("PC1", "malo.invalid"))
	b.Process(consultaDe("PC2", "malo.invalid"))
	b.Process(consultaDe("PC3", "bueno.invalid"))
	b.Process(alerta("malo.invalid"))
	b.quiero(t, 2, 1)
	// Una segunda alerta no vuelve a contar las mismas consultas
	b.Process(alerta("malo.invalid"))
	b.quiero(t, 2, 1)
}

func TestSoloAvisaLaPrimeraVez(t *testing.T) {
	b := nuevoBanco()
	b.Process(alerta("malo.invalid"))
	for i := 0; i < 3; i++ {
		b.Process(consultaDe("PC", "malo.invalid"))
	}
	b.quiero(t, 3, 1)
}

func TestAvisaAunqueFalleLaDB(t *testing.T) {
	b := nuevoBanco()
	b.errDB = errors.New("disco lleno")
	b.Process(alerta("malo.invalid"))
	b.Process(consultaDe("PC", "malo.invalid"))
	b.quiero(t, 0, 1)
}

func TestNoCorrelacionaLoQueNoDebe(t *testing.T) {
	b := nuevoBanco()
	leve := alerta("leve.invalid")
	leve.Severity = "info"
	b.Process(leve)
	b.Process(consultaDe("PC", "leve.invalid"))
	vacia := alerta("")
	b.Process(vacia)
	b.Process(consultaDe("PC", ""))
	b.quiero(t, 0, 0)
}

func (b *banco) lista(dominios ...string) {
	b.marcas = func(d string) []string {
		if slices.Contains(dominios, d) {
			return []string{"Lista"}
		}
		return nil
	}
}

func TestDetectaConListasSinOtroSensor(t *testing.T) {
	b := nuevoBanco()
	b.lista("malo.invalid")
	hace := b.reloj.Add(-3 * time.Hour)
	c := consultaDe("PC", "Malo.invalid.")
	c.Timestamp = hace // llega tarde desde la cola
	b.Process(c)
	b.Process(consultaDe("PC", "bueno.invalid"))
	b.quiero(t, 1, 1)
	if g := b.guardadas[0]; !g.Timestamp.Equal(hace) || !slices.Equal(g.Sources, []string{"Lista"}) || b.avisos[0].Sources != "Lista" {
		t.Errorf("guardada: %+v, aviso: %+v", g, b.avisos[0])
	}

	pi := models.Event{AgentID: "pi", OS: "linux", EventType: "network_dns", Source: models.Source{IP: "192.0.2.7"}, Destination: models.Destination{Domain: "malo.invalid"}}
	b.Process(pi)
	conexion := consultaDe("PC", "malo.invalid")
	conexion.EventType = "network_connection"
	b.Process(conexion)
	if len(b.guardadas) != 3 {
		t.Errorf("Pi-hole y conexiones: %d guardadas, se esperaban 3", len(b.guardadas))
	}
}

func TestListaYSensorEsUnaSolaVez(t *testing.T) {
	b := nuevoBanco()
	b.lista("malo.invalid")
	b.Process(alerta("malo.invalid"))
	b.Process(consultaDe("PC", "malo.invalid"))
	b.Process(alerta("malo.invalid"))
	b.quiero(t, 1, 1)
	if !slices.Equal(b.guardadas[0].Sources, []string{"Lista", "Sensor pi"}) {
		t.Errorf("fuentes: %v", b.guardadas[0].Sources)
	}
}

func TestMandaLoQueDecideElUsuario(t *testing.T) {
	b := nuevoBanco()
	b.lista("a.sitio.invalid", "b.sitio.invalid")
	b.propios = map[string]string{"sitio.invalid": "permitido", "b.sitio.invalid": "vigilado", "mio.invalid": "vigilado"}
	b.Process(consultaDe("PC", "a.sitio.invalid"))
	b.Process(alerta("a.sitio.invalid"))
	b.Process(consultaDe("PC", "a.sitio.invalid"))
	b.quiero(t, 0, 0)
	b.Process(consultaDe("PC", "b.sitio.invalid"))
	b.Process(consultaDe("PC", "x.mio.invalid"))
	b.quiero(t, 2, 2)
	if f := b.guardadas[0].Sources; !slices.Equal(f, []string{"Tu lista", "Lista"}) {
		t.Errorf("fuentes: %v", f)
	}
}

func TestLaMemoriaSeVacia(t *testing.T) {
	b := nuevoBanco()
	b.Process(alerta("a.invalid"))
	b.Process(consultaDe("PC", "b.invalid"))
	b.reloj = b.reloj.Add(5 * time.Second)
	b.Process(consultaDe("PC", "b.invalid"))
	b.reloj = b.reloj.Add(6 * time.Second)
	b.limpiar()
	if len(b.alertas) != 0 || len(b.consultas["b.invalid"]) != 1 || b.nConsultas != 1 {
		t.Errorf("quedan %d alertas, %d consultas, contador %d", len(b.alertas), len(b.consultas["b.invalid"]), b.nConsultas)
	}
	b.reloj = b.reloj.Add(10 * time.Second)
	b.limpiar()
	if len(b.consultas) != 0 || b.nConsultas != 0 {
		t.Errorf("quedan %d dominios, contador %d", len(b.consultas), b.nConsultas)
	}
}

func TestSensorCaidoSigueEnLaLista(t *testing.T) {
	b := nuevoBanco()
	latido := models.Event{AgentID: "sensor-windows-PC", OS: "windows", EventType: "agent_heartbeat"}
	b.Process(latido)
	b.Process(consultaDe("PC", "x.invalid"))
	for _, paso := range []struct {
		espera time.Duration
		estado string
	}{{0, EnLinea}, {61 * time.Second, Callado}, {5 * time.Minute, Caido}, {24 * time.Hour, Caido}} {
		b.reloj = b.reloj.Add(paso.espera)
		b.vigilar()
		l := b.Agents()
		if len(l) != 1 || l[0].Status != paso.estado || l[0].Silent != (paso.estado != EnLinea) {
			t.Fatalf("tras %v: %+v", paso.espera, l)
		}
	}
	b.Process(latido)
	if l := b.Agents(); l[0].Status != EnLinea {
		t.Errorf("no vuelve a estar en linea: %+v", l)
	}
}

func TestLaSenalNoSeEscribeEnCadaEvento(t *testing.T) {
	b := nuevoBanco()
	for i := 0; i < 100; i++ {
		b.Process(consultaDe("PC", "x.invalid"))
	}
	if b.senales != 1 {
		t.Errorf("%d escrituras para 100 eventos seguidos", b.senales)
	}
	b.reloj = b.reloj.Add(guardarAgente)
	b.Process(consultaDe("PC", "x.invalid"))
	if b.senales != 2 {
		t.Errorf("%d escrituras tras la espera", b.senales)
	}
}

func TestSensoresTrasReiniciar(t *testing.T) {
	b := nuevoBanco()
	err := b.cargar(func() ([]db.Agent, error) {
		return []db.Agent{{ID: "pi", OS: "linux", LastSeen: b.reloj.Add(-time.Hour)}}, nil
	})
	if l := b.Agents(); err != nil || len(l) != 1 || l[0].Status != Caido {
		t.Errorf("error %v, sensores %+v", err, l)
	}
}

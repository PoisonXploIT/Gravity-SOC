package sender

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"gravity-soc-agent/models"
)

type recibido struct {
	clave  string
	evento models.Event
}

// servidorFalso responde con los codigos dados, en orden, y luego siempre 202.
func servidorFalso(t *testing.T, codigos ...int) (string, <-chan recibido) {
	t.Helper()
	llegan := make(chan recibido, 10)
	n := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var e models.Event
		if err := json.NewDecoder(r.Body).Decode(&e); err != nil {
			t.Errorf("JSON invalido: %v", err)
		}
		llegan <- recibido{r.Header.Get("X-API-Key"), e}
		codigo := http.StatusAccepted
		if n < len(codigos) {
			codigo = codigos[n]
		}
		n++
		w.WriteHeader(codigo)
	}))
	t.Cleanup(srv.Close)
	return srv.URL, llegan
}

func espera(t *testing.T, c <-chan recibido) recibido {
	t.Helper()
	select {
	case r := <-c:
		return r
	case <-time.After(10 * time.Second):
		t.Fatal("no ha llegado ningun evento en 10 s")
		return recibido{}
	}
}

func arranca(t *testing.T, url string) chan<- models.Event {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	c := make(chan models.Event, 10)
	go StartHTTPSender(ctx, url, c)
	return c
}

func TestEnviaConClave(t *testing.T) {
	t.Setenv("GRAVITY_API_KEY", "clave-de-prueba")
	url, llegan := servidorFalso(t)
	arranca(t, url) <- models.Event{AgentID: "a1", EventType: "network_dns"}
	r := espera(t, llegan)
	if r.clave != "clave-de-prueba" || r.evento.AgentID != "a1" {
		t.Errorf("recibido %+v", r)
	}
}

func TestReintentaSiElServidorFalla(t *testing.T) {
	url, llegan := servidorFalso(t, http.StatusServiceUnavailable)
	arranca(t, url) <- models.Event{AgentID: "a1"}
	espera(t, llegan)
	if r := espera(t, llegan); r.evento.AgentID != "a1" {
		t.Errorf("el reintento trae otro evento: %+v", r)
	}
}

func TestNoReintentaUnRechazo(t *testing.T) {
	url, llegan := servidorFalso(t, http.StatusBadRequest)
	c := arranca(t, url)
	c <- models.Event{AgentID: "rechazado"}
	c <- models.Event{AgentID: "siguiente"}
	espera(t, llegan)
	if r := espera(t, llegan); r.evento.AgentID != "siguiente" {
		t.Errorf("se esperaba el siguiente evento y llego %q", r.evento.AgentID)
	}
}

package webhook

import (
	"bytes"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

type registro struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (r *registro) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.b.Write(p)
}
func (r *registro) String() string { r.mu.Lock(); defer r.mu.Unlock(); return r.b.String() }

func TestMain(m *testing.M) {
	log.SetOutput(io.Discard)
	os.Exit(m.Run())
}

func destino(t *testing.T, codigos ...int) <-chan Alert {
	t.Helper()
	llegan := make(chan Alert, 20)
	n := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var a Alert
		if err := json.NewDecoder(r.Body).Decode(&a); err != nil || r.Method != http.MethodPost {
			t.Errorf("%s con JSON invalido: %v", r.Method, err)
		}
		if n < len(codigos) {
			w.WriteHeader(codigos[n])
		}
		n++
		llegan <- a
	}))
	t.Cleanup(srv.Close)
	t.Setenv("GRAVITY_WEBHOOK_URL", srv.URL+"/secreto-inventado")
	return llegan
}

func recibe(t *testing.T, c <-chan Alert) Alert {
	t.Helper()
	select {
	case a := <-c:
		return a
	case <-time.After(5 * time.Second):
		t.Fatal("no llega el aviso")
		return Alert{}
	}
}

func rapido() *Sender { return nuevo([]time.Duration{time.Millisecond, time.Millisecond}) }

func TestEntregaElAviso(t *testing.T) {
	llegan := destino(t)
	quiero := Alert{AlertType: "t", Domain: "malo.invalid", Endpoint: "PC", Severity: "critical"}
	rapido().Send(quiero)
	if a := recibe(t, llegan); a != quiero {
		t.Errorf("llega %+v", a)
	}
}

func TestReintentaErroresTemporales(t *testing.T) {
	llegan := destino(t, 503, 429)
	rapido().Send(Alert{Domain: "malo.invalid"})
	for i := 0; i < 3; i++ {
		recibe(t, llegan)
	}
}

func TestNoReintentaUnRechazo(t *testing.T) {
	llegan := destino(t, 400)
	s := rapido()
	s.Send(Alert{Domain: "uno"})
	s.Send(Alert{Domain: "dos"})
	recibe(t, llegan)
	if a := recibe(t, llegan); a.Domain != "dos" {
		t.Errorf("se esperaba el siguiente aviso y llega %q", a.Domain)
	}
}

func TestLaDireccionNoSaleEnElRegistro(t *testing.T) {
	var r registro
	log.SetOutput(&r)
	defer log.SetOutput(io.Discard)
	t.Setenv("GRAVITY_WEBHOOK_URL", "http://127.0.0.1:1/secreto-inventado")
	nuevo(nil).Send(Alert{Domain: "malo.invalid"})
	for i := 0; i < 200 && !strings.Contains(r.String(), "NO entregado"); i++ {
		time.Sleep(25 * time.Millisecond)
	}
	if s := r.String(); !strings.Contains(s, "NO entregado") || strings.Contains(s, "secreto-inventado") {
		t.Errorf("registro: %s", s)
	}
}

func TestSinDireccionNoHaceNada(t *testing.T) {
	t.Setenv("GRAVITY_WEBHOOK_URL", "")
	s := rapido()
	s.Send(Alert{})
	if len(s.cola) != 0 {
		t.Error("encola avisos sin tener a donde enviarlos")
	}
}

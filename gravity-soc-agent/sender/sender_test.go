package sender

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"gravity-soc-agent/models"
	"gravity-soc-agent/queue"
)

func TestMain(m *testing.M) {
	log.SetOutput(io.Discard)
	os.Exit(m.Run())
}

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
			t.Errorf("%s con JSON invalido: %v", r.Method, err)
		}
		llegan <- recibido{r.Header.Get("X-API-Key"), e}
		codigo := http.StatusAccepted
		if n < len(codigos) {
			codigo = codigos[n]
		}
		n++
		if codigo == http.StatusBadRequest {
			w.Header().Set("Content-Type", "application/json")
		}
		if codigo == http.StatusFound {
			w.Header().Set("Location", "/otra")
		}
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

func cola(t *testing.T, dir string) *queue.Queue {
	t.Helper()
	q, err := queue.Open(dir, 10<<20)
	if err != nil {
		t.Fatal(err)
	}
	return q
}

// arranca el envio y devuelve como pararlo
func arranca(url string, q *queue.Queue) (parar func()) {
	ctx, cancel := context.WithCancel(context.Background())
	fin := make(chan struct{})
	go func() { defer close(fin); Run(ctx, url, nil, q) }()
	return func() { cancel(); <-fin; q.Close() }
}

func TestEnviaConClave(t *testing.T) {
	t.Setenv("GRAVITY_API_KEY", "clave-de-prueba")
	url, llegan := servidorFalso(t)
	q := cola(t, t.TempDir())
	defer arranca(url, q)()
	q.Push(models.Event{AgentID: "a1", EventType: "network_dns"})
	r := espera(t, llegan)
	if r.clave != "clave-de-prueba" || r.evento.AgentID != "a1" {
		t.Errorf("recibido %+v", r)
	}
}

func TestReintentaLoQuePuedeArreglarse(t *testing.T) {
	for _, codigo := range []int{503, 429, 401, 403, 404, 302} {
		t.Run(fmt.Sprint(codigo), func(t *testing.T) {
			t.Parallel()
			url, llegan := servidorFalso(t, codigo)
			q := cola(t, t.TempDir())
			defer arranca(url, q)()
			q.Push(models.Event{AgentID: "a1"})
			espera(t, llegan)
			if r := espera(t, llegan); r.evento.AgentID != "a1" {
				t.Errorf("el reintento trae otro evento: %+v", r)
			}
		})
	}
}

func TestDescartaSoloLoInvalido(t *testing.T) {
	url, llegan := servidorFalso(t, http.StatusBadRequest)
	q := cola(t, t.TempDir())
	defer arranca(url, q)()
	q.Push(models.Event{AgentID: "rechazado"}, models.Event{AgentID: "siguiente"})
	espera(t, llegan)
	if r := espera(t, llegan); r.evento.AgentID != "siguiente" {
		t.Errorf("se esperaba el siguiente evento y llego %q", r.evento.AgentID)
	}
}

// Si alguien deja http:// en un servidor que ya usa TLS, Go responde 400. El
// evento tiene que esperar en la cola, no descartarse.
func TestHTTPContraUnPuertoHTTPSNoPierdeEventos(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	q := cola(t, t.TempDir())
	parar := arranca(strings.Replace(srv.URL, "https:", "http:", 1), q)
	q.Push(models.Event{AgentID: "a1"})
	time.Sleep(300 * time.Millisecond)
	b, err := q.Next(context.Background())
	if err != nil || !strings.Contains(string(b), "a1") {
		t.Errorf("el evento ya no esta en la cola: %s, %v", b, err)
	}
	parar()
}

func TestSoloHablaConSuServidor(t *testing.T) {
	var peticiones atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		peticiones.Add(1)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()
	h := sha256.Sum256(srv.Certificate().RawSubjectPublicKeyInfo)
	buena := fmt.Sprintf("SHA256:%X", h)
	h[0] ^= 1
	for _, c := range []struct {
		nombre, huella string
		pasa           bool
	}{{"huella buena", buena, true}, {"otra huella", fmt.Sprintf("sha256:%x", h), false}, {"sin huella, certificado propio", "", false}} {
		tc, err := Pin(c.huella)
		if err != nil {
			t.Fatal(err)
		}
		antes := peticiones.Load()
		codigo, _, err := enviar(context.Background(), cliente(tc), srv.URL, []byte("{}"))
		if pasa := err == nil && codigo == 202; pasa != c.pasa || (peticiones.Load() > antes) != c.pasa {
			t.Errorf("%s: HTTP %d, error %v, peticiones %d", c.nombre, codigo, err, peticiones.Load()-antes)
		}
	}
	for _, mala := range []string{"sha256:", "abc", "sha256:" + strings.Repeat("z", 64)} {
		if _, err := Pin(mala); err == nil {
			t.Errorf("acepta la huella %q", mala)
		}
	}
}

// El servidor esta caido, el agente se reinicia y el servidor vuelve:
// tienen que llegar los 1000, en orden y una sola vez.
func TestNoPierdeNadaConElServidorCaido(t *testing.T) {
	const n = 1000
	var arriba atomic.Bool
	var malos atomic.Int32
	llegan := make(chan string, n+10)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !arriba.Load() {
			malos.Add(1)
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		var e models.Event
		json.NewDecoder(r.Body).Decode(&e)
		llegan <- e.AgentID
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	dir := t.TempDir()
	q := cola(t, dir)
	parar := arranca(srv.URL, q)
	for i := 0; i < n; i++ {
		if err := q.Push(models.Event{AgentID: fmt.Sprint(i)}); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; malos.Load() == 0 && i < 500; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	parar()

	arriba.Store(true)
	defer arranca(srv.URL, cola(t, dir))()
	for i := 0; i < n; i++ {
		select {
		case id := <-llegan:
			if id != fmt.Sprint(i) {
				t.Fatalf("se esperaba el %d y llega el %s", i, id)
			}
		case <-time.After(20 * time.Second):
			t.Fatalf("solo han llegado %d de %d", i, n)
		}
	}
	select {
	case id := <-llegan:
		t.Errorf("llega de mas el %s", id)
	case <-time.After(100 * time.Millisecond):
	}
}

func TestLatidos(t *testing.T) {
	url, llegan := servidorFalso(t)
	ctx, cancel := context.WithCancel(context.Background())
	fin := make(chan struct{})
	go func() {
		defer close(fin)
		Heartbeats(ctx, url, nil, 10*time.Millisecond, func() models.Event { return models.Event{EventType: "agent_heartbeat"} })
	}()
	for i := 0; i < 3; i++ {
		if r := espera(t, llegan); r.evento.EventType != "agent_heartbeat" {
			t.Errorf("recibido %+v", r)
		}
	}
	cancel()
	for { // que no se quede bloqueado el servidor falso
		select {
		case <-llegan:
		case <-fin:
			return
		}
	}
}

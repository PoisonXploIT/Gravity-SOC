package queue

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"gravity-soc-agent/models"
)

func abre(t *testing.T, dir string, max int64) *Queue {
	t.Helper()
	q, err := Open(dir, max)
	if err != nil {
		t.Fatal(err)
	}
	return q
}

func mete(t *testing.T, q *Queue, desde, hasta int, relleno string) {
	t.Helper()
	for i := desde; i < hasta; i++ {
		if err := q.Push(models.Event{AgentID: fmt.Sprint(i), RawMessage: relleno}); err != nil {
			t.Fatal(err)
		}
	}
}

func saca(t *testing.T, q *Queue, desde, hasta int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for i := desde; i < hasta; i++ {
		b, err := q.Next(ctx)
		if err != nil {
			t.Fatalf("esperando el %d: %v", i, err)
		}
		var e models.Event
		if err := json.Unmarshal(b, &e); err != nil || e.AgentID != fmt.Sprint(i) {
			t.Fatalf("se esperaba el %d y sale %q (error %v)", i, e.AgentID, err)
		}
		if err := q.Ack(); err != nil {
			t.Fatal(err)
		}
	}
}

func vacia(t *testing.T, q *Queue) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if b, err := q.Next(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("la cola deberia estar vacia: %s, %v", b, err)
	}
}

func TestOrdenVariosFicherosYReinicio(t *testing.T) {
	dir, relleno := t.TempDir(), strings.Repeat("x", 10_000)
	q := abre(t, dir, 100<<20)
	mete(t, q, 0, 300, relleno) // unos 3 MB: varios ficheros
	saca(t, q, 0, 150)
	if err := q.Close(); err != nil {
		t.Fatal(err)
	}

	q = abre(t, dir, 100<<20)
	mete(t, q, 300, 310, relleno)
	saca(t, q, 150, 310)
	vacia(t, q)
	if q.total != 0 && q.total != q.tamano {
		t.Errorf("bytes contados %d con la cola vacia", q.total)
	}
	mete(t, q, 310, 311, "")
	saca(t, q, 310, 311)
	q.Close()
	if n, _ := q.segmentos(); len(n) != 1 {
		t.Errorf("quedan %d ficheros", len(n))
	}
}

func TestNextSinAckNoQuitaElEvento(t *testing.T) {
	dir := t.TempDir()
	q := abre(t, dir, 1<<20)
	mete(t, q, 0, 2, "")
	for i := 0; i < 2; i++ {
		if _, err := q.Next(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	q.Close()
	q = abre(t, dir, 1<<20)
	defer q.Close()
	saca(t, q, 0, 2)
}

func TestCorteBrusco(t *testing.T) {
	dir := t.TempDir()
	q := abre(t, dir, 1<<20)
	mete(t, q, 0, 3, "")
	// Corte de luz: ni Close ni linea final completa
	q.escribe.WriteString(`{"agent_id":"a med`)
	q.escribe.Close()

	q = abre(t, dir, 1<<20)
	defer q.Close()
	mete(t, q, 3, 5, "")
	saca(t, q, 0, 5)
	vacia(t, q)
}

func TestLimite(t *testing.T) {
	q := abre(t, t.TempDir(), 2<<20)
	defer q.Close()
	relleno, n := strings.Repeat("x", 10_000), 0
	for q.Push(models.Event{AgentID: fmt.Sprint(n), RawMessage: relleno}) == nil {
		if n++; n > 1000 {
			t.Fatal("no respeta el maximo")
		}
	}
	if err := q.Push(models.Event{RawMessage: relleno}); !errors.Is(err, ErrFull) {
		t.Errorf("error %v", err)
	}
	saca(t, q, 0, n) // al vaciarse vuelve a admitir
	if err := q.Push(models.Event{RawMessage: relleno}); err != nil {
		t.Error(err)
	}
}

func TestEsperaAlSiguiente(t *testing.T) {
	q := abre(t, t.TempDir(), 1<<20)
	defer q.Close()
	go func() { time.Sleep(50 * time.Millisecond); q.Push(models.Event{AgentID: "0"}) }()
	saca(t, q, 0, 1)
}

func TestPosicionEstropeada(t *testing.T) {
	dir := t.TempDir()
	q := abre(t, dir, 1<<20)
	mete(t, q, 0, 2, "")
	q.Close()
	if err := os.WriteFile(q.rutaPosicion(), []byte("1 999999"), 0o600); err != nil {
		t.Fatal(err)
	}
	q = abre(t, dir, 1<<20)
	defer q.Close()
	saca(t, q, 0, 2) // mejor repetir que perder
}

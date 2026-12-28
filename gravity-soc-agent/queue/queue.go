// Package queue guarda en disco los eventos pendientes de enviar, para no
// perderlos si el servidor no responde o el agente se reinicia.
//
// Son ficheros numerados con un evento JSON por linea. Se escribe en el ultimo
// y se lee desde el primero, que se borra al terminarlo. Tras un corte brusco
// puede repetirse como mucho el ultimo segundo de envios, pero no perderse.
package queue

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"gravity-soc-agent/models"
)

// ErrFull indica que la cola ha llegado a su tamano maximo
var ErrFull = errors.New("cola llena")

const (
	maxSegmento     = 1 << 20
	guardarPosicion = time.Second
)

// Queue es una cola en disco para un solo lector y varios escritores
type Queue struct {
	dir   string
	max   int64
	aviso chan struct{}

	mu       sync.Mutex
	escribe  *os.File
	ultimo   int   // numero del fichero en el que se escribe
	tamano   int64 // bytes del fichero en el que se escribe
	total    int64 // bytes en disco
	lee      *os.File
	lector   *bufio.Reader
	primero  int   // numero del fichero que se lee
	leido    int64 // bytes ya entregados de ese fichero
	cabeza   []byte
	guardado time.Time
}

// Open abre la cola de una carpeta, creandola si hace falta
func Open(dir string, maxBytes int64) (*Queue, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	q := &Queue{dir: dir, max: maxBytes, aviso: make(chan struct{}, 1)}
	numeros, err := q.segmentos()
	if err != nil {
		return nil, err
	}
	q.primero = 1
	if len(numeros) > 0 {
		q.primero, q.ultimo = numeros[0], numeros[len(numeros)-1]
	}
	for _, n := range numeros {
		if fi, err := os.Stat(q.ruta(n)); err == nil {
			q.total += fi.Size()
		}
	}
	var n int
	var off int64
	if b, err := os.ReadFile(q.rutaPosicion()); err == nil {
		if _, err := fmt.Sscanf(string(b), "%d %d", &n, &off); err == nil && n == q.primero {
			if fi, err := os.Stat(q.ruta(n)); err == nil && off <= fi.Size() {
				q.leido = off
			}
		}
	}
	// Siempre se escribe en un fichero nuevo: asi una linea a medias por un
	// corte de luz queda al final de uno viejo y no estropea la siguiente.
	if err := q.nuevoSegmento(); err != nil {
		return nil, err
	}
	return q, nil
}

func (q *Queue) ruta(n int) string    { return filepath.Join(q.dir, fmt.Sprintf("%09d.jsonl", n)) }
func (q *Queue) rutaPosicion() string { return filepath.Join(q.dir, "posicion") }

func (q *Queue) segmentos() ([]int, error) {
	entradas, err := os.ReadDir(q.dir)
	if err != nil {
		return nil, err
	}
	var numeros []int
	for _, e := range entradas {
		var n int
		if _, err := fmt.Sscanf(e.Name(), "%09d.jsonl", &n); err == nil && filepath.Base(q.ruta(n)) == e.Name() {
			numeros = append(numeros, n)
		}
	}
	sort.Ints(numeros)
	return numeros, nil
}

func (q *Queue) nuevoSegmento() error {
	f, err := os.OpenFile(q.ruta(q.ultimo+1), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if q.escribe != nil {
		if err := errors.Join(q.escribe.Sync(), q.escribe.Close()); err != nil {
			f.Close()
			return err
		}
	}
	q.escribe, q.tamano = f, 0
	q.ultimo++
	return nil
}

// Push guarda los eventos: o todos o ninguno
func (q *Queue) Push(eventos ...models.Event) error {
	var datos []byte
	for _, e := range eventos {
		b, err := json.Marshal(e)
		if err != nil {
			return err
		}
		datos = append(append(datos, b...), '\n')
	}
	if len(datos) == 0 {
		return nil
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.total+int64(len(datos)) > q.max {
		return ErrFull
	}
	if q.tamano >= maxSegmento {
		if err := q.nuevoSegmento(); err != nil {
			return err
		}
	}
	if n, err := q.escribe.Write(datos); err != nil {
		// Quitar lo que haya quedado a medias
		if n > 0 {
			_ = q.escribe.Truncate(q.tamano)
			_, _ = q.escribe.Seek(q.tamano, io.SeekStart)
		}
		return err
	}
	q.tamano += int64(len(datos))
	q.total += int64(len(datos))
	select {
	case q.aviso <- struct{}{}:
	default:
	}
	return nil
}

// Sync asegura que lo guardado sobrevive a un corte de luz
func (q *Queue) Sync() error {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.escribe.Sync()
}

// Next espera al siguiente evento y lo devuelve sin quitarlo de la cola
func (q *Queue) Next(ctx context.Context) ([]byte, error) {
	for {
		b, err := q.mirar()
		if b != nil || err != nil {
			return b, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-q.aviso:
		}
	}
}

func (q *Queue) mirar() ([]byte, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for q.cabeza == nil {
		if q.lee == nil {
			f, err := os.Open(q.ruta(q.primero))
			if errors.Is(err, os.ErrNotExist) && q.primero < q.ultimo {
				q.primero, q.leido = q.primero+1, 0
				continue
			}
			if err != nil {
				return nil, err
			}
			if _, err := f.Seek(q.leido, io.SeekStart); err != nil {
				f.Close()
				return nil, err
			}
			q.lee, q.lector = f, bufio.NewReader(f)
		}
		linea, err := q.lector.ReadBytes('\n')
		if err == nil {
			q.cabeza = linea
			break
		}
		if err != io.EOF {
			return nil, err
		}
		if q.primero == q.ultimo {
			return nil, nil // al dia
		}
		if err := q.borrarPrimero(); err != nil {
			return nil, err
		}
	}
	return q.cabeza, nil
}

func (q *Queue) borrarPrimero() error {
	q.lee.Close()
	q.lee = nil
	fi, err := os.Stat(q.ruta(q.primero))
	if err == nil {
		if err = os.Remove(q.ruta(q.primero)); err == nil {
			q.total -= fi.Size()
		}
	}
	if err != nil {
		return err
	}
	q.primero, q.leido = q.primero+1, 0
	return q.anotarPosicion()
}

// Ack quita de la cola el evento que devolvio Next
func (q *Queue) Ack() error {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.leido += int64(len(q.cabeza))
	q.cabeza = nil
	if time.Since(q.guardado) < guardarPosicion {
		return nil
	}
	return q.anotarPosicion()
}

func (q *Queue) anotarPosicion() error {
	q.guardado = time.Now()
	tmp := q.rutaPosicion() + ".tmp"
	if err := os.WriteFile(tmp, []byte(fmt.Sprintf("%d %d\n", q.primero, q.leido)), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, q.rutaPosicion())
}

// Close guarda la posicion y cierra los ficheros
func (q *Queue) Close() error {
	q.mu.Lock()
	defer q.mu.Unlock()
	err := errors.Join(q.anotarPosicion(), q.escribe.Sync(), q.escribe.Close())
	if q.lee != nil {
		err = errors.Join(err, q.lee.Close())
		q.lee = nil
	}
	return err
}

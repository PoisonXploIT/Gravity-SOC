package sender

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"time"

	"gravity-soc-agent/models"
	"gravity-soc-agent/queue"
)

const maxEspera = 30 * time.Second

func cliente() *http.Client {
	return &http.Client{
		Timeout: 10 * time.Second,
		// Seguir una redireccion convertiria el POST en GET y daria por
		// entregado un evento que no ha llegado.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func enviar(ctx context.Context, c *http.Client, url string, cuerpo []byte) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(cuerpo))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	if clave := os.Getenv("GRAVITY_API_KEY"); clave != "" {
		req.Header.Set("X-API-Key", clave)
	}
	resp, err := c.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, nil
}

// invalido dice si el servidor rechaza el evento por su contenido. Solo
// entonces se descarta: con una clave mala o una direccion equivocada los
// eventos esperan en la cola hasta que se corrija.
func invalido(codigo int) bool {
	return codigo == http.StatusBadRequest || codigo == http.StatusRequestEntityTooLarge || codigo == http.StatusUnprocessableEntity
}

// Run envia los eventos de la cola, en orden, hasta que se cancele ctx
func Run(ctx context.Context, url string, q *queue.Queue) {
	c := cliente()
	log.Printf("Sender HTTP activo hacia: %s", url)

	espera, fallos := time.Second, 0
	for {
		b, err := q.Next(ctx)
		if ctx.Err() != nil {
			return
		}
		codigo := 0
		if err == nil {
			codigo, err = enviar(ctx, c, url, b)
			if err == nil && (codigo < 200 || codigo > 299) {
				err = fmt.Errorf("L2 responde HTTP %d", codigo)
			}
		}
		if err == nil || invalido(codigo) {
			if err != nil {
				log.Printf("[WARNING] %v: el evento no es valido y se descarta", err)
			} else if fallos > 0 {
				log.Printf("[SENDER] Conexion con L2 recuperada tras %d intento(s)", fallos)
			}
			if err := q.Ack(); err != nil {
				log.Printf("[WARNING] No se pudo guardar la posicion de la cola: %v", err)
			}
			espera, fallos = time.Second, 0
			continue
		}
		if ctx.Err() != nil {
			return
		}
		fallos++
		log.Printf("[WARNING] No se pudo enviar (%v). Los eventos esperan en disco; nuevo intento en %v", err, espera)
		select {
		case <-ctx.Done():
			return
		case <-time.After(espera):
		}
		espera = min(espera*2, maxEspera)
	}
}

// Heartbeats envia una senal de vida cada cierto tiempo. No pasa por la cola:
// una senal atrasada no sirve de nada.
func Heartbeats(ctx context.Context, url string, cada time.Duration, crear func() models.Event) {
	c := cliente()
	t := time.NewTicker(cada)
	defer t.Stop()
	for {
		if b, err := json.Marshal(crear()); err == nil {
			_, _ = enviar(ctx, c, url, b) // si falla, Run ya lo cuenta en el registro
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

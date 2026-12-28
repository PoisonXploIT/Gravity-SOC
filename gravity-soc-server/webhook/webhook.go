// Package webhook envia las amenazas confirmadas a otro sistema.
package webhook

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"time"
)

// Alert es el JSON que recibe el otro sistema
type Alert struct {
	AlertType string `json:"alert_type"`
	Domain    string `json:"domain"`
	Endpoint  string `json:"endpoint"`
	Process   string `json:"process"`
	Severity  string `json:"severity"`
	Sources   string `json:"sources"` // listas o sensores que lo marcan
	Timestamp string `json:"timestamp"`
	Text      string `json:"text"`
}

// Sender envia avisos en segundo plano, de uno en uno y con reintentos, para
// que un destino lento no frene la entrada de eventos.
type Sender struct {
	cola    chan Alert
	cliente *http.Client
	esperas []time.Duration
}

// NewSender crea el emisor y arranca su goroutine
func NewSender() *Sender {
	return nuevo([]time.Duration{2 * time.Second, 10 * time.Second, 30 * time.Second})
}

func nuevo(esperas []time.Duration) *Sender {
	s := &Sender{
		cola:    make(chan Alert, 100),
		cliente: &http.Client{Timeout: 10 * time.Second},
		esperas: esperas,
	}
	go func() {
		for a := range s.cola {
			s.entregar(a)
		}
	}()
	return s
}

// Send encola un aviso. No hace nada si GRAVITY_WEBHOOK_URL esta vacia.
func (s *Sender) Send(a Alert) {
	if os.Getenv("GRAVITY_WEBHOOK_URL") == "" {
		return
	}
	select {
	case s.cola <- a:
	default:
		log.Printf("[WEBHOOK] Cola llena: aviso NO enviado (domain=%s)", a.Domain)
	}
}

func (s *Sender) entregar(a Alert) {
	destino := os.Getenv("GRAVITY_WEBHOOK_URL")
	cuerpo, err := json.Marshal(a)
	if err != nil {
		log.Printf("[WEBHOOK] Error preparando el aviso: %v", err)
		return
	}
	for i := 0; ; i++ {
		reintentar, err := s.intento(destino, cuerpo)
		if err == nil {
			log.Printf("[WEBHOOK] Aviso entregado (domain=%q endpoint=%q)", a.Domain, a.Endpoint)
			return
		}
		if !reintentar || i >= len(s.esperas) {
			log.Printf("[WEBHOOK] Aviso NO entregado tras %d intento(s) (domain=%s): %v", i+1, a.Domain, err)
			return
		}
		time.Sleep(s.esperas[i])
	}
}

// intento hace un envio. Los errores nunca incluyen la direccion completa,
// porque la de Slack y otros servicios lleva un secreto dentro.
func (s *Sender) intento(destino string, cuerpo []byte) (reintentar bool, err error) {
	req, err := http.NewRequest(http.MethodPost, destino, bytes.NewReader(cuerpo))
	if err != nil {
		return false, errors.New("GRAVITY_WEBHOOK_URL no es una direccion valida")
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.cliente.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return true, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 200 && resp.StatusCode <= 299 {
		return false, nil
	}
	reintentar = resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests
	return reintentar, fmt.Errorf("el destino responde HTTP %d", resp.StatusCode)
}

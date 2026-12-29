package sender

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"gravity-soc-agent/models"
	"gravity-soc-agent/queue"
)

const maxEspera = 30 * time.Second

// Pin comprueba que el servidor es el nuestro por la huella de su clave
// publica ("sha256:..."), que muestra "gravity-server huella". Vacia, se usan
// las autoridades de certificacion del sistema.
func Pin(huella string) (*tls.Config, error) {
	if huella == "" {
		return &tls.Config{MinVersion: tls.VersionTLS12}, nil
	}
	quiero, err := hex.DecodeString(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(huella)), "sha256:"))
	if err != nil || len(quiero) != sha256.Size {
		return nil, errors.New("la huella debe ser sha256: y 64 cifras hexadecimales")
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		// La comprobacion normal se cambia por la de la huella, que es mas
		// estricta: solo vale esa clave, la firme quien la firme.
		InsecureSkipVerify: true,
		VerifyConnection: func(c tls.ConnectionState) error {
			hay := sha256.Sum256(c.PeerCertificates[0].RawSubjectPublicKeyInfo)
			if subtle.ConstantTimeCompare(hay[:], quiero) != 1 {
				return fmt.Errorf("la huella del servidor no coincide (presenta sha256:%x): no se le envia nada", hay)
			}
			return nil
		},
	}, nil
}

func cliente(t *tls.Config) *http.Client {
	return &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyFromEnvironment, TLSClientConfig: t, ForceAttemptHTTP2: true,
			TLSHandshakeTimeout: 10 * time.Second, IdleConnTimeout: 90 * time.Second},
		Timeout: 10 * time.Second,
		// Seguir una redireccion convertiria el POST en GET y daria por
		// entregado un evento que no ha llegado.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// enviar devuelve el codigo de la respuesta y si viene de Gravity. Un HTTP 400
// tambien lo da un puerto HTTPS al que se le habla en HTTP, y eso no quiere
// decir que el evento este mal.
func enviar(ctx context.Context, c *http.Client, url string, cuerpo []byte) (codigo int, deGravity bool, err error) {
	return enviarCon(ctx, c, url, os.Getenv("GRAVITY_API_KEY"), cuerpo)
}

func enviarCon(ctx context.Context, c *http.Client, url, clave string, cuerpo []byte) (codigo int, deGravity bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(cuerpo))
	if err != nil {
		return 0, false, err
	}
	req.Header.Set("Content-Type", "application/json")
	if clave != "" {
		req.Header.Set("X-API-Key", clave)
	}
	resp, err := c.Do(req)
	if err != nil {
		return 0, false, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, resp.Header.Get("Content-Type") == "application/json", nil
}

// invalido dice si el servidor rechaza el evento por su contenido. Solo
// entonces se descarta: con una clave mala o una direccion equivocada los
// eventos esperan en la cola hasta que se corrija.
func invalido(codigo int) bool {
	return codigo == http.StatusBadRequest || codigo == http.StatusRequestEntityTooLarge || codigo == http.StatusUnprocessableEntity
}

// Run envia los eventos de la cola, en orden, hasta que se cancele ctx
func Run(ctx context.Context, url string, t *tls.Config, q *queue.Queue) {
	c := cliente(t)
	log.Printf("Sender HTTP activo hacia: %s", url)

	espera, fallos := time.Second, 0
	for {
		b, err := q.Next(ctx)
		if ctx.Err() != nil {
			return
		}
		codigo, deGravity := 0, false
		if err == nil {
			codigo, deGravity, err = enviar(ctx, c, url, b)
			if err == nil && (codigo < 200 || codigo > 299) {
				err = fmt.Errorf("L2 responde HTTP %d", codigo)
			}
		}
		if err == nil || deGravity && invalido(codigo) {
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
func Heartbeats(ctx context.Context, url string, tc *tls.Config, cada time.Duration, crear func() models.Event) {
	c := cliente(tc)
	t := time.NewTicker(cada)
	defer t.Stop()
	for {
		if b, err := json.Marshal(crear()); err == nil {
			_, _, _ = enviar(ctx, c, url, b) // si falla, Run ya lo cuenta en el registro
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Probar envia una senal de vida y explica en claro que falla, si falla algo
func Probar(ctx context.Context, url string, t *tls.Config, clave string, e models.Event) error {
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	codigo, _, err := enviarCon(ctx, cliente(t), url, clave, b)
	switch {
	case err != nil:
		return fmt.Errorf("no se llega al servidor: %w", err)
	case codigo == http.StatusUnauthorized || codigo == http.StatusForbidden:
		return errors.New("el servidor no acepta la clave")
	case codigo < 200 || codigo > 299:
		return fmt.Errorf("el servidor responde HTTP %d: revisa la dirección", codigo)
	}
	return nil
}

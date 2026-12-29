// gravity-avisos avisa con sonido y ventana cuando Gravity tiene alertas sin
// revisar, aunque el navegador este cerrado. Vive junto al reloj de Windows,
// con la cuenta de quien lo usa y sin permisos de administrador.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"gravity-soc-agent/sender"
	"gravity-soc-comun/config"
)

const (
	cadaCuanto = 15 * time.Second // consulta al servidor
	insistir   = 5 * time.Minute  // repite mientras quede algo serio sin revisar
	paciencia  = 5 * time.Minute  // un reinicio no es una averia
)

// ajustes es lo que se copia de la pantalla Sensores
type ajustes struct {
	Servidor string `json:"servidor"` // sin ruta: https://equipo:8443
	Huella   string `json:"huella"`
	Clave    string `json:"-"`
}

// leeAjustes entiende los datos que da Gravity al crear la clave
func leeAjustes(texto string) (ajustes, error) {
	m, err := config.Leer([]byte(texto))
	if err != nil || m["GRAVITY_SERVER_URL"] == "" || m["GRAVITY_API_KEY"] == "" {
		return ajustes{}, errors.New("lo copiado no son los datos de Gravity. En la pantalla Sensores, crea la clave y pulsa Copiar")
	}
	u, err := url.Parse(m["GRAVITY_SERVER_URL"])
	if err != nil || u.Host == "" {
		return ajustes{}, errors.New("la dirección del servidor no es válida")
	}
	ip := net.ParseIP(u.Hostname())
	local := u.Hostname() == "localhost" || ip != nil && ip.IsLoopback()
	if u.Scheme != "https" && !(u.Scheme == "http" && local) {
		return ajustes{}, errors.New("la dirección tiene que empezar por https://. Sin cifrar, la clave se podría copiar en la red")
	}
	a := ajustes{Servidor: u.Scheme + "://" + u.Host, Huella: m["GRAVITY_SERVER_FINGERPRINT"], Clave: m["GRAVITY_API_KEY"]}
	_, err = sender.Pin(a.Huella)
	return a, err
}

type alerta struct {
	ID       int64  `json:"id"`
	Titulo   string `json:"titulo"`
	Gravedad string `json:"gravedad"`
	Equipo   string `json:"equipo"`
	Programa string `json:"programa"`
	Veces    int    `json:"veces"`
}

func (a alerta) peso() int { return map[string]int{"media": 1, "alta": 2, "critica": 3}[a.Gravedad] }

type situacion struct {
	Total   int      `json:"total"`
	Alertas []alerta `json:"alertas"`
	Caidos  []struct {
		Nombre string    `json:"nombre"`
		Desde  time.Time `json:"desde"`
	} `json:"caidos"`
}

// serias son las que merecen interrumpir
func (s situacion) serias() (l []alerta) {
	for _, a := range s.Alertas {
		if a.peso() >= 2 {
			l = append(l, a)
		}
	}
	return l
}

// consulta pregunta al servidor que hay sin revisar
type consulta struct {
	ajustes
	c *http.Client
}

func nuevaConsulta(a ajustes) (*consulta, error) {
	t, err := sender.Pin(a.Huella)
	if err != nil {
		return nil, err
	}
	return &consulta{a, &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: http.ProxyFromEnvironment, TLSClientConfig: t,
		TLSHandshakeTimeout: 10 * time.Second, IdleConnTimeout: 2 * time.Minute},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

var errClave = errors.New("Gravity no acepta la clave de avisos. Puede que se haya anulado")

func (q *consulta) pide(ctx context.Context) (s situacion, err error) {
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, q.Servidor+"/api/v1/avisos", nil)
	if err != nil {
		return s, err
	}
	r.Header.Set("X-API-Key", q.Clave)
	resp, err := q.c.Do(r)
	if err != nil {
		return s, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
		return s, json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&s)
	case http.StatusUnauthorized:
		return s, errClave
	case http.StatusForbidden:
		return s, errors.New("esa clave es de otro tipo. Al crearla, elige «Avisos en mi PC»")
	case http.StatusNotFound:
		return s, errors.New("ese servidor de Gravity es anterior a los avisos. Actualízalo primero")
	}
	return s, fmt.Errorf("el servidor responde con el error %d", resp.StatusCode)
}

// vigia decide cuando hay que molestar. No sabe nada de ventanas.
type vigia struct {
	avisadas map[int64]int   // con que gravedad se aviso de cada una
	caidos   map[string]bool // nil hasta la primera respuesta
	ultimo   time.Time       // ultima vez que se aviso de algo serio
	silencio time.Time       // hasta cuando se callan las repeticiones
	sinVer   time.Time       // desde cuando no responde el servidor
	dicho    bool            // ya se ha dicho que no responde
}

func nuevoVigia() *vigia { return &vigia{avisadas: map[int64]int{}} }

// orden es lo que toca hacer
type orden struct {
	Alarma  []alerta // ventana y sonido: hay que hacer caso
	Mensaje string   // mensaje junto al reloj, una vez
}

// mira recibe una respuesta del servidor
func (v *vigia) mira(s situacion, ahora time.Time) (o orden) {
	if v.dicho {
		o.Mensaje = "Gravity vuelve a responder."
	}
	v.sinVer, v.dicho = time.Time{}, false

	serias, nuevas, vivas := s.serias(), false, map[int64]int{}
	for _, a := range s.Alertas {
		if a.peso() > v.avisadas[a.ID] {
			if a.peso() >= 2 {
				nuevas = true
			} else {
				o.Mensaje = a.Titulo + ", en " + a.Equipo + ". Gravedad media."
			}
		}
		vivas[a.ID] = max(a.peso(), v.avisadas[a.ID])
	}
	v.avisadas = vivas
	// El silencio calla las repeticiones, nunca algo nuevo
	if nuevas || len(serias) > 0 && ahora.Sub(v.ultimo) >= insistir && ahora.After(v.silencio) {
		o.Alarma, v.ultimo = serias, ahora
	}

	siguen := map[string]bool{}
	for _, c := range s.Caidos {
		if ahora.Sub(c.Desde) < paciencia {
			continue
		}
		siguen[c.Nombre] = true
		if v.caidos != nil && !v.caidos[c.Nombre] { // lo que ya estaba caido al empezar se ve en Sensores
			o.Mensaje = c.Nombre + " ha dejado de enviar datos. Si está encendido, comprueba que su agente sigue en marcha."
		}
	}
	v.caidos = siguen
	return o
}

// falla recibe que no se ha podido preguntar
func (v *vigia) falla(err error, ahora time.Time) (o orden) {
	if v.sinVer.IsZero() {
		v.sinVer = ahora
	}
	if !v.dicho && (errors.Is(err, errClave) || ahora.Sub(v.sinVer) >= paciencia) {
		v.dicho = true
		o.Mensaje = "Gravity no responde. Mientras siga así no puedo avisarte de nada."
		if errors.Is(err, errClave) {
			o.Mensaje = errClave.Error() + "."
		}
	}
	return o
}

// texto explica una alarma: titular y detalle
func texto(l []alerta) (titular, detalle string) {
	peor := l[0]
	for _, a := range l {
		if a.peso() > peor.peso() {
			peor = a
		}
	}
	nivel := map[int]string{2: "alta", 3: "crítica"}
	if len(l) == 1 {
		titular = "Alerta de gravedad " + nivel[peor.peso()]
	} else {
		titular = fmt.Sprintf("%d alertas serias sin revisar", len(l))
	}
	var b strings.Builder
	for i, a := range l {
		if i == 3 {
			fmt.Fprintf(&b, "\nY %d más.", len(l)-3)
			break
		}
		if i > 0 {
			b.WriteString("\n")
		}
		b.WriteString(recorta(a.Titulo, 110) + "\nEn " + recorta(a.Equipo, 60))
		if p := a.Programa[strings.LastIndexAny(a.Programa, `\/`)+1:]; p != "" {
			b.WriteString(", con " + recorta(p, 60))
		}
		b.WriteString("\n")
	}
	return titular, strings.TrimSpace(b.String())
}

// recorta acorta y quita lo que no se ve: el texto viene de un equipo que
// puede estar atacado.
func recorta(s string, n int) string {
	r := []rune(strings.Map(func(c rune) rune {
		if c < ' ' || c >= 0x200b && c <= 0x200f || c >= 0x202a && c <= 0x202e || c >= 0x2066 && c <= 0x2069 {
			return -1
		}
		return c
	}, s))
	if len(r) > n {
		return string(r[:n]) + "…"
	}
	return string(r)
}

// enlace lleva a la alerta, o a la lista si hay varias
func enlace(servidor string, l []alerta) string {
	if len(l) == 1 {
		return fmt.Sprintf("%s/#/alertas/%d", servidor, l[0].ID)
	}
	return servidor + "/#/alertas"
}

// alarma crea el sonido en memoria: tres avisos de dos tonos, en WAV
func alarma() []byte {
	const ritmo = 22050
	var pcm []byte
	tono := func(hz float64, ms int) {
		n := ritmo * ms / 1000
		for i := 0; i < n; i++ {
			// Onda triangular con entrada y salida suaves, para que no chasquee
			f := hz * float64(i) / ritmo
			f -= float64(int(f))
			v := 4*f - 1
			if f > .5 {
				v = 3 - 4*f
			}
			borde := min(1, float64(min(i, n-i))/(ritmo*.008))
			x := int16(v * borde * 15000)
			if hz == 0 {
				x = 0
			}
			pcm = append(pcm, byte(x), byte(uint16(x)>>8))
		}
	}
	for i := 0; i < 3; i++ {
		tono(880, 160)
		tono(660, 220)
		tono(0, 140)
	}
	le := func(n, bytes int) (b []byte) {
		for i := 0; i < bytes; i++ {
			b = append(b, byte(n>>(8*i)))
		}
		return b
	}
	w := append([]byte("RIFF"), le(36+len(pcm), 4)...)
	w = append(w, "WAVEfmt "...)
	for _, x := range [][2]int{{16, 4}, {1, 2}, {1, 2}, {ritmo, 4}, {ritmo * 2, 4}, {2, 2}, {16, 2}} {
		w = append(w, le(x[0], x[1])...)
	}
	w = append(append(w, "data"...), le(len(pcm), 4)...)
	return append(w, pcm...)
}

package listas

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Fuente es una lista publica
type Fuente struct {
	ID     string // nombre del fichero
	Nombre string // como se ensena
	URL    string
	Web    string        // donde leer sobre ella
	Cada   time.Duration // cada cuanto se mira si ha cambiado
}

// Fuentes son las que vienen de serie. Se eligieron midiendolas contra las
// webs mas visitadas: Phishing.Database quedo fuera porque marca bit.ly,
// sites.google.com o amazon.ie.
var Fuentes = []Fuente{
	{"hagezi-tif", "HaGeZi Threat Intelligence", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.medium-onlydomains.txt",
		"https://github.com/hagezi/dns-blocklists", 4 * time.Hour},
	{"cert-polska", "CERT Polska", "https://hole.cert.pl/domains/v2/domains.txt", "https://cert.pl/en/warning-list/", 30 * time.Minute},
	{"urlhaus", "URLhaus", "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-hosts.txt", "https://github.com/curbengh/urlhaus-filter", 6 * time.Hour},
}

const (
	maxBytes = 50 << 20
	minimo   = 100 // con menos dominios, la descarga no es de fiar
	// Caduca es a partir de cuando se avisa de que una lista no se actualiza
	Caduca = 48 * time.Hour
)

// Estado es la situacion de una lista, para la interfaz
type Estado struct {
	ID         string    `json:"id"`
	Nombre     string    `json:"nombre"`
	Web        string    `json:"web"`
	Dominios   int       `json:"dominios"`
	Cambio     time.Time `json:"cambio"`     // cuando se descargo la version actual
	Comprobada time.Time `json:"comprobada"` // ultima vez que la fuente respondio bien
	Error      string    `json:"error"`
	Vieja      bool      `json:"vieja"`
}

type lista struct {
	Fuente
	Estado
	c    conjunto
	etag string
	mod  string
}

// Gestor mantiene las listas y las consulta
type Gestor struct {
	dir     string
	cliente *http.Client
	ahora   func() time.Time
	// AlCambiar se llama cuando hay dominios nuevos
	AlCambiar func()

	mu     sync.RWMutex
	listas []*lista
	ya     chan struct{}
}

// Configurar decide las fuentes. GRAVITY_LISTAS=off quita las de serie y
// GRAVITY_LISTAS_EXTRA anade otras: "nombre=https://...;otro=https://...".
func Configurar(listas, extra string) ([]Fuente, error) {
	var l []Fuente
	if !strings.EqualFold(listas, "off") {
		l = append(l, Fuentes...)
	}
	for _, x := range strings.Split(extra, ";") {
		if x = strings.TrimSpace(x); x == "" {
			continue
		}
		nombre, direccion, ok := strings.Cut(x, "=")
		u, err := url.Parse(direccion)
		if !ok || err != nil || !regexp.MustCompile(`^[a-z0-9-]{1,32}$`).MatchString(nombre) {
			return nil, fmt.Errorf("GRAVITY_LISTAS_EXTRA: cada lista es nombre=https://direccion, con el nombre en minusculas, numeros o guiones (%q)", nombre)
		}
		if u.Scheme != "https" && !(u.Scheme == "http" && u.Hostname() == "127.0.0.1") {
			return nil, fmt.Errorf("GRAVITY_LISTAS_EXTRA: %q tiene que usar https", nombre)
		}
		for _, f := range l {
			if f.ID == nombre {
				return nil, fmt.Errorf("GRAVITY_LISTAS_EXTRA: %q esta repetida", nombre)
			}
		}
		l = append(l, Fuente{ID: nombre, Nombre: nombre, URL: direccion, Cada: 6 * time.Hour})
	}
	return l, nil
}

// Nuevo prepara el gestor y carga lo descargado en otras ejecuciones, para
// detectar desde el primer momento aunque no haya internet.
func Nuevo(dir string, fuentes []Fuente) (*Gestor, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	g := &Gestor{dir: dir, ahora: time.Now, AlCambiar: func() {}, ya: make(chan struct{}, 1), cliente: &http.Client{
		Timeout: 3 * time.Minute,
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			if len(via) > 5 || r.URL.Scheme != "https" {
				return errors.New("redireccion no permitida")
			}
			return nil
		},
	}}
	for _, f := range fuentes {
		l := &lista{Fuente: f, Estado: Estado{ID: f.ID, Nombre: f.Nombre, Web: f.Web}}
		if b, err := os.ReadFile(g.ruta(f)); err == nil {
			l.c = leer(b)
			l.Dominios = len(l.c)
			if fi, err := os.Stat(g.ruta(f)); err == nil {
				l.Cambio, l.Comprobada = fi.ModTime(), fi.ModTime()
			}
		}
		g.listas = append(g.listas, l)
	}
	return g, nil
}

func (g *Gestor) ruta(f Fuente) string { return filepath.Join(g.dir, f.ID+".txt") }

// Buscar devuelve el nombre de las listas en las que esta el dominio
func (g *Gestor) Buscar(d string) []string {
	if d = Normalizar(d); d == "" {
		return nil
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	var en []string
	for _, l := range g.listas {
		if l.c.buscar(d) != "" {
			en = append(en, l.Fuente.Nombre)
		}
	}
	return en
}

// Estados devuelve la situacion de todas las listas
func (g *Gestor) Estados() []Estado {
	g.mu.RLock()
	defer g.mu.RUnlock()
	e := make([]Estado, 0, len(g.listas))
	for _, l := range g.listas {
		x := l.Estado
		x.Vieja = g.ahora().Sub(x.Comprobada) > Caduca
		e = append(e, x)
	}
	return e
}

// ActualizarYa pide mirar todas las fuentes sin esperar a su turno
func (g *Gestor) ActualizarYa() {
	select {
	case g.ya <- struct{}{}:
	default:
	}
}

// Run mantiene las listas al dia hasta que se cancele ctx
func (g *Gestor) Run(ctx context.Context) {
	toca := make([]time.Time, len(g.listas)) // cero: al arrancar tocan todas
	fallos := make([]int, len(g.listas))
	for {
		cambio := false
		for i, l := range g.listas {
			if ctx.Err() != nil {
				return
			}
			if g.ahora().Before(toca[i]) {
				continue
			}
			espera := l.Cada
			nuevo, err := g.actualizar(ctx, l)
			if err != nil && ctx.Err() == nil {
				// 5, 10, 20... minutos, sin pasar del ritmo normal
				espera = min(5*time.Minute<<min(fallos[i], 6), l.Cada)
				fallos[i]++
				log.Printf("[LISTAS] %s no se ha podido actualizar (se sigue con los %d dominios que hay): %v", l.Fuente.Nombre, l.Dominios, err)
			} else if err == nil {
				fallos[i] = 0
			}
			cambio = cambio || nuevo
			// Un poco de azar para no coincidir todos los Gravity a la vez
			toca[i] = g.ahora().Add(espera + time.Duration(rand.Int64N(int64(espera/10)+1)))
		}
		if cambio {
			g.AlCambiar()
		}
		proxima := toca0(toca)
		select {
		case <-ctx.Done():
			return
		case <-g.ya:
			clear(toca)
		case <-time.After(max(proxima.Sub(g.ahora()), time.Second)):
		}
	}
}

func toca0(t []time.Time) time.Time {
	p := time.Now().Add(time.Hour)
	for _, x := range t {
		if x.Before(p) {
			p = x
		}
	}
	return p
}

func (g *Gestor) actualizar(ctx context.Context, l *lista) (cambio bool, err error) {
	defer func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		if l.Error = ""; err != nil {
			l.Error = err.Error()
		} else {
			l.Comprobada = g.ahora()
		}
	}()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, l.URL, nil)
	if err != nil {
		return false, errors.New("la direccion no es valida")
	}
	req.Header.Set("User-Agent", "Gravity-SOC")
	if l.etag != "" {
		req.Header.Set("If-None-Match", l.etag)
	} else if l.mod != "" {
		req.Header.Set("If-Modified-Since", l.mod)
	}
	resp, err := g.cliente.Do(req)
	if err != nil {
		var ue *url.Error // sin la direccion: puede llevar una clave
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotModified {
		return false, nil
	}
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("la fuente responde HTTP %d", resp.StatusCode)
	}
	datos, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return false, err
	}
	if len(datos) > maxBytes {
		return false, errors.New("la lista ocupa demasiado")
	}
	c := leer(datos)
	// Una lista vacia o cortada dejaria ciego al SOC sin que nadie lo notara
	if antes := len(l.c); len(c) < minimo || len(c) < antes/2 {
		return false, fmt.Errorf("la descarga trae %d dominios y antes habia %d: se descarta", len(c), antes)
	}
	tmp := g.ruta(l.Fuente) + ".tmp"
	if err := os.WriteFile(tmp, datos, 0o600); err != nil {
		return false, err
	}
	if err := os.Rename(tmp, g.ruta(l.Fuente)); err != nil {
		return false, err
	}
	g.mu.Lock()
	l.c, l.Dominios, l.Cambio = c, len(c), g.ahora()
	l.etag, l.mod = resp.Header.Get("ETag"), resp.Header.Get("Last-Modified")
	g.mu.Unlock()
	log.Printf("[LISTAS] %s: %d dominios", l.Fuente.Nombre, len(c))
	return true, nil
}

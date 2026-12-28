package listas

import (
	"context"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	log.SetOutput(io.Discard)
	os.Exit(m.Run())
}

func TestFormatosYSubdominios(t *testing.T) {
	c := leer([]byte("# titulo\n! otro\n\nMalo.invalid\n0.0.0.0 hosts.invalid\n*.comodin.invalid\n||adblock.invalid^\r\n" +
		"com\n192.0.2.1\nhttps://web.invalid/ruta\nmalo.invalid\n@@||bueno.invalid^\n0.0.0.0 0.0.0.0\n::1 localhost\n"))
	if len(c) != 4 {
		t.Errorf("%d dominios, se esperaban 4", len(c))
	}
	for d, quiero := range map[string]string{
		"malo.invalid": "malo.invalid", "a.b.malo.invalid": "malo.invalid", "hosts.invalid": "hosts.invalid", "x.comodin.invalid": "comodin.invalid",
		"adblock.invalid": "adblock.invalid", "nomalo.invalid": "", "invalid": "", "ejemplo.com": "", "web.invalid": "", "bueno.invalid": "", "": "",
	} {
		if got := c.buscar(d); got != quiero {
			t.Errorf("%q: %q, se esperaba %q", d, got, quiero)
		}
	}
}

func cuerpo(prefijo string, n int) string {
	var b strings.Builder
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, "%s%d.invalid\n", prefijo, i)
	}
	return b.String()
}

type fuente struct {
	*httptest.Server
	texto, etag atomic.Value
	codigo      atomic.Int32
	completas   atomic.Int32
}

func nuevaFuente(t *testing.T) *fuente {
	f := &fuente{}
	f.codigo.Store(200)
	f.texto.Store(cuerpo("uno", 200))
	f.etag.Store("v1")
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if c := int(f.codigo.Load()); c != 200 {
			w.WriteHeader(c)
			return
		}
		w.Header().Set("ETag", f.etag.Load().(string))
		if r.Header.Get("If-None-Match") == f.etag.Load().(string) {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		f.completas.Add(1)
		io.WriteString(w, f.texto.Load().(string))
	}))
	t.Cleanup(f.Close)
	return f
}

func gestor(t *testing.T, dir string, f *fuente) *Gestor {
	t.Helper()
	g, err := Nuevo(dir, []Fuente{{ID: "prueba", Nombre: "Prueba", URL: f.URL + "/clave-secreta", Cada: time.Hour}})
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func TestActualizaYSobreviveAFallos(t *testing.T) {
	f, dir := nuevaFuente(t), t.TempDir()
	g := gestor(t, dir, f)
	paso := func(cambio, fallo bool) {
		t.Helper()
		c, err := g.actualizar(context.Background(), g.listas[0])
		if c != cambio || (err != nil) != fallo {
			t.Fatalf("cambio %v, error %v", c, err)
		}
		if err != nil && strings.Contains(err.Error(), "secreta") {
			t.Errorf("el error ensena la direccion: %v", err)
		}
	}
	quiero := func(d string, esta bool) {
		t.Helper()
		if en := g.Buscar(d); (len(en) == 1 && en[0] == "Prueba") != esta {
			t.Errorf("%s: %v", d, en)
		}
	}
	quiero("uno1.invalid", false)
	paso(true, false)
	quiero("www.UNO1.invalid.", true)
	paso(false, false) // 304
	if f.completas.Load() != 1 {
		t.Errorf("descarga %d veces lo mismo", f.completas.Load())
	}

	f.etag.Store("v2")
	for _, malo := range []string{"", "<html>mantenimiento</html>", cuerpo("dos", 99), cuerpo("dos", 60)} {
		f.texto.Store(malo)
		paso(false, true)
		quiero("uno1.invalid", true)
	}
	f.codigo.Store(500)
	paso(false, true)
	if e := g.Estados()[0]; e.Error == "" || e.Dominios != 200 || e.Vieja {
		t.Errorf("estado: %+v", e)
	}

	f.codigo.Store(200)
	f.texto.Store(cuerpo("dos", 300))
	paso(true, false)
	quiero("dos7.invalid", true)
	quiero("uno1.invalid", false) // lo que sale de la lista deja de marcarse

	// Sin internet, al reiniciar sigue sabiendo
	f.Close()
	g = gestor(t, dir, f)
	quiero("dos7.invalid", true)
	paso(false, true)
	quiero("dos7.invalid", true)
	g.ahora = func() time.Time { return time.Now().Add(Caduca + time.Minute) }
	if !g.Estados()[0].Vieja {
		t.Error("no avisa de que la lista es vieja")
	}
	if _, err := os.Stat(filepath.Join(dir, "prueba.txt.tmp")); err == nil {
		t.Error("deja ficheros a medias")
	}
}

func TestRunActualizaSoloYACuandoSePide(t *testing.T) {
	f := nuevaFuente(t)
	g := gestor(t, t.TempDir(), f)
	avisos := make(chan struct{}, 10)
	g.AlCambiar = func() { avisos <- struct{}{} }
	ctx, cancel := context.WithCancel(context.Background())
	fin := make(chan struct{})
	go func() { defer close(fin); g.Run(ctx) }()
	espera := func() {
		t.Helper()
		select {
		case <-avisos:
		case <-time.After(10 * time.Second):
			t.Fatal("no se actualiza")
		}
	}
	espera()
	f.texto.Store(cuerpo("dos", 300))
	f.etag.Store("v2")
	g.ActualizarYa()
	espera()
	if g.Buscar("dos1.invalid") == nil {
		t.Error("no usa la lista nueva")
	}
	cancel()
	<-fin
}

func TestConfigurar(t *testing.T) {
	if l, err := Configurar("", ""); err != nil || len(l) != len(Fuentes) || len(l) < 3 {
		t.Errorf("%d fuentes, error %v", len(l), err)
	}
	if l, err := Configurar("off", "mia=https://a.invalid/x?y=z; otra=http://127.0.0.1:1/"); err != nil || len(l) != 2 || l[0].URL != "https://a.invalid/x?y=z" {
		t.Errorf("%+v, error %v", l, err)
	}
	for _, mal := range []string{"sin-direccion", "a=http://otro.invalid/", "Con Espacio=https://a.invalid", "../x=https://a.invalid", "urlhaus=https://a.invalid", "a=ftp://a.invalid"} {
		if _, err := Configurar("", mal); err == nil {
			t.Errorf("acepta %q", mal)
		}
	}
	for _, f := range Fuentes {
		if !strings.HasPrefix(f.URL, "https://") || f.Cada > 24*time.Hour {
			t.Errorf("%s: %s cada %v", f.ID, f.URL, f.Cada)
		}
	}
}

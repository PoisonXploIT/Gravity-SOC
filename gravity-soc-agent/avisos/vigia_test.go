package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func con(l ...alerta) situacion { return situacion{Total: len(l), Alertas: l} }

func TestInsisteHastaQueSeRevisa(t *testing.T) {
	v, t0 := nuevoVigia(), time.Now()
	seria := alerta{ID: 1, Titulo: "a", Gravedad: "alta", Equipo: "pc"}
	pasos := []struct {
		cuando time.Duration
		s      situacion
		suena  bool
		porque string
	}{
		{0, con(), false, "nada que contar"},
		{time.Minute, con(seria), true, "alerta nueva"},
		{2 * time.Minute, con(seria), false, "acaba de avisar"},
		{6 * time.Minute, con(seria), true, "sigue sin revisar"},
		{7 * time.Minute, con(), false, "ya revisada"},
		{30 * time.Minute, con(), false, "sigue revisada"},
		{31 * time.Minute, con(seria), true, "vuelve a nueva"},
	}
	for _, p := range pasos {
		if o := v.mira(p.s, t0.Add(p.cuando)); (len(o.Alarma) > 0) != p.suena {
			t.Errorf("%v, %s: alarma=%v", p.cuando, p.porque, o.Alarma)
		}
	}
}

func TestElSilencioNoCallaLoNuevo(t *testing.T) {
	v, t0 := nuevoVigia(), time.Now()
	uno, dos := alerta{ID: 1, Gravedad: "alta"}, alerta{ID: 2, Gravedad: "critica"}
	v.mira(con(uno), t0)
	v.silencio = t0.Add(time.Hour)
	if o := v.mira(con(uno), t0.Add(10*time.Minute)); o.Alarma != nil {
		t.Error("ha sonado en silencio")
	}
	if o := v.mira(con(uno, dos), t0.Add(11*time.Minute)); len(o.Alarma) != 2 {
		t.Error("una alerta nueva tiene que sonar aunque haya silencio")
	}
	uno.Gravedad = "critica"
	if o := v.mira(con(uno, dos), t0.Add(12*time.Minute)); len(o.Alarma) != 2 {
		t.Error("si una alerta empeora tiene que sonar")
	}
	if o := v.mira(con(uno, dos), t0.Add(61*time.Minute)); len(o.Alarma) != 2 {
		t.Error("al acabar el silencio tiene que volver a insistir")
	}
}

func TestLasMediasNoInterrumpen(t *testing.T) {
	v, t0 := nuevoVigia(), time.Now()
	m := alerta{ID: 1, Titulo: "raro", Gravedad: "media", Equipo: "pc"}
	if o := v.mira(con(m), t0); o.Alarma != nil || o.Mensaje == "" {
		t.Errorf("una media es un mensaje, no una alarma: %+v", o)
	}
	if o := v.mira(con(m), t0.Add(time.Hour)); o.Alarma != nil || o.Mensaje != "" {
		t.Errorf("una media solo se dice una vez: %+v", o)
	}
}

func TestSensorCaidoYServidorSinRespuesta(t *testing.T) {
	v, t0 := nuevoVigia(), time.Now()
	s := con()
	s.Caidos = append(s.Caidos, struct {
		Nombre string    `json:"nombre"`
		Desde  time.Time `json:"desde"`
	}{"pi", t0})
	if o := nuevoVigia().mira(s, t0.Add(time.Hour)); o.Mensaje != "" {
		t.Errorf("al empezar no hay que recordar los equipos apagados: %q", o.Mensaje)
	}
	for _, p := range []struct {
		min   int
		habla bool
	}{{1, false}, {6, true}, {7, false}} {
		if o := v.mira(s, t0.Add(time.Duration(p.min)*time.Minute)); (o.Mensaje != "") != p.habla {
			t.Errorf("sensor caido, minuto %d: %q", p.min, o.Mensaje)
		}
	}
	for _, p := range []struct {
		min   int
		habla bool
	}{{10, false}, {14, false}, {15, true}, {16, false}} {
		if o := v.falla(errors.New("no llega"), t0.Add(time.Duration(p.min)*time.Minute)); (o.Mensaje != "") != p.habla {
			t.Errorf("servidor caido, minuto %d: %q", p.min, o.Mensaje)
		}
	}
	if o := v.mira(con(), t0.Add(17*time.Minute)); !strings.Contains(o.Mensaje, "vuelve") {
		t.Errorf("no dice que ha vuelto: %q", o.Mensaje)
	}
	if o := nuevoVigia().falla(errClave, t0); o.Mensaje == "" {
		t.Error("una clave anulada se dice al momento")
	}
}

func TestLeeLosDatosCopiados(t *testing.T) {
	bien := "GRAVITY_SERVER_URL=https://pi:8443/api/v1/events\r\nGRAVITY_SERVER_FINGERPRINT=sha256:" + strings.Repeat("ab", 32) + "\r\nGRAVITY_API_KEY=gsoc_x\r\n"
	if a, err := leeAjustes(bien); err != nil || a.Servidor != "https://pi:8443" || a.Clave != "gsoc_x" {
		t.Errorf("%+v %v", a, err)
	}
	for _, mal := range []string{"", "hola", "GRAVITY_API_KEY=x", strings.Replace(bien, "https", "http", 1), strings.Replace(bien, "https", "file", 1), strings.Replace(bien, "sha256:ab", "sha256:", 1)} {
		if _, err := leeAjustes(mal); err == nil {
			t.Errorf("no deberia valer: %q", mal)
		}
	}
	if _, err := leeAjustes("GRAVITY_SERVER_URL=http://127.0.0.1:8443/api/v1/events\nGRAVITY_API_KEY=x"); err != nil {
		t.Errorf("en el mismo equipo vale sin cifrar: %v", err)
	}
}

func TestConsulta(t *testing.T) {
	codigo := 200
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/avisos" || r.Header.Get("X-API-Key") != "k" {
			t.Errorf("peticion inesperada: %s", r.URL)
		}
		w.WriteHeader(codigo)
		w.Write([]byte(`{"total":1,"alertas":[{"id":7,"titulo":"x","gravedad":"critica"}],"caidos":[{"nombre":"pi","desde":"2030-01-02T03:04:05Z"}]}`))
	}))
	defer s.Close()
	q, err := nuevaConsulta(ajustes{Servidor: s.URL, Clave: "k"})
	if err != nil {
		t.Fatal(err)
	}
	if x, err := q.pide(context.Background()); err != nil || len(x.serias()) != 1 || x.Caidos[0].Desde.Year() != 2030 {
		t.Errorf("%+v %v", x, err)
	}
	codigo = 401
	if _, err := q.pide(context.Background()); !errors.Is(err, errClave) {
		t.Errorf("401: %v", err)
	}
	for _, codigo = range []int{302, 403, 404, 500} {
		if _, err := q.pide(context.Background()); err == nil {
			t.Errorf("%d tiene que ser un error", codigo)
		}
	}
}

func TestTexto(t *testing.T) {
	l := []alerta{{Titulo: "Uno\u202egpj.exe\nfalso", Equipo: "pc", Gravedad: "alta", Programa: `C:\x\y.exe`}}
	if a, b := texto(l); a != "Alerta de gravedad alta" || b != "Unogpj.exefalso\nEn pc, con y.exe" {
		t.Errorf("%q %q", a, b)
	}
	for i := 0; i < 4; i++ {
		l = append(l, alerta{Titulo: strings.Repeat("x", 500), Equipo: "pc", Gravedad: "critica"})
	}
	if a, b := texto(l); !strings.HasPrefix(a, "5 ") || !strings.HasSuffix(b, "Y 2 más.") || len(b) > 700 {
		t.Errorf("%q %q", a, b)
	}
	if w := alarma(); string(w[:4]) != "RIFF" || len(w) < 60000 || int(w[4])|int(w[5])<<8|int(w[6])<<16 != len(w)-8 {
		t.Error("el sonido no es un WAV correcto")
	}
}

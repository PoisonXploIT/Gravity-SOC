package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gravity-soc-server/db"
	"gravity-soc-server/models"
)

func ejecuta(args ...string) (int, string, string) {
	var out, errOut bytes.Buffer
	n := comando(args, &out, &errOut)
	return n, out.String(), errOut.String()
}

func TestHuella(t *testing.T) {
	t.Setenv("GRAVITY_DB_PATH", filepath.Join(t.TempDir(), "prueba.db"))
	n, una, _ := ejecuta("huella")
	if n != 0 || !strings.HasPrefix(una, "sha256:") || len(strings.TrimSpace(una)) != 71 {
		t.Fatalf("huella: %d %q", n, una)
	}
	if _, otra, _ := ejecuta("huella"); otra != una {
		t.Errorf("la huella cambia: %q y %q", una, otra)
	}
}

func TestOrdenesDeClaves(t *testing.T) {
	ruta := filepath.Join(t.TempDir(), "prueba.db")
	t.Setenv("GRAVITY_DB_PATH", ruta)

	if n, _, e := ejecuta("clave", "lista"); n != 1 || !strings.Contains(e, "GRAVITY_DB_PATH") {
		t.Errorf("lista sin base de datos: %d %s", n, e)
	}
	if _, err := os.Stat(ruta); err == nil {
		t.Error("consultar no debe crear una base de datos vacia")
	}

	n, clave, _ := ejecuta("clave", "crear", "agente", "pc-1")
	if n != 0 || !strings.HasPrefix(clave, "gsoc_") || strings.Count(clave, "\n") != 1 {
		t.Fatalf("crear: %d %q", n, clave)
	}
	if n, _, e := ejecuta("clave", "crear", "agente", "pc-1"); n != 1 || !strings.Contains(e, "Ya hay") {
		t.Errorf("crear repetida: %d %s", n, e)
	}
	if n, _, _ := ejecuta("clave", "crear", "jefe", "pc-2"); n != 1 {
		t.Errorf("tipo inventado: %d", n)
	}
	if n, o, _ := ejecuta("clave", "lista"); n != 0 || !strings.Contains(o, "pc-1") || !strings.Contains(o, "nunca") || strings.Contains(o, strings.TrimSpace(clave)) {
		t.Errorf("lista: %d %s", n, o)
	}
	if n, _, _ := ejecuta("clave", "anular", "pc-1"); n != 0 {
		t.Errorf("anular: %d", n)
	}
	if _, o, _ := ejecuta("clave", "lista"); !strings.Contains(o, "anulada") {
		t.Errorf("lista tras anular: %s", o)
	}
	for _, mal := range [][]string{{"clave"}, {"clave", "crear", "agente"}, {"claves", "lista"}, {"clave", "borrar", "x"}} {
		if n, _, e := ejecuta(mal...); n != 2 || !strings.Contains(e, "Uso:") {
			t.Errorf("%v: %d", mal, n)
		}
	}
	if n, o, _ := ejecuta("ayuda"); n != 0 || !strings.Contains(o, "Uso:") {
		t.Errorf("ayuda: %d", n)
	}
}

func TestOrdenesDeUsuarios(t *testing.T) {
	t.Setenv("GRAVITY_DB_PATH", filepath.Join(t.TempDir(), "prueba.db"))
	n, una, _ := ejecuta("usuario", "crear", "ana")
	if n != 0 || len(strings.TrimSpace(una)) != 20 {
		t.Fatalf("crear: %d %q", n, una)
	}
	if n, _, _ := ejecuta("usuario", "crear", "ana"); n != 1 {
		t.Errorf("crear repetido: %d", n)
	}
	if n, otra, _ := ejecuta("usuario", "contrasena", "ana"); n != 0 || otra == una {
		t.Errorf("contrasena: %d", n)
	}
	if n, o, _ := ejecuta("usuario", "lista"); n != 0 || o != "ana\n" {
		t.Errorf("lista: %d %q", n, o)
	}
	if n, _, _ := ejecuta("usuario", "borrar", "ana"); n != 0 {
		t.Errorf("borrar: %d", n)
	}
	for _, mal := range [][]string{{"usuario", "borrar", "ana"}, {"usuario", "contrasena", "ana"}, {"usuario", "crear", "con espacio"}} {
		if n, _, _ := ejecuta(mal...); n != 1 {
			t.Errorf("%v: %d", mal, n)
		}
	}
}

func TestMedirNoCambiaNada(t *testing.T) {
	ruta := filepath.Join(t.TempDir(), "m.db")
	t.Setenv("GRAVITY_DB_PATH", ruta)
	db.InitDB(ruta)
	if err := db.InsertEvent(models.Event{Timestamp: time.Now().UTC(), AgentID: "pc", OS: "windows", EventType: "process_creation",
		Process: models.Process{Name: `C:\Windows\System32\vssadmin.exe`, CommandLine: "vssadmin delete shadows /all /for=secreto", ProcessGuid: "{1}"}}); err != nil {
		t.Fatal(err)
	}
	db.DB.Close()
	var out, errOut strings.Builder
	if c := comando([]string{"reglas", "medir"}, &out, &errOut); c != 0 || !strings.Contains(out.String(), "critica") || !strings.Contains(out.String(), "vssadmin.exe") {
		t.Errorf("codigo %d: %s%s", c, out.String(), errOut.String())
	}
	if strings.Contains(out.String(), "secreto") {
		t.Error("sin pedir detalle ensena la orden")
	}
	out.Reset()
	if comando([]string{"reglas", "medir", "detalle"}, &out, &errOut); !strings.Contains(out.String(), "secreto") {
		t.Errorf("con detalle no ensena la orden: %s", out.String())
	}
	db.InitDB(ruta)
	defer db.DB.Close()
	if l, err := db.GetDailyCorrelations(10); err != nil || len(l) != 0 {
		t.Errorf("medir ha creado alertas: %+v, error %v", l, err)
	}
}

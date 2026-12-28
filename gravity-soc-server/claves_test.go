package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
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

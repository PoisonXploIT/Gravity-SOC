package config

import (
	"maps"
	"os"
	"path/filepath"
	"testing"
)

func TestLeerYEscribir(t *testing.T) {
	m, err := Leer([]byte("\xef\xbb\xbf# nota\r\nGRAVITY_A = uno \r\n\r\nGRAVITY_B=\r\nGRAVITY_C=\"con espacios\"\r\nGRAVITY_D=a=b#c\n"))
	quiero := map[string]string{"GRAVITY_A": "uno", "GRAVITY_C": "con espacios", "GRAVITY_D": "a=b#c"}
	if err != nil || !maps.Equal(m, quiero) {
		t.Fatalf("%v, error %v", m, err)
	}
	b, err := Escribir("Prueba", m)
	if err != nil {
		t.Fatal(err)
	}
	if otra, err := Leer(b); err != nil || !maps.Equal(otra, quiero) {
		t.Errorf("al volver a leer: %v, error %v", otra, err)
	}
	if _, err := Escribir("x", map[string]string{"GRAVITY_A": "1\nGRAVITY_B=2"}); err == nil {
		t.Error("un salto de linea cuela otra variable")
	}
	for _, malo := range []string{"PATH=/tmp", "GRAVITY_A", "hola"} {
		if _, err := Leer([]byte(malo)); err == nil {
			t.Errorf("se acepta %q", malo)
		}
	}
}

func TestElEntornoManda(t *testing.T) {
	r := filepath.Join(t.TempDir(), "x.env")
	if err := os.WriteFile(r, []byte("GRAVITY_T_UNO=fichero\nGRAVITY_T_DOS=fichero\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GRAVITY_T_UNO", "entorno")
	t.Setenv("GRAVITY_T_DOS", "")
	os.Unsetenv("GRAVITY_T_DOS")
	t.Setenv("GRAVITY_CONFIG", r)
	if usada, err := CargarSuelto(); err != nil || usada != r {
		t.Fatalf("%q, error %v", usada, err)
	}
	if a, b := os.Getenv("GRAVITY_T_UNO"), os.Getenv("GRAVITY_T_DOS"); a != "entorno" || b != "fichero" {
		t.Errorf("%q y %q", a, b)
	}
	t.Setenv("GRAVITY_CONFIG", r+".no-existe")
	if _, err := CargarSuelto(); err == nil {
		t.Error("si se indica un fichero y no esta, hay que avisar")
	}
}

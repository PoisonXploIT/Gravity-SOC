package db

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestLaClaveNoSeGuarda(t *testing.T) {
	ruta := filepath.Join(t.TempDir(), "prueba.db")
	InitDB(ruta)
	c, err := CreateKey("pc-1", RoleAgent)
	if err != nil || !strings.HasPrefix(c, "gsoc_") || len(c) < 45 {
		t.Fatalf("clave de %d caracteres, error %v", len(c), err)
	}
	if k, err := FindKey(c); err != nil || k.Name != "pc-1" || k.Role != RoleAgent {
		t.Errorf("%+v, error %v", k, err)
	}
	if _, err := FindKey(c + "x"); !errors.Is(err, ErrNoKey) {
		t.Errorf("error %v", err)
	}
	if l, err := ListKeys(); err != nil || len(l) != 1 || l[0].LastUsed == "" {
		t.Errorf("lista %+v, error %v", l, err)
	}
	DB.Close()
	ficheros, _ := filepath.Glob(ruta + "*")
	for _, f := range ficheros {
		if b, err := os.ReadFile(f); err != nil || strings.Contains(string(b), c) {
			t.Errorf("%s contiene la clave (error %v)", filepath.Base(f), err)
		}
	}
	if fi, err := os.Stat(ruta); runtime.GOOS != "windows" && (err != nil || fi.Mode().Perm() != 0o600) {
		t.Errorf("permisos %v, error %v", fi.Mode(), err)
	}
}

func TestAltasNoValidas(t *testing.T) {
	abre(t)
	for _, n := range []string{"", "con espacio", "-x", "ñ", "a\nb", strings.Repeat("a", 65)} {
		if _, err := CreateKey(n, RoleAgent); err == nil {
			t.Errorf("acepta el nombre %q", n)
		}
	}
	if _, err := CreateKey("x", RoleMaster); err == nil {
		t.Error("deja crear una clave maestra")
	}
	if _, err := CreateKey("pc-1", RoleAgent); err != nil {
		t.Fatal(err)
	}
	if _, err := CreateKey("pc-1", RoleReader); err == nil {
		t.Error("dos claves activas con el mismo nombre")
	}
	if RevokeKey("no-existe") == nil {
		t.Error("anula algo que no existe")
	}
}

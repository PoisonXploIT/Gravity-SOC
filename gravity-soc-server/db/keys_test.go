package db

import (
	"database/sql"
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

// Una actualizacion no puede dejar fuera a los agentes que ya estan dados de alta
func TestLasClavesSiguenValiendoAlActualizar(t *testing.T) {
	ruta := filepath.Join(t.TempDir(), "vieja.db")
	vieja, err := sql.Open("sqlite", ruta)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range migraciones[:7] {
		if _, err := vieja.Exec(m); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := vieja.Exec(`INSERT INTO api_keys (name, role, hash, created_at) VALUES ('pc', 'agente', ?, 'x'), ('otra', 'lectura', 'y', 'x');
		UPDATE api_keys SET revoked_at = 'x' WHERE name = 'otra';
		INSERT INTO activity VALUES ('2030-01-01', 'pc', 'process_access', 'a', 48, 48), ('2030-01-01', 'pi', 'dns_alert', '', 2, 2);
		PRAGMA user_version = 7;`, hashClave("la-de-siempre")); err != nil {
		t.Fatal(err)
	}
	vieja.Close()

	InitDB(ruta)
	t.Cleanup(func() { DB.Close() })
	if k, err := FindKey("la-de-siempre"); err != nil || k.Name != "pc" || k.Role != RoleAgent {
		t.Errorf("la clave del agente no sirve: %+v %v", k, err)
	}
	if _, err := CreateKey("avisos", RoleNotify); err != nil {
		t.Errorf("clave de avisos: %v", err)
	}
	if _, err := CreateKey("pc", RoleAgent); err == nil {
		t.Error("deja repetir un nombre activo")
	}
	var graves int
	if err := DB.QueryRow(`SELECT SUM(severe) FROM activity`).Scan(&graves); err != nil || graves != 2 {
		t.Errorf("graves = %d, %v; se esperaban solo los 2 del sensor de red", graves, err)
	}
}

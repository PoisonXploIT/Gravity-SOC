// Package config lee la configuracion de un fichero con lineas VARIABLE=valor.
// Las variables de entorno mandan sobre el fichero.
package config

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// Leer saca los valores de un fichero. Los vacios no cuentan. Solo se aceptan
// variables de Gravity: un fichero no puede cambiar el PATH ni otras.
func Leer(contenido []byte) (map[string]string, error) {
	m := map[string]string{}
	s := bufio.NewScanner(bytes.NewReader(bytes.TrimPrefix(contenido, []byte("\xef\xbb\xbf"))))
	for n := 1; s.Scan(); n++ {
		l := strings.TrimSpace(s.Text())
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		k, v, ok := strings.Cut(l, "=")
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if !ok || !strings.HasPrefix(k, "GRAVITY_") {
			return nil, fmt.Errorf("linea %d: se esperaba GRAVITY_ALGO=valor", n)
		}
		if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
			v = v[1 : len(v)-1]
		}
		if v != "" {
			m[k] = v
		}
	}
	return m, s.Err()
}

// Cargar pone en el entorno lo que dice un fichero, sin pisar lo que ya este
func Cargar(ruta string) error {
	b, err := os.ReadFile(ruta)
	if err != nil {
		return err
	}
	m, err := Leer(b)
	if err != nil {
		return fmt.Errorf("%s: %w", ruta, err)
	}
	for k, v := range m {
		if _, hay := os.LookupEnv(k); !hay {
			if err := os.Setenv(k, v); err != nil {
				return err
			}
		}
	}
	return nil
}

// CargarSuelto busca la configuracion de un programa sin instalar: la que diga
// GRAVITY_CONFIG o un .env en su misma carpeta. Devuelve la ruta usada.
func CargarSuelto() (string, error) {
	if r := os.Getenv("GRAVITY_CONFIG"); r != "" {
		return r, Cargar(r)
	}
	exe, err := os.Executable()
	if err != nil {
		return "", nil
	}
	r := filepath.Join(filepath.Dir(exe), ".env")
	if err := Cargar(r); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return "", nil
		}
		return r, err
	}
	return r, nil
}

// Escribir devuelve el contenido de un fichero de configuracion
func Escribir(titulo string, m map[string]string) ([]byte, error) {
	var b bytes.Buffer
	fmt.Fprintf(&b, "# %s\n# Tras cambiar algo, reinicia el servicio.\n", titulo)
	claves := make([]string, 0, len(m))
	for k := range m {
		claves = append(claves, k)
	}
	slices.Sort(claves)
	for _, k := range claves {
		if strings.ContainsAny(m[k], "\r\n\x00") {
			return nil, fmt.Errorf("%s no puede tener saltos de linea", k)
		}
		fmt.Fprintf(&b, "%s=%s\n", k, m[k])
	}
	return b.Bytes(), nil
}

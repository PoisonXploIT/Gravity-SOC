package main

import (
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"

	"gravity-soc-server/certs"
	"gravity-soc-server/db"
)

const ayuda = `Uso:
  gravity-server                              arranca el servidor
  gravity-server clave crear agente NOMBRE    clave para que un equipo envie eventos
  gravity-server clave crear lectura NOMBRE   clave para consultar la API
  gravity-server clave lista                  claves dadas de alta
  gravity-server clave anular NOMBRE          deja de servir al momento
  gravity-server huella                       huella del certificado, para los agentes

Usa la base de datos de GRAVITY_DB_PATH (la misma que el servidor). El servidor
puede estar en marcha: no hace falta reiniciarlo.
`

func rutaDB() string {
	if p := os.Getenv("GRAVITY_DB_PATH"); p != "" {
		return p
	}
	return "./gravity-soc.db"
}

func tlsApagado() bool { return strings.EqualFold(os.Getenv("GRAVITY_TLS"), "off") }

func configTLS() certs.Config {
	c := certs.Config{Cert: os.Getenv("GRAVITY_TLS_CERT"), Key: os.Getenv("GRAVITY_TLS_KEY"), Dir: os.Getenv("GRAVITY_TLS_DIR")}
	if c.Dir == "" {
		c.Dir = filepath.Join(filepath.Dir(rutaDB()), "gravity-tls")
	}
	if n := os.Getenv("GRAVITY_TLS_NAMES"); n != "" {
		c.Names = strings.Split(n, ",")
	}
	return c
}

func huella(out, errOut io.Writer) int {
	c := configTLS()
	cert, err := certs.Load(c)
	if err != nil {
		fmt.Fprintf(errOut, "Error: %v\n", err)
		return 1
	}
	if c.Cert == "" {
		fmt.Fprintf(errOut, "Certificado de %s. Copia la huella en GRAVITY_SERVER_FINGERPRINT de cada agente:\n", c.Dir)
	}
	fmt.Fprintln(out, certs.Fingerprint(cert.Leaf))
	return 0
}

// comando atiende las ordenes de consola y devuelve el codigo de salida
func comando(args []string, out, errOut io.Writer) int {
	if len(args) == 1 && args[0] == "huella" {
		return huella(out, errOut)
	}
	valido := len(args) >= 2 && args[0] == "clave" &&
		(args[1] == "crear" && len(args) == 4 || args[1] == "anular" && len(args) == 3 || args[1] == "lista" && len(args) == 2)
	if !valido {
		if len(args) == 1 && (args[0] == "ayuda" || args[0] == "-h" || args[0] == "--help") {
			fmt.Fprint(out, ayuda)
			return 0
		}
		fmt.Fprint(errOut, ayuda)
		return 2
	}

	ruta := rutaDB()
	if abs, err := filepath.Abs(ruta); err == nil {
		fmt.Fprintf(errOut, "Base de datos: %s\n", abs)
	}
	// Solo crear puede estrenar una base de datos: en lo demas, que no exista
	// quiere decir que GRAVITY_DB_PATH apunta a otro sitio.
	if _, err := os.Stat(ruta); err != nil && args[1] != "crear" {
		fmt.Fprintf(errOut, "Error: no existe esa base de datos. Revisa GRAVITY_DB_PATH\n")
		return 1
	}
	db.InitDB(ruta)
	defer db.DB.Close()

	var err error
	switch args[1] {
	case "crear":
		var clave string
		if clave, err = db.CreateKey(args[3], db.Role(args[2])); err == nil {
			fmt.Fprintf(errOut, "Clave de %s para %q. Guardala ahora: no se vuelve a mostrar.\n", args[2], args[3])
			fmt.Fprintln(out, clave)
		}
	case "anular":
		if err = db.RevokeKey(args[2]); err == nil {
			fmt.Fprintf(errOut, "Clave de %q anulada.\n", args[2])
		}
	case "lista":
		var claves []db.Key
		if claves, err = db.ListKeys(); err == nil {
			t := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
			fmt.Fprintln(t, "NOMBRE\tTIPO\tCREADA (UTC)\tULTIMO USO (UTC)\tESTADO")
			for _, k := range claves {
				uso, estado := k.LastUsed, "activa"
				if uso == "" {
					uso = "nunca"
				}
				if k.RevokedAt != "" {
					estado = "anulada " + k.RevokedAt
				}
				fmt.Fprintf(t, "%s\t%s\t%s\t%s\t%s\n", k.Name, k.Role, k.CreatedAt, uso, estado)
			}
			err = t.Flush()
		}
	}
	if err != nil {
		fmt.Fprintf(errOut, "Error: %v\n", err)
		return 1
	}
	return 0
}

// avisarClaves explica en el registro como esta protegida la API
func avisarClaves() {
	claves, err := db.ListKeys()
	if err != nil {
		log.Printf("[CLAVES] No se pueden leer: %v", err)
		return
	}
	activas := 0
	for _, k := range claves {
		if k.RevokedAt == "" {
			activas++
		}
	}
	maestra := os.Getenv("GRAVITY_API_KEY")
	log.Printf("[CLAVES] Activas: %d", activas)
	switch {
	case maestra != "" && len(maestra) < 16:
		log.Printf("[CLAVES] AVISO: GRAVITY_API_KEY es corta (%d caracteres) y da acceso a todo", len(maestra))
	case maestra != "":
		log.Printf("[CLAVES] AVISO: GRAVITY_API_KEY da acceso a todo. Mejor una clave por agente: gravity-server clave crear agente NOMBRE")
	case activas == 0:
		log.Printf("[CLAVES] AVISO: no hay ninguna clave y se rechaza todo. Crea una: gravity-server clave crear agente NOMBRE")
	}
}

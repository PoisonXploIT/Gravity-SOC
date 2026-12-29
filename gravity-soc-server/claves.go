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
  gravity-server clave crear avisos NOMBRE    clave para el programa de avisos de Windows
  gravity-server clave lista                  claves dadas de alta
  gravity-server clave anular NOMBRE          deja de servir al momento
  gravity-server usuario crear NOMBRE         usuario para la interfaz web
  gravity-server usuario contrasena NOMBRE    le pone una contrasena nueva
  gravity-server usuario borrar NOMBRE
  gravity-server usuario lista
  gravity-server reglas                       que comportamientos se vigilan
  gravity-server reglas medir                 que habrian encontrado en lo ya guardado; solo cuenta, no crea alertas
  gravity-server reglas medir detalle         lo mismo, con las ordenes de cada programa
  gravity-server huella                       huella del certificado, para los agentes
  gravity-server instalar                     lo instala como servicio, para que arranque solo
  gravity-server desinstalar                  quita el servicio; pregunta si tambien los datos
  gravity-server estado                       dice si esta instalado y en marcha
  gravity-server version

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
	if len(args) >= 2 && args[0] == "reglas" && args[1] == "medir" && (len(args) == 2 || len(args) == 3 && args[2] == "detalle") {
		return medirReglas(len(args) == 3, out, errOut)
	}
	usuario := len(args) >= 2 && args[0] == "usuario" && (args[1] == "lista" && len(args) == 2 ||
		(args[1] == "crear" || args[1] == "contrasena" || args[1] == "borrar") && len(args) == 3)
	valido := usuario || len(args) >= 2 && args[0] == "clave" &&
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
	if usuario {
		if err = ordenUsuario(args[1:], out, errOut); err != nil {
			fmt.Fprintf(errOut, "Error: %v\n", err)
			return 1
		}
		return 0
	}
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

func ordenUsuario(args []string, out, errOut io.Writer) error {
	switch args[0] {
	case "lista":
		l, err := db.ListUsers()
		for _, n := range l {
			fmt.Fprintln(out, n)
		}
		return err
	case "borrar":
		return db.DeleteUser(args[1])
	}
	hacer := db.CreateUser
	if args[0] == "contrasena" {
		hacer = db.ResetUser
	}
	c, err := hacer(args[1])
	if err != nil {
		return err
	}
	fmt.Fprintf(errOut, "Contrasena de %q. No se vuelve a mostrar; puedes cambiarla dentro de la interfaz.\n", args[1])
	fmt.Fprintln(out, c)
	return nil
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
	if u, err := db.ListUsers(); err == nil && len(u) == 0 {
		log.Printf("[USUARIOS] Nadie puede entrar en la interfaz web. Crea el primero: gravity-server usuario crear NOMBRE")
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

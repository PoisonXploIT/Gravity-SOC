package servicio

import (
	"bufio"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"gravity-soc-comun/config"
)

// Consola son las preguntas hechas a quien esta delante
func Consola(si bool) Preguntas {
	return Preguntas{In: bufio.NewReader(os.Stdin), Out: os.Stdout, Si: si}
}

// Opcion crea las opciones de una orden, con los errores en claro
func Opcion(nombre string) (*flag.FlagSet, *bool) {
	f := flag.NewFlagSet(nombre, flag.ContinueOnError)
	f.Bool("ventana", false, "uso interno")
	return f, f.Bool("si", false, "no pregunta: acepta lo recomendado")
}

// ConAdmin ejecuta una orden de instalacion, pidiendo permiso si hace falta, y
// devuelve el codigo de salida
func ConAdmin(f func() error) int {
	if !Admin() {
		otra, err := Elevar()
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			return 1
		}
		if otra {
			fmt.Println("Sigue en la ventana nueva.")
			return 0
		}
	}
	codigo := 0
	if err := f(); err != nil {
		fmt.Fprintf(os.Stderr, "\nError: %v\n", err)
		codigo = 1
	}
	PausaFinal()
	return codigo
}

// Orden ejecuta el programa instalado y devuelve lo que escribe. No hereda la
// configuracion de esta consola: tiene que usar la suya.
func (s Servicio) Orden(args ...string) (string, error) {
	c := exec.Command(s.Rutas().Programa, args...)
	c.Env = EntornoLimpio()
	var errores strings.Builder
	c.Stderr = &errores
	b, err := c.Output()
	if err != nil {
		return "", fmt.Errorf("%s %s: %w: %s", s.Programa, strings.Join(args, " "), err, strings.TrimSpace(errores.String()))
	}
	return strings.TrimSpace(string(b)), nil
}

// EntornoLimpio es el entorno sin las variables de Gravity
func EntornoLimpio() []string {
	var l []string
	for _, v := range os.Environ() {
		if !strings.HasPrefix(strings.ToUpper(v), "GRAVITY_") {
			l = append(l, v)
		}
	}
	return l
}

// ConfigAnterior es la que quedo de una instalacion, o nil
func (s Servicio) ConfigAnterior() (map[string]string, error) {
	b, err := os.ReadFile(s.Rutas().Config)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return config.Leer(b)
}

// OrdenDesinstalar atiende "desinstalar"
func (s Servicio) OrdenDesinstalar(args []string) int {
	f, si := Opcion("desinstalar")
	borrar := f.Bool("borrar-datos", false, "borra tambien los datos y la configuracion")
	if f.Parse(args) != nil || f.NArg() > 0 {
		return 2
	}
	if _, err := os.Stat(s.Rutas().Config); !s.Instalado() && os.IsNotExist(err) {
		fmt.Printf("%s no está instalado.\n", s.Titulo)
		return 0
	}
	return ConAdmin(func() error {
		r, p := s.Rutas(), Consola(*si)
		if !*si {
			seguir, err := p.Confirma(fmt.Sprintf("¿Quitar %s de este equipo?", s.Titulo), false)
			if err != nil || !seguir {
				return err
			}
			if !*borrar {
				if *borrar, err = p.Confirma(fmt.Sprintf("¿Borrar también sus datos y su configuración (%s)? No se puede deshacer", r.Datos), false); err != nil {
					return err
				}
			}
		}
		if err := s.Desinstalar(*borrar); err != nil {
			return err
		}
		fmt.Printf("%s ya no está instalado.\n", s.Titulo)
		if !*borrar {
			fmt.Printf("Se conservan los datos en %s y la configuración en %s.\nPara borrarlos: %s desinstalar --borrar-datos\n", r.Datos, r.Config, s.Programa)
		}
		return nil
	})
}

// OrdenEstado atiende "estado"
func (s Servicio) OrdenEstado() int {
	r, e := s.Rutas(), s.Estado()
	fmt.Printf("%s: %s\nVersión: %s\n", s.Titulo, e, VersionLarga())
	if e == "sin instalar" {
		return 1
	}
	fmt.Printf("Programa: %s\nConfiguración: %s\nDatos: %s\nRegistro: %s\n", r.Programa, r.Config, r.Datos, s.ComoVerRegistro())
	return 0
}

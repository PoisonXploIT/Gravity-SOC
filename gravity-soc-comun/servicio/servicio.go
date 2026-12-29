// Package servicio instala Gravity como servicio de Windows o de Linux
// (systemd), para que arranque solo al encender el equipo. Cada programa corre
// con una cuenta propia sin privilegios.
package servicio

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"syscall"

	"gravity-soc-comun/config"
)

// Version la pone el empaquetador al compilar
var Version = "desarrollo"

// VersionLarga anade el commit, si se sabe
func VersionLarga() string {
	if i, ok := debug.ReadBuildInfo(); ok {
		for _, s := range i.Settings {
			if s.Key == "vcs.revision" && len(s.Value) >= 7 {
				return Version + " (" + s.Value[:7] + ")"
			}
		}
	}
	return Version
}

// Servicio describe uno de los dos programas
type Servicio struct {
	Programa    string // nombre del ejecutable, sin .exe
	Corto       string // "servidor" o "agente"
	Titulo      string
	Descripcion string
}

// Rutas son los sitios que usa un servicio instalado
type Rutas struct {
	Programa string
	Config   string
	Datos    string
}

// Opciones de una instalacion
type Opciones struct {
	Config     map[string]string
	Grupos     []string // Linux: grupos de mas, para leer un registro
	LeeEventos bool     // Windows: permiso para leer el registro de Sysmon
	Puerto     string   // Windows: puerto que se abre en el cortafuegos; vacio, ninguno
}

// ErrSinPermiso indica que hace falta ser administrador
var ErrSinPermiso = errors.New(map[bool]string{true: "hace falta ser administrador: abre la consola con «Ejecutar como administrador»", false: "hace falta ser administrador: ponle sudo delante"}[runtime.GOOS == "windows"])

// ErrAntes acompana a los fallos anteriores a cambiar nada: no hay que deshacer
var ErrAntes = errors.New("no se ha cambiado nada")

// SinRestos comprueba que no haya datos sin su configuracion: no son de esta
// instalacion, y ni se mezclan ni se borran.
func (s Servicio) SinRestos() error {
	d := s.Rutas().Datos
	l, err := os.ReadDir(d)
	if errors.Is(err, os.ErrNotExist) || err == nil && len(l) == 0 {
		return nil
	}
	if err != nil {
		return errors.Join(err, ErrAntes)
	}
	return errors.Join(fmt.Errorf("en %s hay datos, pero falta su configuración (%s). Recupérala o cambia el nombre de esa carpeta", d, s.Rutas().Config), ErrAntes)
}

// SoyElInstalado dice si este proceso es el programa instalado
func (s Servicio) SoyElInstalado() bool {
	exe, err := os.Executable()
	if err != nil {
		return false
	}
	if r, err := filepath.EvalSymlinks(exe); err == nil {
		exe = r
	}
	a, err1 := os.Stat(exe)
	b, err2 := os.Stat(s.Rutas().Programa)
	return err1 == nil && err2 == nil && os.SameFile(a, b)
}

// usaLaInstalada dice si hay que usar la configuracion del servicio. Estar en su
// sitio no basta: tambien puede ser una imagen de Docker o una copia a mano.
func (s Servicio) usaLaInstalada() bool {
	if os.Getenv("GRAVITY_CONFIG") != "" || !s.SoyElInstalado() {
		return false
	}
	_, err := os.Stat(s.Rutas().Config)
	return !errors.Is(err, os.ErrNotExist) || s.Instalado()
}

// CargarConfig lee la configuracion que toque. El programa instalado usa
// siempre la suya, y sus ordenes de consola tambien.
func (s Servicio) CargarConfig() error {
	if s.usaLaInstalada() {
		err := config.Cargar(s.Rutas().Config)
		if errors.Is(err, os.ErrPermission) {
			return ErrSinPermiso
		}
		if err != nil {
			return err
		}
		return s.bajarPrivilegios()
	}
	r, err := config.CargarSuelto()
	if err == nil && r != "" {
		log.Printf("[CONFIG] Leida de %s", r)
	}
	return err
}

// enConsola ejecuta f hasta que se pulse Ctrl+C o el sistema pida parar
func enConsola(f func(context.Context) error) error {
	ctx, parar := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer parar()
	return f(ctx)
}

// Preguntas lee las respuestas de quien instala
type Preguntas struct {
	In  *bufio.Reader
	Out io.Writer
	Si  bool // no preguntar: vale lo recomendado
}

// Elige pregunta entre varias opciones; la primera es la recomendada
func (p Preguntas) Elige(que string, opciones ...string) (int, error) {
	if p.Si {
		return 0, nil
	}
	fmt.Fprintf(p.Out, "\n%s\n", que)
	for i, o := range opciones {
		fmt.Fprintf(p.Out, "  %d. %s\n", i+1, o)
	}
	for {
		r, err := p.Texto("Número", "1")
		if err != nil {
			return 0, err
		}
		if len(r) == 1 && r[0] >= '1' && int(r[0]-'0') <= len(opciones) {
			return int(r[0] - '1'), nil
		}
		fmt.Fprintf(p.Out, "Escribe un número del 1 al %d.\n", len(opciones))
	}
}

// Texto pide un dato; con Intro vale el que se propone
func (p Preguntas) Texto(que, defecto string) (string, error) {
	if p.Si {
		return defecto, nil
	}
	if defecto != "" {
		que += " [" + defecto + "]"
	}
	fmt.Fprintf(p.Out, "%s: ", que)
	l, err := p.In.ReadString('\n')
	l = strings.TrimSpace(l)
	if err != nil && l == "" {
		return "", errors.New("instalación cancelada: no hay más respuestas")
	}
	if l == "" {
		return defecto, nil
	}
	return l, nil
}

// Confirma pide un si o un no
func (p Preguntas) Confirma(que string, defecto bool) (bool, error) {
	d := "n"
	if defecto {
		d = "s"
	}
	for {
		r, err := p.Texto(que+" (s/n)", d)
		if err != nil {
			return false, err
		}
		switch strings.ToLower(r) {
		case "s", "si", "sí":
			return true, nil
		case "n", "no":
			return false, nil
		}
	}
}

// Variables lee lineas VARIABLE=valor hasta una vacia o el final
func (p Preguntas) Variables() (map[string]string, error) {
	var b strings.Builder
	for {
		l, err := p.In.ReadString('\n')
		vacia := strings.TrimSpace(l) == ""
		if !vacia {
			b.WriteString(strings.TrimSpace(l) + "\n")
		}
		if err != nil || vacia && b.Len() > 0 {
			return config.Leer([]byte(b.String()))
		}
	}
}

// copiarPrograma pone este ejecutable en su sitio sin dejarlo nunca a medias
func copiarPrograma(origen, destino string) error {
	in, err := os.Open(origen)
	if err != nil {
		return err
	}
	defer in.Close()
	nuevo := destino + ".nuevo"
	os.Remove(nuevo)
	out, err := os.OpenFile(nuevo, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		os.Remove(nuevo)
		return err
	}
	if err := errors.Join(out.Sync(), out.Close(), os.Chmod(nuevo, 0o755)); err != nil {
		os.Remove(nuevo)
		return err
	}
	if err := os.Rename(nuevo, destino); err != nil {
		os.Remove(nuevo)
		return err
	}
	return nil
}

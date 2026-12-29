package servicio

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"gravity-soc-comun/config"
)

func (s Servicio) unidad() string { return "gravity-" + s.Corto + ".service" }
func (s Servicio) cuenta() string { return "gravity-" + s.Corto }
func (s Servicio) rutaUnidad() string {
	return "/etc/systemd/system/" + s.unidad()
}

// Rutas donde queda instalado
func (s Servicio) Rutas() Rutas {
	return Rutas{Programa: "/usr/local/bin/" + s.Programa, Config: "/etc/gravity-soc/" + s.Corto + ".env", Datos: "/var/lib/gravity-soc/" + s.Corto}
}

// Ejecutar trabaja hasta que systemd o Ctrl+C pidan parar
func (s Servicio) Ejecutar(f func(context.Context) error) error { return enConsola(f) }

// Admin dice si se puede instalar
func Admin() bool { return os.Geteuid() == 0 }

// Elevar no existe en Linux: se usa sudo
func Elevar() (bool, error) { return false, ErrSinPermiso }

// PausaFinal no hace falta en Linux
func PausaFinal() {}

func orden(nombre string, args ...string) (string, error) {
	c := exec.Command(nombre, args...)
	c.Env = append(os.Environ(), "LC_ALL=C")
	b, err := c.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%s %s: %w: %s", nombre, strings.Join(args, " "), err, bytes.TrimSpace(b))
	}
	return strings.TrimSpace(string(b)), nil
}

func (s Servicio) ids() (uid, gid int, err error) {
	u, err := user.Lookup(s.cuenta())
	if err != nil {
		return 0, 0, err
	}
	uid, err1 := strconv.Atoi(u.Uid)
	gid, err2 := strconv.Atoi(u.Gid)
	return uid, gid, errors.Join(err1, err2)
}

// bajarPrivilegios hace que las ordenes de consola con sudo trabajen con la
// cuenta del servicio: si no, dejarian ficheros de root que el no puede abrir.
func (s Servicio) bajarPrivilegios() error {
	if os.Geteuid() != 0 {
		return nil
	}
	uid, gid, err := s.ids()
	if err != nil {
		return err
	}
	if uid == 0 {
		return fmt.Errorf("la cuenta %s no puede ser root", s.cuenta())
	}
	if err := os.Chdir(s.Rutas().Datos); err != nil {
		return err
	}
	return errors.Join(syscall.Setgroups([]int{gid}), syscall.Setgid(gid), syscall.Setuid(uid))
}

// Instalado dice si ya hay una instalacion
func (s Servicio) Instalado() bool {
	_, err := os.Stat(s.rutaUnidad())
	return err == nil
}

// Estado en una palabra: "en marcha", "parado" o "sin instalar"
func (s Servicio) Estado() string {
	if !s.Instalado() {
		return "sin instalar"
	}
	if _, err := orden("systemctl", "is-active", "--quiet", s.unidad()); err != nil {
		return "parado"
	}
	return "en marcha"
}

func (s Servicio) textoUnidad(grupos []string) string {
	r, mas := s.Rutas(), ""
	if len(grupos) > 0 {
		mas = "SupplementaryGroups=" + strings.Join(grupos, " ") + "\n"
	}
	return fmt.Sprintf(`# Creado por "%s instalar"
[Unit]
Description=%s
Wants=network-online.target
After=network-online.target
StartLimitIntervalSec=0

[Service]
ExecStart=%s
WorkingDirectory=%s
User=%s
Group=%s
%sRestart=always
RestartSec=5
UMask=0077

# Solo puede escribir en su carpeta y no puede ganar permisos
NoNewPrivileges=yes
CapabilityBoundingSet=
ProtectSystem=strict
ReadWritePaths=%s
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service

[Install]
WantedBy=multi-user.target
`, s.Programa, s.Titulo, r.Programa, r.Datos, s.cuenta(), s.cuenta(), mas, r.Datos)
}

func carpeta(ruta string, permisos os.FileMode, uid, gid int) error {
	if err := os.MkdirAll(ruta, permisos); err != nil {
		return err
	}
	if i, err := os.Lstat(ruta); err != nil {
		return err
	} else if !i.IsDir() {
		return fmt.Errorf("%s no es una carpeta", ruta)
	}
	return errors.Join(os.Chown(ruta, uid, gid), os.Chmod(ruta, permisos))
}

// Preparar copia el programa y crea la cuenta, las carpetas y el servicio, sin
// arrancarlo. Sobre una instalacion anterior solo cambia el programa, y la
// configuracion si se da otra.
func (s Servicio) Preparar(o Opciones) error {
	if !Admin() {
		return ErrSinPermiso
	}
	if _, err := os.Stat("/run/systemd/system"); err != nil {
		return errors.Join(errors.New("este sistema no usa systemd: usa Docker o arráncalo a mano, como explica el README"), ErrAntes)
	}
	if s.Instalado() {
		if err := s.Parar(); err != nil {
			return err
		}
	}
	r := s.Rutas()
	if _, err := user.Lookup(s.cuenta()); err != nil {
		if _, err := orden("useradd", "--system", "--user-group", "--no-create-home", "--home-dir", r.Datos, "--shell", "/usr/sbin/nologin", s.cuenta()); err != nil {
			return err
		}
	}
	uid, gid, err := s.ids()
	if err != nil {
		return err
	}
	if err := errors.Join(carpeta("/etc/gravity-soc", 0o755, 0, 0), carpeta("/var/lib/gravity-soc", 0o755, 0, 0), carpeta(r.Datos, 0o700, uid, gid)); err != nil {
		return err
	}
	if !s.SoyElInstalado() {
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		if err := copiarPrograma(exe, r.Programa); err != nil {
			return err
		}
	}
	if o.Config != nil {
		b, err := config.Escribir(s.Titulo, o.Config)
		if err != nil {
			return err
		}
		if err := escribirNuevo(r.Config, b, 0o640, gid); err != nil {
			return err
		}
	}
	if o.Config != nil || !s.Instalado() {
		if err := escribirNuevo(s.rutaUnidad(), []byte(s.textoUnidad(o.Grupos)), 0o644, 0); err != nil {
			return err
		}
	}
	_, err = orden("systemctl", "daemon-reload")
	return err
}

func escribirNuevo(ruta string, b []byte, permisos os.FileMode, gid int) error {
	nuevo := ruta + ".nuevo"
	os.Remove(nuevo)
	if err := os.WriteFile(nuevo, b, 0o600); err != nil {
		return err
	}
	if err := errors.Join(os.Chown(nuevo, 0, gid), os.Chmod(nuevo, permisos)); err != nil {
		os.Remove(nuevo)
		return err
	}
	return os.Rename(nuevo, ruta)
}

// Arrancar lo pone en marcha ahora y en cada encendido
func (s Servicio) Arrancar() error {
	if _, err := orden("systemctl", "enable", "--now", s.unidad()); err != nil {
		return err
	}
	time.Sleep(1500 * time.Millisecond)
	if s.Estado() != "en marcha" {
		l, _ := orden("journalctl", "-u", s.unidad(), "-n", "5", "--no-pager", "-o", "cat")
		return fmt.Errorf("el servicio no se mantiene en marcha:\n%s", l)
	}
	return nil
}

// Parar lo detiene
func (s Servicio) Parar() error {
	_, err := orden("systemctl", "stop", s.unidad())
	return err
}

// Desinstalar quita el servicio y el programa. Los datos y la configuracion,
// solo si se pide.
func (s Servicio) Desinstalar(borrarDatos bool) error {
	if !Admin() {
		return ErrSinPermiso
	}
	r := s.Rutas()
	if s.Instalado() {
		if _, err := orden("systemctl", "disable", "--now", s.unidad()); err != nil {
			return err
		}
	}
	err := errors.Join(quita(s.rutaUnidad()), quita(r.Programa))
	if _, e := orden("systemctl", "daemon-reload"); e != nil {
		err = errors.Join(err, e)
	}
	orden("systemctl", "reset-failed", s.unidad()) // solo falla si no habia nada que olvidar
	if !borrarDatos {
		return err
	}
	err = errors.Join(err, quita(r.Config), os.RemoveAll(r.Datos))
	os.Remove("/etc/gravity-soc") // solo si quedan vacias: puede estar el otro programa
	os.Remove("/var/lib/gravity-soc")
	if _, e := user.Lookup(s.cuenta()); e == nil {
		if _, e := orden("userdel", s.cuenta()); e != nil {
			err = errors.Join(err, e)
		}
	}
	return err
}

func quita(ruta string) error {
	if err := os.Remove(ruta); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// ComoVerRegistro dice donde mirar que esta haciendo
func (s Servicio) ComoVerRegistro() string {
	return "journalctl -u gravity-" + s.Corto + " -f"
}

// PuedeLeer dice si la cuenta del servicio puede leer un fichero y, si solo le
// falta estar en su grupo, cual es.
func (s Servicio) PuedeLeer(ruta string) (grupo string, ok bool) {
	uid, gid, err := s.ids()
	if err != nil {
		return "", false
	}
	prueba := func(grupos []uint32) bool {
		c := exec.Command("/usr/bin/head", "-c", "0", "--", ruta)
		c.Dir = "/"
		c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid), Groups: grupos}}
		return c.Run() == nil
	}
	if prueba(nil) {
		return "", true
	}
	for _, x := range []string{ruta, filepath.Dir(ruta)} {
		i, err := os.Stat(x)
		if err != nil {
			continue
		}
		g := i.Sys().(*syscall.Stat_t).Gid
		if g != 0 && prueba([]uint32{g}) { // nunca el grupo de root
			if n, err := user.LookupGroupId(strconv.Itoa(int(g))); err == nil {
				return n.Name, true
			}
		}
	}
	return "", false
}

// PreparaRegistro no hace nada en Linux: systemd recoge lo que se escribe
func (s Servicio) PreparaRegistro() {}

// empaquetar compila Gravity y prepara un paquete por sistema, con su
// instalador y las huellas SHA-256.
// Uso, desde gravity-soc-comun: go run ./empaquetar -version 3.0.0
package main

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"crypto/sha256"
	_ "embed"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

//go:embed LEEME-windows.txt
var leemeWindows string

//go:embed LEEME-linux.txt
var leemeLinux string

type fichero struct {
	nombre     string
	datos      []byte
	ejecutable bool
}

var sistemas = []struct{ so, arq, nombre string }{
	{"windows", "amd64", "windows-x64"}, {"linux", "amd64", "linux-x64"},
	{"linux", "arm64", "linux-arm64"}, {"linux", "arm", "linux-armv6"},
}

func main() {
	log.SetFlags(0)
	version := flag.String("version", "", "version, como 3.0.0")
	salida := flag.String("salida", filepath.Join("..", "dist"), "carpeta de salida")
	flag.Parse()
	if !regexp.MustCompile(`^\d+\.\d+\.\d+(-[a-z0-9.]+)?$`).MatchString(*version) {
		log.Fatal("falta -version, como 3.0.0 o 3.0.0-beta.1")
	}
	if err := empaquetar(*version, *salida); err != nil {
		log.Fatal(err)
	}
}

func empaquetar(version, salida string) error {
	if err := os.MkdirAll(salida, 0o755); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp("", "gravity-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	licencia, err := os.ReadFile("../LICENSE")
	if err != nil {
		return err
	}
	sysmon, err := os.ReadFile("../gravity-soc-agent/gravity-sysmon.xml")
	if err != nil {
		return err
	}

	var huellas strings.Builder
	for _, s := range sistemas {
		windows := s.so == "windows"
		var l []fichero
		programas := []string{"server", "agent"}
		if windows {
			programas = append(programas, "avisos")
		}
		for _, m := range programas {
			nombre, modulo, paquete, opciones := "gravity-"+m, m, ".", "-s -w -X gravity-soc-comun/servicio.Version="+version
			if m == "avisos" { // es una ventana, no una orden de consola
				modulo, paquete, opciones = "agent", "./avisos", opciones+" -H windowsgui"
			}
			if windows {
				nombre += ".exe"
			}
			ruta := filepath.Join(tmp, s.nombre+"-"+nombre)
			c := exec.Command("go", "build", "-trimpath", "-ldflags", opciones, "-o", ruta, paquete)
			c.Dir = filepath.Join("..", "gravity-soc-"+modulo)
			c.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS="+s.so, "GOARCH="+s.arq, "GOARM=6")
			c.Stdout, c.Stderr = os.Stdout, os.Stderr
			if err := c.Run(); err != nil {
				return fmt.Errorf("compilando %s para %s: %w", nombre, s.nombre, err)
			}
			b, err := os.ReadFile(ruta)
			if err != nil {
				return err
			}
			l = append(l, fichero{nombre, b, true})
		}
		l = append(l, fichero{"LICENSE.txt", licencia, false})
		carpeta := "gravity-soc-" + version + "-" + s.nombre
		destino := filepath.Join(salida, carpeta)
		if windows {
			l = append(l, fichero{"LEEME.txt", []byte("\ufeff" + crlf(leemeWindows)), false}, fichero{"gravity-sysmon.xml", sysmon, false},
				fichero{"INSTALAR.cmd", []byte(lanzador("gravity-server.exe", "instalar")), false},
				fichero{"INSTALAR SOLO EL AGENTE.cmd", []byte(lanzador("gravity-agent.exe", "instalar")), false},
				fichero{"DESINSTALAR.cmd", []byte(lanzador("gravity-agent.exe", "desinstalar") + "gravity-server.exe desinstalar\r\nif errorlevel 1 pause\r\n"), false})
			destino += ".zip"
			err = enZip(destino, carpeta, l)
		} else {
			l = append(l, fichero{"LEEME.txt", []byte(leemeLinux), false})
			destino += ".tar.gz"
			err = enTar(destino, carpeta, l)
		}
		if err != nil {
			return err
		}
		b, err := os.ReadFile(destino)
		if err != nil {
			return err
		}
		fmt.Fprintf(&huellas, "%x  %s\n", sha256.Sum256(b), filepath.Base(destino))
		fmt.Printf("%s (%.1f MB)\n", destino, float64(len(b))/1e6)
	}
	return os.WriteFile(filepath.Join(salida, "SHA256SUMS.txt"), []byte(huellas.String()), 0o644)
}

func crlf(s string) string { return strings.ReplaceAll(s, "\n", "\r\n") }

// lanzador es un .cmd que se abre con doble clic. El programa pide permiso de
// administrador por si mismo.
func lanzador(programa, orden string) string {
	return crlf("@echo off\ncd /d \"%~dp0\"\nif not exist " + programa + " (\n  echo Extrae primero todos los ficheros del .zip en una carpeta.\n  pause\n  exit /b 1\n)\n" +
		programa + " " + orden + "\nif errorlevel 1 pause\n")
}

func enZip(ruta, carpeta string, l []fichero) error {
	f, err := os.Create(ruta)
	if err != nil {
		return err
	}
	z := zip.NewWriter(f)
	for _, x := range l {
		w, err := z.Create(carpeta + "/" + x.nombre)
		if err != nil {
			return errors.Join(err, f.Close())
		}
		if _, err := w.Write(x.datos); err != nil {
			return errors.Join(err, f.Close())
		}
	}
	return errors.Join(z.Close(), f.Close())
}

func enTar(ruta, carpeta string, l []fichero) error {
	f, err := os.Create(ruta)
	if err != nil {
		return err
	}
	g := gzip.NewWriter(f)
	t := tar.NewWriter(g)
	for _, x := range l {
		modo := int64(0o644)
		if x.ejecutable {
			modo = 0o755
		}
		// Sin fecha ni dueno: el mismo codigo da siempre el mismo paquete
		if err := t.WriteHeader(&tar.Header{Name: carpeta + "/" + x.nombre, Mode: modo, Size: int64(len(x.datos)), ModTime: time.Unix(0, 0)}); err != nil {
			return errors.Join(err, f.Close())
		}
		if _, err := io.Copy(t, strings.NewReader(string(x.datos))); err != nil {
			return errors.Join(err, f.Close())
		}
	}
	return errors.Join(t.Close(), g.Close(), f.Close())
}

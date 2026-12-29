package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"gravity-soc-comun/servicio"
)

var yo = servicio.Servicio{Programa: "gravity-server", Corto: "servidor", Titulo: "Gravity SOC Servidor",
	Descripcion: "Recibe los eventos de los sensores de Gravity, busca dominios maliciosos y sirve la interfaz web."}

// ordenInstalar atiende "instalar"
func ordenInstalar(args []string) int {
	f, si := servicio.Opcion("instalar")
	modo := f.String("modo", "", "personal (ocupa poco) o empresa (guarda el maximo)")
	red := f.Bool("red", false, "acepta eventos de otros equipos; sin esto, solo de este")
	puerto := f.Int("puerto", 8443, "puerto de la interfaz y de los sensores")
	usuario := f.String("usuario", "", "nombre del primer usuario de la interfaz")
	sinAgente := f.Bool("sin-agente", false, "no ofrece vigilar tambien este equipo")
	if f.Parse(args) != nil || f.NArg() > 0 {
		return 2
	}
	return servicio.ConAdmin(func() error {
		return instalar(servicio.Consola(*si), *modo, *red, *puerto, *usuario, *sinAgente)
	})
}

func instalar(p servicio.Preguntas, modo string, red bool, puerto int, usuario string, sinAgente bool) error {
	r := yo.Rutas()
	anterior, err := yo.ConfigAnterior()
	if err != nil {
		return err
	}
	if yo.Instalado() || anterior != nil {
		if anterior == nil {
			return fmt.Errorf("falta %s. Desinstala y vuelve a instalar", r.Config)
		}
		fmt.Println("Ya había una instalación: se pone este programa y se conservan los datos y la configuración.")
		if err := yo.Preparar(servicio.Opciones{Puerto: puertoAbierto(anterior["GRAVITY_PORT"])}); err != nil {
			return err
		}
		if err := yo.Arrancar(); err != nil {
			return err
		}
		if err := responde(anterior); err != nil {
			return err
		}
		fmt.Printf("\nListo. Gravity está en marcha en %s\n", direccion(anterior))
		return nil
	}

	if err := yo.SinRestos(); err != nil {
		return err
	}
	if modo == "" {
		n, err := p.Elige("¿Para qué lo vas a usar?", "Mi equipo personal: ocupa poco (como mucho 200 MB)", "Una empresa: guarda el máximo, durante un año o más")
		if err != nil {
			return err
		}
		modo = []string{"personal", "empresa"}[n]
	}
	if modo != "personal" && modo != "empresa" {
		return fmt.Errorf("el modo %q no existe: usa personal o empresa", modo)
	}
	if !red {
		n, err := p.Elige("¿Qué equipos vas a vigilar?", "Solo este", "También otros de mi red")
		if err != nil {
			return err
		}
		red = n == 1
	}
	if usuario == "" {
		if usuario, err = p.Texto("\nNombre de usuario para entrar en Gravity", "admin"); err != nil {
			return err
		}
	}
	cfg := map[string]string{"GRAVITY_MODE": modo, "GRAVITY_DB_PATH": filepath.Join(r.Datos, "gravity-soc.db"), "GRAVITY_PORT": ":" + strconv.Itoa(puerto)}
	if !red {
		// No sale de este equipo: sin certificado propio el navegador no protesta
		cfg["GRAVITY_PORT"], cfg["GRAVITY_TLS"] = "127.0.0.1:"+strconv.Itoa(puerto), "off"
	}
	if l, err := net.Listen("tcp", cfg["GRAVITY_PORT"]); err != nil {
		return fmt.Errorf("el puerto %d ya lo usa otro programa. Prueba con --puerto %d", puerto, puerto+1)
	} else {
		l.Close()
	}

	fmt.Println("\nInstalando...")
	clave, err := estrenar(cfg, usuario)
	if err != nil {
		if errors.Is(err, servicio.ErrAntes) {
			return err
		}
		if e := yo.Desinstalar(true); e != nil {
			return errors.Join(err, fmt.Errorf("y no se ha podido deshacer del todo: %w", e))
		}
		return fmt.Errorf("%w\nSe ha deshecho la instalación", err)
	}
	fmt.Printf("\nGravity está en marcha y arrancará solo al encender el equipo.\n\n  Dirección    %s\n  Usuario      %s\n  Contraseña   %s   (guárdala: no se vuelve a mostrar)\n", direccion(cfg), usuario, clave)
	if red {
		fmt.Println("\nDesde otros equipos usa la IP de este. El navegador avisará de que no conoce el certificado: es lo esperado.")
		if runtime.GOOS != "windows" {
			fmt.Printf("Si este equipo tiene cortafuegos, abre el puerto %d solo para tu red.\n", puerto)
		}
	}
	if sinAgente {
		return nil
	}
	if err := conAgente(p, cfg); err != nil {
		return fmt.Errorf("el servidor está instalado y funciona, pero este equipo no se vigila todavía: %w", err)
	}
	return nil
}

// estrenar deja el servicio en marcha con su primer usuario
func estrenar(cfg map[string]string, usuario string) (string, error) {
	if err := yo.Preparar(servicio.Opciones{Config: cfg, Puerto: puertoAbierto(cfg["GRAVITY_PORT"])}); err != nil {
		return "", err
	}
	clave, err := yo.Orden("usuario", "crear", usuario)
	if err != nil {
		return "", err
	}
	if err := yo.Arrancar(); err != nil {
		return "", err
	}
	return clave, responde(cfg)
}

// puertoAbierto es el que hay que abrir en el cortafuegos; vacio si solo se
// escucha en este equipo
func puertoAbierto(donde string) string {
	h, p, err := net.SplitHostPort(donde)
	if err != nil {
		return ""
	}
	if ip := net.ParseIP(h); h == "localhost" || ip != nil && ip.IsLoopback() {
		return ""
	}
	return p
}

func direccion(cfg map[string]string) string {
	_, p, _ := net.SplitHostPort(cfg["GRAVITY_PORT"])
	esquema := "https"
	if strings.EqualFold(cfg["GRAVITY_TLS"], "off") {
		esquema = "http"
	}
	return esquema + "://127.0.0.1:" + p
}

// responde comprueba que el servicio atiende y que es el nuestro
func responde(cfg map[string]string) error {
	t := &http.Transport{}
	if strings.HasPrefix(direccion(cfg), "https:") {
		h, err := yo.Orden("huella")
		if err != nil {
			return err
		}
		t.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true, VerifyConnection: func(c tls.ConnectionState) error {
			s := sha256.Sum256(c.PeerCertificates[0].RawSubjectPublicKeyInfo)
			if "sha256:"+hex.EncodeToString(s[:]) != h {
				return errors.New("en ese puerto responde otro programa")
			}
			return nil
		}}
	}
	c := http.Client{Timeout: 3 * time.Second, Transport: t}
	var err error
	for i := 0; i < 20; i++ {
		var r *http.Response
		if r, err = c.Get(direccion(cfg) + "/api/v1/health"); err == nil {
			r.Body.Close()
			if r.StatusCode == http.StatusOK {
				return nil
			}
			err = fmt.Errorf("HTTP %d", r.StatusCode)
		}
		time.Sleep(500 * time.Millisecond)
	}
	return fmt.Errorf("el servicio arranca pero no responde: %w. Mira %s", err, yo.ComoVerRegistro())
}

var noVale = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// conAgente instala tambien el agente si esta en la misma carpeta
func conAgente(p servicio.Preguntas, cfg map[string]string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	agente := filepath.Join(filepath.Dir(exe), "gravity-agent")
	que := "\n¿Vigilar también este equipo? Hace falta un registro DNS, como el de Pi-hole"
	if runtime.GOOS == "windows" {
		agente += ".exe"
		que = "\n¿Vigilar también este equipo? Hace falta tener Sysmon"
	}
	if _, err := os.Stat(agente); err != nil {
		return nil
	}
	if quiere, err := p.Confirma(que, runtime.GOOS == "windows"); err != nil || !quiere {
		return err
	}
	host, _ := os.Hostname()
	nombre := strings.Trim(noVale.ReplaceAllString(host, "-"), "-._")
	if nombre == "" {
		nombre = "este-equipo"
	}
	clave, err := yo.Orden("clave", "crear", "agente", nombre)
	if err != nil {
		return err
	}
	datos := "GRAVITY_SERVER_URL=" + direccion(cfg) + "/api/v1/events\nGRAVITY_API_KEY=" + clave + "\n"
	if strings.HasPrefix(direccion(cfg), "https:") {
		h, err := yo.Orden("huella")
		if err != nil {
			return err
		}
		datos += "GRAVITY_SERVER_FINGERPRINT=" + h + "\n"
	}
	// La clave va por la entrada y no en la orden: las ordenes quedan en Sysmon
	ctx, fin := context.WithTimeout(context.Background(), 2*time.Minute)
	defer fin()
	c := exec.CommandContext(ctx, agente, "instalar", "--si")
	c.Env, c.Stdin, c.Stdout, c.Stderr = servicio.EntornoLimpio(), strings.NewReader(datos), os.Stdout, os.Stderr
	if err := c.Run(); err != nil {
		if _, e := yo.Orden("clave", "anular", nombre); e != nil {
			return errors.Join(err, e)
		}
		return err
	}
	return nil
}

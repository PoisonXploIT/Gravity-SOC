package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"runtime"
	"time"

	"gravity-soc-agent/collector"
	"gravity-soc-agent/sender"
	"gravity-soc-comun/servicio"
)

var yo = servicio.Servicio{Programa: "gravity-agent", Corto: "agente", Titulo: "Gravity SOC Agente",
	Descripcion: "Envia al servidor de Gravity los eventos de seguridad de este equipo."}

// registrosDNS son los sitios habituales, del mas al menos probable
var registrosDNS = []string{"/var/log/pihole/pihole.log", "/var/log/pihole.log", "/var/log/unbound/unbound.log", "/var/log/unbound.log", "/var/log/dnsmasq.log"}

// ordenInstalar atiende "instalar"
func ordenInstalar(args []string) int {
	f, si := servicio.Opcion("instalar")
	registro := f.String("registro", "", "Linux: fichero de registro DNS que se vigila")
	sinProbar := f.Bool("sin-probar", false, "no comprueba que el servidor responda")
	if f.Parse(args) != nil || f.NArg() > 0 {
		return 2
	}
	return servicio.ConAdmin(func() error { return instalar(servicio.Consola(*si), *registro, *sinProbar) })
}

func instalar(p servicio.Preguntas, registro string, sinProbar bool) error {
	r := yo.Rutas()
	anterior, err := yo.ConfigAnterior()
	if err != nil {
		return err
	}
	if err := collector.Check(context.Background()); err != nil {
		return err
	}
	if yo.Instalado() || anterior != nil {
		if anterior == nil {
			return fmt.Errorf("falta %s. Desinstala y vuelve a instalar", r.Config)
		}
		fmt.Println("Ya había una instalación: se pone este programa y se conservan la cola y la configuración.")
		if yo.Instalado() {
			err = errors.Join(yo.Preparar(servicio.Opciones{LeeEventos: runtime.GOOS == "windows"}), yo.Arrancar())
		} else {
			err = estrenar(anterior) // hay que volver a darle sus permisos
		}
		if err != nil {
			return err
		}
		fmt.Println("\nListo. El agente está en marcha.")
		return nil
	}

	if err := yo.SinRestos(); err != nil {
		return err
	}
	fmt.Println("\nEn Gravity, entra en Sensores y da de alta este equipo. Copia los datos que salen,\npégalos aquí y pulsa Intro dos veces:")
	cfg, err := p.Variables()
	if err != nil {
		return err
	}
	if err := revisar(cfg); err != nil {
		return err
	}
	if !sinProbar {
		t, err := sender.Pin(cfg["GRAVITY_SERVER_FINGERPRINT"])
		if err != nil {
			return err
		}
		ctx, fin := context.WithTimeout(context.Background(), 15*time.Second)
		defer fin()
		if err := sender.Probar(ctx, cfg["GRAVITY_SERVER_URL"], t, cfg["GRAVITY_API_KEY"], latido(yo.Corto)); err != nil {
			return fmt.Errorf("no se instala nada: %w", err)
		}
		fmt.Println("El servidor responde y acepta la clave.")
	}
	cfg["GRAVITY_DATA_DIR"] = r.Datos
	if runtime.GOOS != "windows" {
		if registro == "" {
			for _, x := range registrosDNS {
				if _, err := os.Stat(x); err == nil {
					registro = x
					break
				}
			}
			if registro, err = p.Texto("\nFichero de registro DNS", registro); err != nil {
				return err
			}
		}
		if registro == "" {
			return errors.New("no se encuentra ningún registro DNS (Pi-hole, Unbound o dnsmasq). Indica cuál con --registro RUTA")
		}
		cfg["GRAVITY_LOG_PATH"] = registro
	}

	if err := estrenar(cfg); err != nil {
		if errors.Is(err, servicio.ErrAntes) {
			return err
		}
		if e := yo.Desinstalar(true); e != nil {
			return errors.Join(err, fmt.Errorf("y no se ha podido deshacer del todo: %w", e))
		}
		return fmt.Errorf("%w\nSe ha deshecho la instalación", err)
	}
	fmt.Println("\nEl agente está en marcha y arrancará solo al encender el equipo.\nEn un minuto lo verás en Sensores.")
	return nil
}

func estrenar(cfg map[string]string) error {
	if err := yo.Preparar(servicio.Opciones{Config: cfg, LeeEventos: runtime.GOOS == "windows"}); err != nil {
		return err
	}
	if l := cfg["GRAVITY_LOG_PATH"]; l != "" {
		grupo, puede := yo.PuedeLeer(l)
		if !puede {
			return fmt.Errorf("el agente no puede leer %s con una cuenta sin privilegios. Comprueba que existe y que tiene un grupo con permiso de lectura", l)
		}
		if grupo != "" {
			fmt.Printf("El agente lee %s por el grupo %s.\n", l, grupo)
			if err := yo.Preparar(servicio.Opciones{Config: cfg, Grupos: []string{grupo}}); err != nil {
				return err
			}
		}
	}
	return yo.Arrancar()
}

// revisar comprueba los datos pegados antes de tocar nada
func revisar(cfg map[string]string) error {
	for k := range cfg {
		switch k {
		case "GRAVITY_SERVER_URL", "GRAVITY_SERVER_FINGERPRINT", "GRAVITY_API_KEY":
		default:
			return fmt.Errorf("%s no se esperaba aquí", k)
		}
	}
	if cfg["GRAVITY_SERVER_URL"] == "" || cfg["GRAVITY_API_KEY"] == "" {
		return errors.New("faltan datos: hacen falta GRAVITY_SERVER_URL y GRAVITY_API_KEY")
	}
	u, err := url.Parse(cfg["GRAVITY_SERVER_URL"])
	if err != nil || u.Host == "" {
		return errors.New("GRAVITY_SERVER_URL no es una dirección válida")
	}
	ip := net.ParseIP(u.Hostname())
	local := u.Hostname() == "localhost" || ip != nil && ip.IsLoopback()
	if u.Scheme != "https" && !(u.Scheme == "http" && local) {
		return errors.New("GRAVITY_SERVER_URL tiene que empezar por https://: sin cifrar, la clave se podría copiar en la red")
	}
	_, err = sender.Pin(cfg["GRAVITY_SERVER_FINGERPRINT"])
	return err
}

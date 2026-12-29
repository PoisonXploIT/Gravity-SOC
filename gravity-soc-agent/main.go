package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"gravity-soc-agent/collector"
	"gravity-soc-agent/models"
	"gravity-soc-agent/queue"
	"gravity-soc-agent/sender"
	"gravity-soc-agent/tailer"
	"gravity-soc-comun/servicio"
)

const ayuda = `Uso:
  gravity-agent                 arranca el agente en esta consola
  gravity-agent instalar        lo instala como servicio; pide los datos que da Gravity en Sensores
  gravity-agent desinstalar     quita el servicio; pregunta si tambien los datos
  gravity-agent estado          dice si esta instalado y en marcha
  gravity-agent version
`

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "instalar":
			os.Exit(ordenInstalar(os.Args[2:]))
		case "desinstalar":
			os.Exit(yo.OrdenDesinstalar(os.Args[2:]))
		case "estado":
			os.Exit(yo.OrdenEstado())
		case "version":
			fmt.Println(servicio.VersionLarga())
			return
		case "ayuda", "-h", "--help":
			fmt.Print(ayuda)
			return
		}
		fmt.Fprint(os.Stderr, ayuda)
		os.Exit(2)
	}
	yo.PreparaRegistro()
	if err := yo.CargarConfig(); err != nil {
		log.Fatalf("[CONFIG] %v", err)
	}
	if err := yo.Ejecutar(trabajar); err != nil {
		log.Fatalf("[CRITICAL] %v", err)
	}
}

func equipo() string {
	h, err := os.Hostname()
	if err != nil || h == "" {
		return "unknown"
	}
	return h
}

// latido es la senal de que el agente sigue vivo
func latido(agentID string) models.Event {
	return models.Event{Timestamp: time.Now().UTC(), AgentID: agentID, OS: runtime.GOOS, EventType: "agent_heartbeat",
		Severity: "info", RawMessage: "heartbeat_ping", Source: models.Source{Hostname: equipo()}}
}

// trabajar vigila hasta que se cancele ctx
func trabajar(ctx context.Context) error {
	log.Printf("Iniciando Gravity SOC Agent... version %s", servicio.VersionLarga())

	if err := collector.Check(ctx); err != nil {
		return err
	}
	hostname := equipo()
	agentID := "sensor-" + runtime.GOOS + "-" + hostname

	// Los eventos esperan en disco hasta que el servidor los confirma
	dataDir := os.Getenv("GRAVITY_DATA_DIR")
	if dataDir == "" {
		dataDir = "gravity-datos"
	}
	maxMB := 200
	if v := os.Getenv("GRAVITY_QUEUE_MAX_MB"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			maxMB = n
		} else {
			log.Printf("[CONFIG] GRAVITY_QUEUE_MAX_MB=%q no es valida, se usa %d", v, maxMB)
		}
	}
	cola, err := queue.Open(filepath.Join(dataDir, "cola"), int64(maxMB)<<20)
	if err != nil {
		return fmt.Errorf("no se puede usar la carpeta de datos %s: %w", dataDir, err)
	}

	serverURL := os.Getenv("GRAVITY_SERVER_URL")
	if serverURL == "" {
		serverURL = "https://127.0.0.1:8443/api/v1/events"
		log.Printf("[WARNING] GRAVITY_SERVER_URL no configurada. Usando %s", serverURL)
	}

	tlsConfig, err := sender.Pin(os.Getenv("GRAVITY_SERVER_FINGERPRINT"))
	if err != nil {
		return fmt.Errorf("GRAVITY_SERVER_FINGERPRINT: %w", err)
	}
	if strings.HasPrefix(strings.ToLower(serverURL), "http:") {
		log.Printf("[WARNING] La conexion con L2 no va cifrada: usa https:// y GRAVITY_SERVER_FINGERPRINT")
	}

	var tareas sync.WaitGroup
	lanzar := func(f func()) {
		tareas.Add(1)
		go func() { defer tareas.Done(); f() }()
	}

	log.Printf("Plataforma detectada: %s_%s", runtime.GOOS, runtime.GOARCH)
	if runtime.GOOS == "windows" {
		lanzar(func() {
			collector.StartSysmonCollector(ctx, dataDir, hostname, func(e []models.Event) error {
				if err := cola.Push(e...); err != nil {
					return err
				}
				return cola.Sync()
			})
		})
	} else {
		logFilePath := os.Getenv("GRAVITY_LOG_PATH")
		if logFilePath == "" {
			logFilePath = "/var/log/soc_alerts.log"
		}
		lanzar(func() {
			tailer.Run(ctx, logFilePath, agentID, func(e models.Event) error { return cola.Push(e) })
		})
	}
	lanzar(func() { sender.Run(ctx, serverURL, tlsConfig, cola) })
	lanzar(func() {
		sender.Heartbeats(ctx, serverURL, tlsConfig, 30*time.Second, func() models.Event { return latido(agentID) })
	})

	// Esperar terminación
	<-ctx.Done()
	log.Println("Señal de apagado recibida. Cerrando agente...")
	tareas.Wait()
	if err := cola.Close(); err != nil {
		log.Printf("[WARNING] Error cerrando la cola: %v", err)
	}
	log.Println("Apagado completo. Adiós.")
	return nil
}

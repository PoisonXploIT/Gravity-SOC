package main

import (
	"context"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"gravity-soc-agent/collector"
	"gravity-soc-agent/models"
	"gravity-soc-agent/queue"
	"gravity-soc-agent/sender"
	"gravity-soc-agent/tailer"
)

func checkAdminPrivileges() {
	if runtime.GOOS == "windows" {
		// Comprobar privilegios de administrador en Windows
		// En Windows, los administradores suelen tener acceso a SID "S-1-5-32-544"
		// La forma rápida pero fiable sin CGO es intentar leer una clave de registro o abrir servicio
		// o bien usar os/user:
		f, err := os.Open("\\\\.\\PHYSICALDRIVE0")
		if err != nil {
			log.Fatalf("[CRITICAL] El Agente de Gravity SOC en Windows requiere privilegios de ADMINISTRADOR. Por favor, ejecute como Administrador.")
		}
		f.Close()
	}
}

func main() {
	log.Println("Iniciando Gravity SOC Agent...")

	checkAdminPrivileges()

	// Contexto cancelable para apagado seguro
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Interceptar señales de sistema (Ctrl+C, SIGTERM)
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM)

	hostname, err := os.Hostname()
	if err != nil || hostname == "" {
		hostname = "unknown"
	}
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
		log.Fatalf("[CRITICAL] No se puede usar la carpeta de datos %s: %v", dataDir, err)
	}

	serverURL := os.Getenv("GRAVITY_SERVER_URL")
	if serverURL == "" {
		serverURL = "https://127.0.0.1:8443/api/v1/events"
		log.Printf("[WARNING] GRAVITY_SERVER_URL no configurada. Usando %s", serverURL)
	}

	tlsConfig, err := sender.Pin(os.Getenv("GRAVITY_SERVER_FINGERPRINT"))
	if err != nil {
		log.Fatalf("[CRITICAL] GRAVITY_SERVER_FINGERPRINT: %v", err)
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
		sender.Heartbeats(ctx, serverURL, tlsConfig, 30*time.Second, func() models.Event {
			return models.Event{Timestamp: time.Now().UTC(), AgentID: agentID, OS: runtime.GOOS, EventType: "agent_heartbeat",
				Severity: "info", RawMessage: "heartbeat_ping", Source: models.Source{Hostname: hostname}}
		})
	})

	// Esperar terminación
	<-sigs
	log.Println("Señal de apagado recibida. Cerrando agente...")
	cancel()
	tareas.Wait()
	if err := cola.Close(); err != nil {
		log.Printf("[WARNING] Error cerrando la cola: %v", err)
	}
	log.Println("Apagado completo. Adiós.")
}

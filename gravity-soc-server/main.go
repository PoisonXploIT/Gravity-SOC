package main

import (
	"context"
	"crypto/tls"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"gravity-soc-server/api"
	"gravity-soc-server/certs"
	"gravity-soc-server/correlator"
	"gravity-soc-server/db"
	"gravity-soc-server/listas"
)

func main() {
	if len(os.Args) > 1 {
		os.Exit(comando(os.Args[1:], os.Stdout, os.Stderr))
	}

	log.Println("===============================================")
	log.Println("GRAVITY SOC SERVER (Cerebro L2)")
	log.Println("===============================================")

	// 1. Cuanto se guarda, y base de datos (WAL)
	politica, err := db.LeerPolitica(os.Getenv)
	if err != nil {
		log.Fatalf("[CONFIG] %v", err)
	}
	db.Usar(politica)
	log.Printf("[CONFIG] Conservacion, %v", politica)
	db.InitDB(rutaDB())

	// Sensores conocidos antes del reinicio
	if err := correlator.LoadAgents(); err != nil {
		log.Printf("[SENSORES] No se pudo leer la lista de sensores: %v", err)
	}

	// Listas de dominios maliciosos
	fuentes, err := listas.Configurar(os.Getenv("GRAVITY_LISTAS"), os.Getenv("GRAVITY_LISTAS_EXTRA"))
	if err != nil {
		log.Fatalf("[CONFIG] %v", err)
	}
	gestor, err := listas.Nuevo(filepath.Join(filepath.Dir(rutaDB()), "gravity-listas"), fuentes)
	if err != nil {
		log.Fatalf("[LISTAS] %v", err)
	}
	if err := correlator.LoadDomains(); err != nil {
		log.Fatalf("[LISTAS] No se pueden leer los dominios propios: %v", err)
	}
	correlator.UseLists(gestor.Buscar)
	gestor.AlCambiar = correlator.Review
	ctxListas, pararListas := context.WithCancel(context.Background())
	defer pararListas()
	if len(fuentes) == 0 {
		log.Printf("[LISTAS] AVISO: sin listas de dominios maliciosos (GRAVITY_LISTAS=off)")
	} else {
		go gestor.Run(ctxListas)
	}

	// 2. Iniciar limpieza del cache de correlacion
	go correlator.CleanupCache()

	// 3. Watchdog de sensores (heartbeat)
	go correlator.StartWatchdog()

	// 4. Plazos de conservacion y tope de tamano
	go correlator.StartRetentionJob()

	// 5. Puerto configurable (default :8443)
	port := os.Getenv("GRAVITY_PORT")
	if port == "" {
		port = ":8443"
	}

	webhookURL := os.Getenv("GRAVITY_WEBHOOK_URL")
	log.Printf("[CONFIG] Puerto: %s", port)
	log.Printf("[CONFIG] Webhook: %v", webhookURL != "")
	avisarClaves()

	opciones := api.Options{Lists: gestor}
	var tlsConfig *tls.Config
	if tlsApagado() {
		log.Printf("[TLS] AVISO: GRAVITY_TLS=off. Claves y eventos viajan sin cifrar")
	} else {
		cert, err := certs.Load(configTLS())
		if err != nil {
			log.Fatalf("[TLS] %v", err)
		}
		tlsConfig = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
		opciones.Secure = true
		if os.Getenv("GRAVITY_TLS_CERT") == "" {
			opciones.Fingerprint = certs.Fingerprint(cert.Leaf)
		}
		log.Printf("[TLS] Huella para los agentes (GRAVITY_SERVER_FINGERPRINT): %s", certs.Fingerprint(cert.Leaf))
		if time.Until(cert.Leaf.NotAfter) < 30*24*time.Hour {
			log.Printf("[TLS] AVISO: el certificado caduca el %s", cert.Leaf.NotAfter.Format("02/01/2006"))
		}
	}

	// 6. Levantar API
	servidor := api.NewServer(port, opciones)
	servidor.TLSConfig = tlsConfig
	escuchar := servidor.ListenAndServe
	if tlsConfig != nil {
		escuchar = func() error { return servidor.ListenAndServeTLS("", "") }
	}
	go func() {
		if err := escuchar(); !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("[API] No se puede escuchar en %s: %v", port, err)
		}
	}()

	// Mantener vivo hasta señal de apagado
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM)
	<-sigs

	log.Println("[INFO] Apagando el Cerebro L2 ordenadamente...")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := servidor.Shutdown(ctx); err != nil {
		log.Printf("[API] Se cierran conexiones a medias: %v", err)
	}
	db.DB.Close()
	log.Println("Base de datos sincronizada y cerrada.")
}

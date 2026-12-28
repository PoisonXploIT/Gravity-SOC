package tailer

import (
	"context"
	"log"
	"os"
	"regexp"
	"strings"
	"time"

	"gravity-soc-agent/models"

	"github.com/nxadm/tail"
)

// Tip: Las expresiones regulares compiladas fuera del loop evitan que la CPU ARM
// despilfarre ciclos compilando el patrón en cada nueva línea del log. Son ultra-rápidas.

// unboundRegex busca patrones estándar: info: 192.168.1.50 example.com. A IN
var unboundRegex = regexp.MustCompile(`(?i)(?:info:\s+)?([0-9a-fA-F:.]+)\s+([a-zA-Z0-9._-]+?)\.?\s+([A-Z0-9]+)\s+IN`)
var dnsSpyRegex = regexp.MustCompile(`(?i)DNS_ALERT.*?([0-9a-fA-F:.]+).*?([a-zA-Z0-9._-]+).*?(A|AAAA|TXT|CNAME|PTR|MX|SRV|HTTPS|ANY)`)

// parseLine convierte una linea de log DNS en un evento. Devuelve false si la
// linea no tiene IP, dominio y tipo de consulta.
func parseLine(text, agentID string, now time.Time) (models.Event, bool) {
	var ip, domain, qType, severity, eventType string

	// Intentamos primero con la alerta de gravedad alta (dns-spy)
	if strings.Contains(text, "DNS_ALERT") {
		matches := dnsSpyRegex.FindStringSubmatch(text)
		if len(matches) >= 4 {
			ip = matches[1]
			domain = matches[2]
			qType = strings.ToUpper(matches[3])
			severity = "high"
			eventType = "dns_alert"
		}
	} else {
		// Evaluamos toda linea restante como trafico general de DNS (unbound)
		matches := unboundRegex.FindStringSubmatch(text)
		if len(matches) >= 4 {
			ip = matches[1]
			domain = matches[2]
			qType = strings.ToUpper(matches[3])
			severity = "info"
			eventType = "network_dns"
		}
	}

	// Normalizar dominio para coincidir con la correlacion de L2
	domain = strings.TrimSuffix(strings.ToLower(domain), ".")

	if ip == "" || domain == "" || qType == "" {
		return models.Event{}, false
	}

	return models.Event{
		Timestamp:   now,
		AgentID:     agentID,
		OS:          "linux",
		EventType:   eventType,
		Severity:    severity,
		Source:      models.Source{IP: ip},
		Destination: models.Destination{Domain: domain, Port: 53},
		Payload:     models.Payload{DNSQueryType: qType},
		RawMessage:  text,
	}, true
}

// StartUnboundTailer lee un archivo de log línea a línea sin bloquear y emite structs JSON
func StartUnboundTailer(ctx context.Context, filepath string, outChan chan<- models.Event) {
	// Configuración de Tail robusta: sigue rotaciones, no falla si el archivo no existe aún
	t, err := tail.TailFile(filepath, tail.Config{
		Follow:    true,
		ReOpen:    true,
		MustExist: false,
		Location:  &tail.SeekInfo{Offset: 0, Whence: 2}, // Empezar directamente al EOF
	})
	if err != nil {
		log.Printf("[ERROR] Fallo al iniciar tail en %s: %v. El sensor de log no enviará datos.", filepath, err)
		return
	}

	hostname, err := os.Hostname()
	if err != nil || hostname == "" {
		hostname = "linux-unknown"
	}
	agentID := "sensor-linux-" + hostname

	log.Printf("Sensor L1 (Tail) escuchando log volátil en %s", filepath)

	for {
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case line := <-t.Lines:
			if line.Err != nil || line.Text == "" {
				continue
			}

			// Si la linea tiene los datos necesarios, montamos y mandamos el evento
			if event, ok := parseLine(line.Text, agentID, time.Now().UTC()); ok {
				// Al canal de memoria concurrente (Cero bloqueo)
				select {
				case outChan <- event:
				default:
					// Ignoramos o logueamos warning para no bloquear el bucle del tailer
					log.Printf("[WARNING] Canal interno lleno. Descartando evento de dns_tailer.")
				}
			}
		}
	}
}

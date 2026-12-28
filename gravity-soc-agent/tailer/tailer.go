package tailer

import (
	"context"
	"log"
	"net"
	"regexp"
	"strings"
	"time"

	"gravity-soc-agent/models"

	"github.com/nxadm/tail"
)

// Unbound: "info: 192.0.2.10 ejemplo.com. A IN"
var unboundRegex = regexp.MustCompile(`(?i)(?:info:\s+)?([0-9a-fA-F:.]+)\s+([a-zA-Z0-9._-]+?)\.?\s+([A-Z0-9]+)\s+IN\b`)

// Pi-hole y dnsmasq: "dnsmasq[123]: query[A] ejemplo.com from 192.0.2.10"
var dnsmasqRegex = regexp.MustCompile(`\bquery\[(?:type=)?([A-Za-z0-9]+)\] (\S+) from ([0-9a-fA-F:.]+)`)

var tiposDNS = map[string]bool{"A": true, "AAAA": true, "TXT": true, "CNAME": true, "PTR": true, "MX": true, "SRV": true,
	"HTTPS": true, "SVCB": true, "NS": true, "SOA": true, "CAA": true, "ANY": true, "NULL": true}

// parseAlerta lee una linea DNS_ALERT palabra a palabra, en cualquier orden y
// con o sin "clave=": "DNS_ALERT 192.0.2.10 malo.com A" o
// "DNS_ALERT client=192.0.2.10 domain=malo.com type=A".
func parseAlerta(text string) (ip, domain, qType string) {
	_, resto, _ := strings.Cut(text, "DNS_ALERT")
	for _, p := range strings.Fields(resto) {
		p = strings.Trim(p, `[](),;"'`)
		if _, v, ok := strings.Cut(p, "="); ok {
			p = strings.Trim(v, `"'`)
		}
		switch {
		case net.ParseIP(p) != nil:
			if ip == "" {
				ip = p
			}
		case tiposDNS[strings.ToUpper(p)]:
			if qType == "" {
				qType = strings.ToUpper(p)
			}
		case strings.Contains(strings.Trim(p, "."), "."):
			if domain == "" {
				domain = p
			}
		}
	}
	return ip, domain, qType
}

// parseLine convierte una linea de log DNS en un evento. Devuelve false si la
// linea no tiene IP, dominio y tipo de consulta.
func parseLine(text, agentID string, now time.Time) (models.Event, bool) {
	var ip, domain, qType string
	severity, eventType := "info", "network_dns"

	if strings.Contains(text, "DNS_ALERT") {
		severity, eventType = "high", "dns_alert"
		ip, domain, qType = parseAlerta(text)
	} else if m := dnsmasqRegex.FindStringSubmatch(text); m != nil {
		ip, domain, qType = m[3], m[2], strings.ToUpper(m[1])
	} else if m := unboundRegex.FindStringSubmatch(text); m != nil {
		ip, domain, qType = m[1], m[2], strings.ToUpper(m[3])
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

// Run sigue el log DNS linea a linea y entrega un evento por consulta
func Run(ctx context.Context, filepath, agentID string, emitir func(models.Event) error) {
	t, err := tail.TailFile(filepath, tail.Config{
		Follow:    true,
		ReOpen:    true,
		MustExist: false,
		Location:  &tail.SeekInfo{Offset: 0, Whence: 2}, // Empezar directamente al EOF
	})
	if err != nil {
		log.Printf("[ERROR] Fallo al iniciar tail en %s: %v. El sensor de log no enviara datos.", filepath, err)
		return
	}
	defer t.Stop()
	log.Printf("Sensor L1 (Tail) escuchando %s", filepath)

	perdidos := 0
	for {
		select {
		case <-ctx.Done():
			return
		case line, ok := <-t.Lines:
			if !ok {
				log.Printf("[ERROR] Se ha dejado de leer %s: %v", filepath, t.Err())
				return
			}
			if line.Err != nil {
				continue
			}
			event, ok := parseLine(line.Text, agentID, time.Now().UTC())
			if !ok {
				continue
			}
			if err := emitir(event); err != nil {
				if perdidos++; perdidos == 1 || perdidos%1000 == 0 {
					log.Printf("[WARNING] Evento DNS perdido (%d en total): %v", perdidos, err)
				}
			}
		}
	}
}

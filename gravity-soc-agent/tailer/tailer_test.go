package tailer

import (
	"testing"
	"time"
)

func TestParseLine(t *testing.T) {
	casos := []struct {
		nombre, linea                   string
		ip, dominio, tipo, evento, grav string
		ok                              bool
	}{
		{"unbound IPv4", "[1700000000] unbound[1:0] info: 192.0.2.10 Ejemplo.Invalid. A IN",
			"192.0.2.10", "ejemplo.invalid", "A", "network_dns", "info", true},
		{"unbound IPv6", "info: 2001:db8::10 ejemplo.invalid. AAAA IN",
			"2001:db8::10", "ejemplo.invalid", "AAAA", "network_dns", "info", true},
		{"alerta dns-spy", "DNS_ALERT 192.0.2.10 malo.invalid TXT",
			"192.0.2.10", "malo.invalid", "TXT", "dns_alert", "high", true},
		{"linea sin DNS", "servicio arrancado", "", "", "", "", "", false},
		{"linea vacia", "", "", "", "", "", "", false},
	}
	ahora := time.Now().UTC()
	for _, c := range casos {
		t.Run(c.nombre, func(t *testing.T) {
			e, ok := parseLine(c.linea, "sensor-prueba", ahora)
			if ok != c.ok {
				t.Fatalf("ok = %v, se esperaba %v", ok, c.ok)
			}
			if !ok {
				return
			}
			if e.Source.IP != c.ip || e.Destination.Domain != c.dominio || e.Payload.DNSQueryType != c.tipo ||
				e.EventType != c.evento || e.Severity != c.grav {
				t.Errorf("evento inesperado: %+v", e)
			}
			if e.AgentID != "sensor-prueba" || !e.Timestamp.Equal(ahora) || e.RawMessage != c.linea {
				t.Errorf("datos comunes inesperados: %+v", e)
			}
		})
	}
}

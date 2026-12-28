package tailer

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"gravity-soc-agent/models"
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
		{"alerta IPv6 AAAA", "DNS_ALERT 2001:db8::10 malo.invalid AAAA",
			"2001:db8::10", "malo.invalid", "AAAA", "dns_alert", "high", true},
		{"alerta clave=valor", "DNS_ALERT client=192.0.2.10 domain=Malo.invalid type=A",
			"192.0.2.10", "malo.invalid", "A", "dns_alert", "high", true},
		{"alerta con texto", "[DNS_ALERT] src 192.0.2.10 query \"malo.invalid\", type TXT",
			"192.0.2.10", "malo.invalid", "TXT", "dns_alert", "high", true},
		{"alerta sin tipo", "DNS_ALERT 192.0.2.10 malo.invalid", "", "", "", "", "", false},
		{"pi-hole", "Jan  2 03:04:05 dnsmasq[123]: query[A] Ejemplo.invalid from 192.0.2.10",
			"192.0.2.10", "ejemplo.invalid", "A", "network_dns", "info", true},
		{"pi-hole IPv6", "Jan  2 03:04:05 dnsmasq[123]: 45 2001:db8::1/53 query[HTTPS] ejemplo.invalid from 2001:db8::10",
			"2001:db8::10", "ejemplo.invalid", "HTTPS", "network_dns", "info", true},
		{"pi-hole tipo raro", "dnsmasq[1]: query[type=99] ejemplo.invalid from 192.0.2.10",
			"192.0.2.10", "ejemplo.invalid", "99", "network_dns", "info", true},
		{"pi-hole respuesta", "dnsmasq[1]: reply ejemplo.invalid is 192.0.2.99", "", "", "", "", "", false},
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

func TestSigueElFichero(t *testing.T) {
	if runtime.GOOS == "windows" {
		// Windows no avisa de los cambios mientras el fichero sigue abierto para
		// escribir. El agente solo usa este lector en Linux.
		t.Skip("el lector de log DNS solo se usa en Linux")
	}
	ruta := filepath.Join(t.TempDir(), "dns.log")
	if err := os.WriteFile(ruta, []byte("DNS_ALERT 192.0.2.10 antiguo.invalid A\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	llegan, fin := make(chan models.Event, 10), make(chan struct{})
	go func() {
		defer close(fin)
		Run(ctx, ruta, "sensor", func(e models.Event) error { llegan <- e; return nil })
	}()
	defer func() { cancel(); <-fin }()

	f, err := os.OpenFile(ruta, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	limite := time.After(10 * time.Second)
	for {
		if _, err := f.WriteString("DNS_ALERT 192.0.2.10 nuevo.invalid A\n"); err != nil {
			t.Fatal(err)
		}
		select {
		case e := <-llegan:
			if e.Destination.Domain != "nuevo.invalid" {
				t.Errorf("llega %q", e.Destination.Domain)
			}
			return
		case <-time.After(200 * time.Millisecond):
		case <-limite:
			t.Fatal("no llega ningun evento")
		}
	}
}

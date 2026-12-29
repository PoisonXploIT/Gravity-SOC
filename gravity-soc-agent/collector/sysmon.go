package collector

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/xml"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"gravity-soc-agent/models"
)

const (
	cadaLectura     = 3 * time.Second
	lote            = 500
	primeraVez      = 50 // eventos anteriores que se envian al instalar
	comprobarCada   = 20 // lecturas vacias antes de mirar si el registro se ha vaciado
	checkpointV2    = "sysmon.checkpoint"
	checkpointViejo = ".gravity-checkpoint"
)

// SysmonEvent simplifica la estructura XML devuelta por el Event Log (Eventvwr)
type SysmonEvent struct {
	XMLName xml.Name `xml:"Event"`
	System  struct {
		EventID       int    `xml:"EventID"`
		EventRecordID uint64 `xml:"EventRecordID"`
		TimeCreated   struct {
			SystemTime time.Time `xml:"SystemTime,attr"`
		} `xml:"TimeCreated"`
	} `xml:"System"`
	EventData struct {
		Data []struct {
			Name  string `xml:"Name,attr"`
			Value string `xml:",chardata"`
		} `xml:"Data"`
	} `xml:"EventData"`
}

// lectura devuelve hasta n eventos posteriores a un numero de registro
type lectura func(ctx context.Context, desde uint64, n int, recientes bool) ([]byte, error)

type colector struct {
	dir      string
	hostname string
	leer     lectura
	emitir   func([]models.Event) error

	ultimo  uint64
	hay     bool // hay un punto de partida
	vacias  int
	errores int

	pid      int       // el de este proceso, para no contarse a si mismo
	enviados int       // eventos guardados en la cola desde que arranco
	propios  int       // eventos causados por el propio agente, que no se envian
	contado  time.Time // ultima vez que se escribieron los totales
}

func newColector(dir, hostname string, leer lectura, emitir func([]models.Event) error) *colector {
	c := &colector{dir: dir, hostname: hostname, leer: leer, emitir: emitir, pid: os.Getpid(), contado: time.Now()}
	if b, err := os.ReadFile(filepath.Join(dir, checkpointV2)); err == nil {
		c.ultimo, err = strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
		c.hay = err == nil
	} else if b, err := os.ReadFile(checkpointViejo); err == nil && len(b) == 4 {
		c.ultimo, c.hay = uint64(binary.LittleEndian.Uint32(b)), true
	}
	if c.hay {
		log.Printf("[SYSMON] Se continua desde el registro %d", c.ultimo)
	}
	return c
}

func (c *colector) run(ctx context.Context) {
	t := time.NewTicker(cadaLectura)
	defer t.Stop()
	defer c.totales()
	for {
		if time.Since(c.contado) >= 10*time.Minute {
			c.totales()
		}
		if err := c.paso(ctx); err != nil && ctx.Err() == nil {
			if c.errores++; c.errores == 1 || c.errores%100 == 0 {
				log.Printf("[SYSMON] ERROR leyendo o guardando eventos (%d seguidos): %v", c.errores, err)
			}
		} else {
			c.errores = 0
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (c *colector) totales() {
	c.contado = time.Now()
	log.Printf("[SYSMON] Totales desde el arranque: %d eventos guardados para enviar, %d propios descartados, ultimo registro %d", c.enviados, c.propios, c.ultimo)
}

// esPropio reconoce los eventos que causa el agente al trabajar: lanzar
// wevtutil, escribir su cola y conectar con el servidor. Sin esto se
// vigilaria a si mismo sin parar. Se mira el numero de proceso y no el
// nombre, que cualquiera puede imitar.
func (c *colector) esPropio(se SysmonEvent) bool {
	pid := strconv.Itoa(c.pid)
	for _, d := range se.EventData.Data {
		switch {
		case d.Value != pid:
		case d.Name == "ProcessId":
			return true
		case d.Name == "ParentProcessId":
			return strings.EqualFold(dato(se, "Image"), filepath.Join(os.Getenv("SystemRoot"), "System32", "wevtutil.exe"))
		}
	}
	return false
}

// sobra dice si un evento no aporta nada. Con otra configuracion de Sysmon, los
// accesos entre procesos y los controladores firmados llegan a miles.
func sobra(se SysmonEvent) bool {
	switch se.System.EventID {
	case 6:
		return dato(se, "Signed") == "true" && dato(se, "SignatureStatus") == "Valid"
	case 10:
		return !strings.HasSuffix(strings.ToLower(dato(se, "TargetImage")), `\lsass.exe`)
	}
	return false
}

func dato(se SysmonEvent, nombre string) string {
	for _, d := range se.EventData.Data {
		if d.Name == nombre {
			return d.Value
		}
	}
	return ""
}

// paso lee todo lo pendiente, por lotes y del mas antiguo al mas nuevo
func (c *colector) paso(ctx context.Context) error {
	if !c.hay {
		out, err := c.leer(ctx, 0, primeraVez, true)
		if err != nil {
			return err
		}
		eventos := parseEventos(out)
		for i, j := 0, len(eventos)-1; i < j; i, j = i+1, j-1 {
			eventos[i], eventos[j] = eventos[j], eventos[i]
		}
		if err := c.entregar(eventos); err != nil {
			return err
		}
		c.hay = true
	}
	for ctx.Err() == nil {
		out, err := c.leer(ctx, c.ultimo, lote, false)
		if err != nil {
			return err
		}
		eventos := parseEventos(out)
		if len(eventos) == 0 {
			return c.siVacio(ctx)
		}
		c.vacias = 0
		antes := c.ultimo
		if err := c.entregar(eventos); err != nil {
			return err
		}
		if c.ultimo == antes {
			return nil // no avanza: no insistir hasta la proxima lectura
		}
	}
	return nil
}

// siVacio detecta que alguien ha vaciado el registro de Sysmon: la numeracion
// vuelve a empezar y sin esto el agente ignoraria todo lo nuevo.
func (c *colector) siVacio(ctx context.Context) error {
	if c.vacias++; c.ultimo == 0 || c.vacias%comprobarCada != 0 {
		return nil
	}
	out, err := c.leer(ctx, 0, 1, true)
	if err != nil {
		return err
	}
	if e := parseEventos(out); len(e) == 1 && e[0].System.EventRecordID < c.ultimo {
		log.Printf("[SYSMON] ALERTA: el registro de Sysmon se ha vaciado (iba por %d y ahora por %d). Se lee desde el principio", c.ultimo, e[0].System.EventRecordID)
		c.ultimo = 0
	}
	return nil
}

// entregar guarda los eventos y solo despues avanza el punto de lectura
func (c *colector) entregar(leidos []SysmonEvent) error {
	if len(leidos) == 0 {
		return nil
	}
	eventos := make([]models.Event, 0, len(leidos))
	ultimo := c.ultimo
	for _, se := range leidos {
		if !c.esPropio(se) && !sobra(se) {
			eventos = append(eventos, convertir(se, c.hostname))
		}
		ultimo = max(ultimo, se.System.EventRecordID)
	}
	if len(eventos) == 0 {
		// Solo ruido: escribir el punto de lectura causaria otro evento
		c.propios += len(leidos)
		c.ultimo = ultimo
		return nil
	}
	if err := c.emitir(eventos); err != nil {
		return err
	}
	c.ultimo = ultimo
	c.enviados += len(eventos)
	c.propios += len(leidos) - len(eventos)
	ruta := filepath.Join(c.dir, checkpointV2)
	if err := os.WriteFile(ruta+".tmp", []byte(strconv.FormatUint(ultimo, 10)+"\n"), 0o600); err != nil {
		return err
	}
	return os.Rename(ruta+".tmp", ruta)
}

// parseEventos separa y lee los <Event> uno a uno: wevtutil no pone una raiz
// comun, y asi uno mal formado no arrastra a los demas.
func parseEventos(out []byte) []SysmonEvent {
	datos := limpiarXML(toUTF8(out))
	var lista []SysmonEvent
	for {
		i := bytes.Index(datos, []byte("<Event "))
		if i < 0 {
			return lista
		}
		datos = datos[i:]
		j := bytes.Index(datos, []byte("</Event>"))
		if j < 0 {
			log.Printf("[WARNING] Evento de Sysmon incompleto")
			return lista
		}
		j += len("</Event>")
		var se SysmonEvent
		if err := xml.Unmarshal(datos[:j], &se); err != nil {
			log.Printf("[WARNING] Ignorando evento fallido por sintaxis XML: %v", err)
		} else {
			lista = append(lista, se)
		}
		datos = datos[j:]
	}
}

func numero(s string) int {
	n, _ := strconv.Atoi(s)
	return n
}

// convertir pasa un evento de Sysmon al esquema comun
func convertir(se SysmonEvent, hostname string) models.Event {
	d := make(map[string]string)
	for _, x := range se.EventData.Data {
		d[x.Name] = x.Value
	}
	id := se.System.EventID
	e := models.Event{
		Timestamp: se.System.TimeCreated.SystemTime,
		AgentID:   "sensor-windows-" + hostname,
		OS:        "windows",
		Severity:  "info",
		Source:    models.Source{Hostname: hostname, User: d["User"]},
		Process:   models.Process{ID: numero(d["ProcessId"]), Name: d["Image"], ProcessGuid: d["ProcessGuid"]},
		Payload:   models.Payload{SysmonEventID: &id},
	}
	switch id {
	case 1: // Process Creation
		e.EventType = "process_creation"
		e.Process.CommandLine = tapaClaves(d["CommandLine"])
		e.Process.HashSHA256 = d["Hashes"]
		e.Process.ParentImage = d["ParentImage"]
		e.Process.ParentGuid = d["ParentProcessGuid"]
		e.Process.ParentCommand = tapaClaves(d["ParentCommandLine"])
		if d["OriginalFileName"] != "-" {
			e.Process.Original = d["OriginalFileName"]
		}
	case 3: // Network Connection
		e.EventType = "network_connection"
		e.Source.IP = d["SourceIp"]
		e.Destination.IP = d["DestinationIp"]
		e.Destination.Port = numero(d["DestinationPort"])
		e.Destination.Domain = strings.ToLower(strings.TrimSuffix(d["DestinationHostname"], "."))
		if e.Destination.Domain == "" {
			e.Destination.Domain = d["DestinationIp"]
		}
	case 8: // Create Remote Thread
		e.EventType = "create_remote_thread"
		e.Severity = "high" // Remote thread injection is high-risk behavior
		e.Process = models.Process{ID: numero(d["SourceProcessId"]), Name: d["SourceImage"], ProcessGuid: d["SourceProcessGuid"]}
		e.RawMessage = "TargetImage=" + d["TargetImage"]
	case 6: // Driver Load
		e.EventType = "driver_load"
		e.Severity = "high"
		e.RawMessage = "ImageLoaded=" + d["ImageLoaded"] + " Signed=" + d["Signed"] + " SignatureStatus=" + d["SignatureStatus"] + " Signature=" + d["Signature"]
	case 10: // Process Access
		e.EventType = "process_access"
		e.Severity = "high"
		e.Process = models.Process{ID: numero(d["SourceProcessId"]), Name: d["SourceImage"], ProcessGuid: d["SourceProcessGUID"]}
		e.Source.User = d["SourceUser"]
		e.RawMessage = "TargetImage=" + d["TargetImage"] + " GrantedAccess=" + d["GrantedAccess"]
	case 19, 20, 21: // WMI: filtro, consumidor y union
		e.EventType = "wmi_persistence"
		e.Severity = "high"
		for _, n := range []string{"Operation", "Name", "Type", "Query", "Destination", "Consumer", "Filter"} {
			if d[n] != "" {
				e.RawMessage += n + "=" + d[n] + " "
			}
		}
		e.RawMessage = strings.TrimSpace(e.RawMessage)
	case 25: // Process Tampering
		e.EventType = "process_tampering"
		e.Severity = "high"
		e.RawMessage = "Type=" + d["Type"]
	case 11: // File Create
		e.EventType = "file_creation"
		e.RawMessage = "TargetFilename=" + d["TargetFilename"]
	case 12, 13: // Registry Event
		e.EventType = "registry_event"
		e.RawMessage = d["EventType"] + " TargetObject=" + d["TargetObject"]
		if d["Details"] != "" {
			e.RawMessage += " Details=" + d["Details"]
		}
	case 22: // DNS Query
		e.EventType = "network_dns"
		e.Severity = "medium" // Las queries de sysmon suelen ser de endpoints, lo vigilamos
		e.Destination.Domain = strings.TrimSuffix(strings.ToLower(d["QueryName"]), ".")
		e.RawMessage = "QueryResults=" + d["QueryResults"]
	}
	return e
}

func toUTF8(b []byte) []byte {
	// Verificar BOM
	if len(b) >= 2 && b[0] == 0xff && b[1] == 0xfe {
		b = b[2:]
		u16s := make([]uint16, len(b)/2)
		for i := 0; i < len(b)-1; i += 2 {
			u16s[i/2] = binary.LittleEndian.Uint16(b[i : i+2])
		}
		return []byte(string(utf16.Decode(u16s)))
	}
	if len(b) >= 2 && b[0] == 0xfe && b[1] == 0xff {
		b = b[2:]
		u16s := make([]uint16, len(b)/2)
		for i := 0; i < len(b)-1; i += 2 {
			u16s[i/2] = binary.BigEndian.Uint16(b[i : i+2])
		}
		return []byte(string(utf16.Decode(u16s)))
	}

	// Conversión Forzada: Si detectamos múltiples bytes nulos intercalados,
	// asumimos que es UTF-16LE sin BOM (típico de wevtutil).
	nullCount := 0
	for _, v := range b {
		if v == 0x00 {
			nullCount++
		}
	}

	// Si más del 10% de los bytes son nulos, asumimos UTF-16LE
	if len(b) > 0 && float64(nullCount)/float64(len(b)) > 0.10 {
		u16s := make([]uint16, len(b)/2)
		for i := 0; i < len(b)-1; i += 2 {
			u16s[i/2] = binary.LittleEndian.Uint16(b[i : i+2])
		}
		return []byte(string(utf16.Decode(u16s)))
	}

	return b // De base suponemos UTF-8
}

// limpiarXML quita lo que no puede ir en un XML 1.0 (caracteres de control y
// bytes que no son UTF-8) y conserva acentos y cualquier otro alfabeto.
func limpiarXML(b []byte) []byte {
	return bytes.Map(func(r rune) rune {
		if r == 0xFFFD || (r < 0x20 && r != '\t' && r != '\n' && r != '\r') || r == 0xFFFE || r == 0xFFFF {
			return -1
		}
		return r
	}, b)
}

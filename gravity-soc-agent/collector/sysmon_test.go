package collector

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"

	"gravity-soc-agent/models"
)

func TestMain(m *testing.M) {
	log.SetOutput(io.Discard)
	os.Exit(m.Run())
}

func eventoXML(registro, id int, datos ...string) string {
	var b strings.Builder
	fmt.Fprintf(&b, `<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>%d</EventID>`+
		`<TimeCreated SystemTime='2020-01-02T03:04:05.0000000Z'/><EventRecordID>%d</EventRecordID></System><EventData>`, id, registro)
	for i := 0; i < len(datos); i += 2 {
		fmt.Fprintf(&b, `<Data Name='%s'>%s</Data>`, datos[i], datos[i+1])
	}
	return b.String() + `</EventData></Event>`
}

func utf16le(s string) []byte {
	var b []byte
	for _, u := range utf16.Encode([]rune(s)) {
		b = binary.LittleEndian.AppendUint16(b, u)
	}
	return b
}

func uno(t *testing.T, xml string) models.Event {
	t.Helper()
	l := parseEventos([]byte(xml))
	if len(l) != 1 {
		t.Fatalf("%d eventos", len(l))
	}
	return convertir(l[0], "PC-INVENTADO")
}

func TestEventoDNS(t *testing.T) {
	e := uno(t, eventoXML(77, 22, "QueryName", "Ejemplo.Invalid.", "Image", `C:\inventado\a.exe`, "ProcessId", "42",
		"QueryResults", "192.0.2.99;", "User", `PC\inventado`))
	if e.EventType != "network_dns" || e.OS != "windows" || e.Destination.Domain != "ejemplo.invalid" || e.Process.Name != `C:\inventado\a.exe` ||
		e.Process.ID != 42 || e.Source.User != `PC\inventado` || e.AgentID != "sensor-windows-PC-INVENTADO" ||
		e.RawMessage != "QueryResults=192.0.2.99;" || e.Timestamp.Year() != 2020 {
		t.Errorf("evento inesperado: %+v", e)
	}
}

func TestNoSePierdeElDetalle(t *testing.T) {
	if e := uno(t, eventoXML(1, 11, "Image", "a.exe", "TargetFilename", `C:\x\malo.dll`)); !strings.Contains(e.RawMessage, "malo.dll") {
		t.Errorf("fichero creado: %+v", e)
	}
	if e := uno(t, eventoXML(1, 13, "EventType", "SetValue", "TargetObject", `HKLM\Run\x`, "Details", "a.exe")); e.RawMessage != `SetValue TargetObject=HKLM\Run\x Details=a.exe` {
		t.Errorf("registro: %+v", e)
	}
	if e := uno(t, eventoXML(1, 3, "SourceIp", "192.0.2.10", "DestinationIp", "192.0.2.99", "DestinationPort", "443")); e.Destination.Port != 443 || e.Destination.Domain != "192.0.2.99" {
		t.Errorf("conexion: %+v", e)
	}
	if e := uno(t, eventoXML(1, 8, "SourceImage", "a.exe", "SourceProcessId", "7", "TargetImage", "b.exe")); e.Severity != "high" || e.Process.ID != 7 || e.Process.Name != "a.exe" || e.RawMessage != "TargetImage=b.exe" {
		t.Errorf("hilo remoto: %+v", e)
	}
}

func TestAcentosYUnicode(t *testing.T) {
	x := eventoXML(1, 1, "Image", `C:\Usuarios\Iñaki\año.exe`, "CommandLine", "día €")
	bom := append([]byte{0xff, 0xfe}, utf16le(x)...)
	for nombre, datos := range map[string][]byte{"UTF-8": []byte(x), "UTF-16 sin BOM": utf16le(x), "UTF-16 con BOM": bom} {
		l := parseEventos(datos)
		if len(l) != 1 || convertir(l[0], "PC").Process.Name != `C:\Usuarios\Iñaki\año.exe` || convertir(l[0], "PC").Process.CommandLine != "día €" {
			t.Errorf("%s: %+v", nombre, l)
		}
	}
	if l := parseEventos([]byte("basura\x00" + eventoXML(1, 1, "Image", "a\x01\xf1b.exe"))); len(l) != 1 || convertir(l[0], "PC").Process.Name != "ab.exe" {
		t.Errorf("caracteres no validos: %+v", l)
	}
}

func TestUnoMaloNoArrastraALosDemas(t *testing.T) {
	malo := strings.Replace(eventoXML(2, 1), "</System>", "</Sistema>", 1)
	l := parseEventos([]byte(eventoXML(1, 1) + malo + "\r\n" + eventoXML(3, 1)))
	if len(l) != 2 || l[0].System.EventRecordID != 1 || l[1].System.EventRecordID != 3 {
		t.Errorf("%+v", l)
	}
}

// registroFalso imita a wevtutil sobre una lista de numeros de registro
type registroFalso struct{ desde, hasta uint64 }

func (r *registroFalso) leer(_ context.Context, desde uint64, n int, recientes bool) ([]byte, error) {
	var b bytes.Buffer
	for i := uint64(0); n > 0 && r.desde+i <= r.hasta; i++ {
		num := r.desde + i
		if recientes {
			num = r.hasta - i
		}
		if num > desde {
			b.WriteString(eventoXML(int(num), 1))
			n--
		}
	}
	return b.Bytes(), nil
}

type destino struct {
	n   int
	err error
}

func (d *destino) emitir(e []models.Event) error {
	if d.err == nil {
		d.n += len(e)
	}
	return d.err
}

func paso(t *testing.T, c *colector) {
	t.Helper()
	if err := c.paso(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestRafagaSinSaltos(t *testing.T) {
	dir, r, d := t.TempDir(), &registroFalso{1, 100}, &destino{}
	c := newColector(dir, "PC", r.leer, d.emitir)
	paso(t, c)
	if d.n != primeraVez || c.ultimo != 100 {
		t.Fatalf("primera vez: %d eventos, ultimo %d", d.n, c.ultimo)
	}
	r.hasta = 3000
	paso(t, c)
	if d.n != primeraVez+2900 {
		t.Errorf("tras la rafaga: %d eventos", d.n)
	}

	// Tras reiniciar sigue donde estaba
	r.hasta = 3010
	d2 := &destino{}
	paso(t, newColector(dir, "PC", r.leer, d2.emitir))
	if d2.n != 10 {
		t.Errorf("tras reiniciar: %d eventos", d2.n)
	}
}

func TestSiNoSeGuardaNoAvanza(t *testing.T) {
	r, d := &registroFalso{1, 10}, &destino{err: errors.New("disco lleno")}
	c := newColector(t.TempDir(), "PC", r.leer, d.emitir)
	if err := c.paso(context.Background()); err == nil {
		t.Fatal("deberia fallar")
	}
	d.err = nil
	paso(t, c)
	if d.n != 10 {
		t.Errorf("%d eventos de 10", d.n)
	}
}

func TestRegistroVaciado(t *testing.T) {
	r, d := &registroFalso{1, 5000}, &destino{}
	c := newColector(t.TempDir(), "PC", r.leer, d.emitir)
	paso(t, c)
	r.hasta, d.n = 7, 0
	for i := 0; i <= comprobarCada; i++ {
		paso(t, c)
	}
	if d.n != 7 || c.ultimo != 7 {
		t.Errorf("tras vaciar el registro: %d eventos, ultimo %d", d.n, c.ultimo)
	}
}

func TestCheckpointDeLaVersionAnterior(t *testing.T) {
	antes, _ := os.Getwd()
	dir := t.TempDir()
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	defer os.Chdir(antes)
	if err := os.WriteFile(checkpointViejo, binary.LittleEndian.AppendUint32(nil, 95), 0o600); err != nil {
		t.Fatal(err)
	}
	d := &destino{}
	paso(t, newColector(dir, "PC", (&registroFalso{1, 100}).leer, d.emitir))
	if d.n != 5 {
		t.Errorf("%d eventos, se esperaban 5", d.n)
	}
}

func TestNoSeVigilaASiMismo(t *testing.T) {
	t.Setenv("SystemRoot", `C:/Windows`)
	yo, wev := fmt.Sprint(os.Getpid()), filepath.Join("C:/Windows", "System32", "wevtutil.exe")
	ruido := eventoXML(1, 1, "ProcessId", "9", "Image", strings.ToUpper(wev), "ParentProcessId", yo) + eventoXML(2, 11, "ProcessId", yo, "Image", "agente.exe") +
		eventoXML(3, 3, "ProcessId", yo)
	ajeno := eventoXML(4, 1, "ProcessId", "9", "Image", `C:\malo\wevtutil.exe`, "ParentProcessId", yo) + // no es el de Windows
		eventoXML(5, 1, "ProcessId", "9", "Image", wev, "ParentProcessId", yo+"1") + // lo lanza otro
		eventoXML(6, 8, "SourceProcessId", "9", "TargetProcessId", yo, "TargetImage", "agente.exe") // alguien ataca al agente
	var texto string
	d, dir := &destino{}, t.TempDir()
	c := newColector(dir, "PC", func(context.Context, uint64, int, bool) ([]byte, error) {
		x := texto
		texto = ""
		return []byte(x), nil
	}, d.emitir)
	c.hay = true

	texto = ruido
	paso(t, c)
	if _, err := os.Stat(filepath.Join(dir, checkpointV2)); d.n != 0 || c.ultimo != 3 || err == nil {
		t.Errorf("con solo ruido propio: %d eventos, ultimo %d, y escribe el punto de lectura: %v", d.n, c.ultimo, err == nil)
	}
	texto = ruido + ajeno
	paso(t, c)
	if d.n != 3 || c.enviados != 3 || c.propios != 6 || c.ultimo != 6 {
		t.Errorf("%d eventos, enviados %d, propios %d, ultimo %d", d.n, c.enviados, c.propios, c.ultimo)
	}
}

func TestEventosDeAtaque(t *testing.T) {
	e := uno(t, eventoXML(1, 1, "Image", `C:\a.exe`, "ParentProcessGuid", "{p}", "ParentCommandLine", "padre /x", "OriginalFileName", "PowerShell.EXE"))
	if e.Process.ParentGuid != "{p}" || e.Process.ParentCommand != "padre /x" || e.Process.Original != "PowerShell.EXE" {
		t.Errorf("faltan datos del padre: %+v", e.Process)
	}
	e = uno(t, eventoXML(1, 10, "SourceImage", `C:\a.exe`, "SourceProcessGUID", "{1}", "TargetImage", `C:\Windows\System32\lsass.exe`, "GrantedAccess", "0x1010"))
	if e.EventType != "process_access" || e.Process.Name != `C:\a.exe` || e.RawMessage != `TargetImage=C:\Windows\System32\lsass.exe GrantedAccess=0x1010` {
		t.Errorf("acceso a lsass: %+v", e)
	}
	e = uno(t, eventoXML(1, 20, "Operation", "Created", "Name", "x", "Destination", "cmd.exe"))
	if e.EventType != "wmi_persistence" || e.RawMessage != "Operation=Created Name=x Destination=cmd.exe" {
		t.Errorf("wmi: %+v", e)
	}
	for xml, quiero := range map[string]bool{
		eventoXML(1, 10, "TargetImage", `C:\Windows\explorer.exe`):           true,
		eventoXML(1, 10, "TargetImage", `C:\Windows\System32\LSASS.exe`):     false,
		eventoXML(1, 6, "Signed", "true", "SignatureStatus", "Valid"):        true,
		eventoXML(1, 6, "Signed", "false", "SignatureStatus", "Unavailable"): false,
		eventoXML(1, 1, "Image", `C:\a.exe`):                                 false,
	} {
		if got := sobra(parseEventos([]byte(xml))[0]); got != quiero {
			t.Errorf("sobra = %v en %s", got, xml)
		}
	}
}

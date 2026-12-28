//go:build windows

package collector

import (
	"encoding/binary"
	"encoding/xml"
	"testing"
	"unicode/utf16"

	"gravity-soc-agent/models"
)

const eventoDNS = `<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>22</EventID>` +
	`<TimeCreated SystemTime='2020-01-02T03:04:05.0000000Z'/><EventRecordID>77</EventRecordID></System><EventData>` +
	`<Data Name='ProcessGuid'>{0000}</Data><Data Name='QueryName'>Ejemplo.Invalid.</Data>` +
	`<Data Name='Image'>C:\inventado\programa.exe</Data></EventData></Event>`

func TestEventoDNSDeSysmon(t *testing.T) {
	var se SysmonEvent
	if err := xml.Unmarshal([]byte(eventoDNS), &se); err != nil {
		t.Fatal(err)
	}
	if se.System.EventRecordID != 77 {
		t.Errorf("EventRecordID = %d", se.System.EventRecordID)
	}
	c := make(chan models.Event, 1)
	parseSysmonEvent(se, c, "PC-INVENTADO")
	e := <-c
	if e.EventType != "network_dns" || e.OS != "windows" || e.Destination.Domain != "ejemplo.invalid" ||
		e.Process.Name != `C:\inventado\programa.exe` || e.Source.Hostname != "PC-INVENTADO" || e.Timestamp.Year() != 2020 {
		t.Errorf("evento inesperado: %+v", e)
	}
}

func TestUTF16SinBOM(t *testing.T) {
	var b []byte
	for _, u := range utf16.Encode([]rune("<Event />")) {
		b = binary.LittleEndian.AppendUint16(b, u)
	}
	if got := string(toUTF8(b)); got != "<Event />" {
		t.Errorf("toUTF8 = %q", got)
	}
}

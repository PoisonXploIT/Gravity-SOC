package reports

import (
	"bytes"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"gravity-soc-server/db"

	"github.com/go-pdf/fpdf"
)

// GenerateDailyReport crea el informe de hoy en ./reports y devuelve su ruta
func GenerateDailyReport() (string, error) {
	hoy := time.Now()
	contenido, err := Build(hoy)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll("reports", 0o750); err != nil {
		return "", err
	}
	filePath := filepath.Join("reports", fmt.Sprintf("reporte_%s.pdf", hoy.Format("20060102")))
	if err := os.WriteFile(filePath, contenido, 0o640); err != nil {
		return "", err
	}
	log.Printf("[REPORTS] Informe diario generado: %s", filePath)
	return filePath, nil
}

var tipos = map[string]string{
	"network_dns": "Consultas DNS", "dns_alert": "Alertas de sensores DNS", "process_creation": "Programas iniciados",
	"network_connection": "Conexiones de red", "create_remote_thread": "Hilos en otro proceso", "file_creation": "Ficheros creados",
	"registry_event": "Cambios en el registro", "process_access": "Un programa abre otro que ya funciona", "process_tampering": "Programas alterados en memoria",
	"driver_load": "Controladores cargados", "wmi_persistence": "Órdenes guardadas en WMI",
}

const maxNuevos = 40

// hoja son las piezas que se repiten en el informe
type hoja struct {
	*fpdf.Fpdf
	t func(string) string
}

func (h hoja) titulo(s string) {
	h.Ln(5)
	h.SetFont("Arial", "B", 13)
	h.CellFormat(0, 9, h.t(s), "", 1, "L", false, 0, "")
	h.SetFont("Arial", "", 10)
}

func (h hoja) texto(s string) { h.MultiCell(0, 5.5, h.t(s), "", "L", false) }

type columna struct {
	ancho  float64
	titulo string
	lado   string
}

func (h hoja) tabla(cols []columna, filas [][]string) {
	cabecera := func() {
		h.SetFont("Arial", "B", 9)
		h.SetFillColor(225, 230, 236)
		for _, c := range cols {
			h.CellFormat(c.ancho, 7, h.t(c.titulo), "B", 0, c.lado, true, 0, "")
		}
		h.Ln(-1)
		h.SetFont("Arial", "", 9)
	}
	cabecera()
	for _, f := range filas {
		if h.GetY() > 270 {
			h.AddPage()
			cabecera()
		}
		for i, c := range cols {
			h.CellFormat(c.ancho, 6.5, h.t(h.cabe(f[i], c.ancho-2)), "B", 0, c.lado, false, 0, "")
		}
		h.Ln(-1)
	}
}

// cabe recorta un texto por el medio para que entre en su celda: de una ruta
// interesan el principio y el nombre del programa
func (h hoja) cabe(s string, ancho float64) string {
	r := []rune(s)
	for n := len(r); h.GetStringWidth(h.t(s)) > ancho && n > 4; n-- {
		s = string(r[:n/3]) + "..." + string(r[len(r)-(n-n/3-3):])
	}
	return s
}

func numero(n int) string {
	s := strconv.Itoa(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "." + s[i:]
	}
	return s
}

func hora(ts, formato string) string {
	if t, err := time.Parse(time.RFC3339, ts); err == nil {
		return t.Local().Format(formato)
	}
	return ts
}

func queEs(a db.Alert) string {
	if a.Title != "" {
		return a.Title
	}
	return a.Domain
}

// Build crea en memoria el PDF de un dia
func Build(dia time.Time) ([]byte, error) {
	d, err := db.GetInforme(dia)
	if err != nil {
		return nil, err
	}
	pdf := fpdf.New("P", "mm", "A4", "")
	h := hoja{pdf, pdf.UnicodeTranslatorFromDescriptor("")}
	pdf.SetMargins(12, 12, 12)
	pdf.AddPage()
	pdf.SetFont("Arial", "B", 17)
	pdf.CellFormat(0, 9, h.t("Gravity SOC: informe del "+d.Dia.Format("02/01/2006")), "", 1, "L", false, 0, "")
	pdf.SetFont("Arial", "", 10)
	servidor, _ := os.Hostname()
	nota := "Servidor " + servidor + ", generado el " + time.Now().Format("02/01/2006 15:04")
	if time.Now().Before(d.Dia.AddDate(0, 0, 1)) {
		nota += ". El día no ha terminado: son datos hasta esa hora"
	}
	h.texto(nota + ".")

	// Sin eventos no se puede decir que todo este bien: puede no haber sensores
	if d.Total == 0 && len(d.Alerts) == 0 {
		h.titulo("Sin datos")
		h.texto("Ese día no llegó ningún evento. No significa que no pasara nada: comprueba que los sensores estaban en marcha.")
		return salida(pdf)
	}

	h.titulo(fmt.Sprintf("Alertas: %d", len(d.Alerts)))
	if len(d.Alerts) == 0 {
		h.texto("Ninguna. Solo cuenta lo que vieron los sensores: mira abajo cuánto tiempo estuvieron en marcha.")
	} else {
		estados := map[string]string{"nueva": "Nueva", "en_curso": "En curso", "cerrada": "Cerrada", "falso_positivo": "Falso positivo"}
		var filas [][]string
		for _, a := range d.Alerts {
			equipo := a.Host
			if equipo == "" {
				equipo = a.AgentID
			}
			filas = append(filas, []string{hora(a.Timestamp, "02/01 15:04"), queEs(a), equipo, a.Process[strings.LastIndexAny(a.Process, `\/`)+1:], numero(a.Hits), estados[a.Status]})
		}
		h.tabla([]columna{{23, "Primera vez", "L"}, {61, "Qué ha pasado", "L"}, {32, "Equipo", "L"}, {32, "Programa", "L"}, {13, "Veces", "R"}, {25, "Estado", "R"}}, filas)
	}

	h.titulo("Sensores")
	filas := [][]string{}
	for _, s := range d.Sensors {
		filas = append(filas, []string{s.Name, numero(s.Total), strings.Replace(fmt.Sprintf("%.1f h", s.Signal.Hours()), ".", ",", 1)})
	}
	h.tabla([]columna{{100, "Sensor", "L"}, {40, "Eventos", "R"}, {46, "Tiempo con señal", "R"}}, filas)

	h.titulo("Actividad")
	filas = [][]string{}
	for _, t := range d.Types {
		n := tipos[t.Name]
		if n == "" {
			n = t.Name
		}
		filas = append(filas, []string{n, numero(t.Total)})
	}
	filas = append(filas, []string{"Total", numero(d.Total)})
	h.tabla([]columna{{140, "Tipo", "L"}, {46, "Eventos", "R"}}, filas)
	h.Ln(2)
	h.texto("Es lo que ha pasado, no una lista de problemas. Lo sospechoso sale arriba, en Alertas.")
	if d.Severe > 0 {
		h.texto("Un sensor de red ha marcado como graves " + numero(d.Severe) + " de estos eventos.")
	}

	if len(d.Programs) > 0 {
		h.titulo("Programas que más veces se han iniciado")
		filas = [][]string{}
		for _, p := range d.Programs {
			filas = append(filas, []string{p.Name, numero(p.Total)})
		}
		h.tabla([]columna{{156, "Programa", "L"}, {30, "Veces", "R"}}, filas)
	}

	h.titulo("Programas vistos por primera vez")
	switch {
	case d.Previous == 0:
		h.texto("Es el primer día con datos: todavía no hay con qué comparar.")
	case len(d.New) == 0:
		h.texto(fmt.Sprintf("Ninguno, comparado con los %d días anteriores guardados.", d.Previous))
	default:
		h.texto(fmt.Sprintf("Comparado con los %d días anteriores guardados. Que sea nuevo no quiere decir que sea malo.", d.Previous))
		filas = [][]string{}
		for _, p := range d.New[:min(len(d.New), maxNuevos)] {
			filas = append(filas, []string{p})
		}
		h.tabla([]columna{{186, "Programa", "L"}}, filas)
		if n := len(d.New) - maxNuevos; n > 0 {
			h.texto(fmt.Sprintf("Y %d más.", n))
		}
	}
	return salida(pdf)
}

func salida(pdf *fpdf.Fpdf) ([]byte, error) {
	var b bytes.Buffer
	if err := pdf.Output(&b); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

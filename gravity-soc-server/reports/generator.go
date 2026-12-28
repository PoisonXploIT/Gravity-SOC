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
	contenido, err := BuildDailyReport()
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll("reports", 0o750); err != nil {
		return "", err
	}
	filePath := filepath.Join("reports", fmt.Sprintf("reporte_%s.pdf", time.Now().Format("20060102")))
	if err := os.WriteFile(filePath, contenido, 0o640); err != nil {
		return "", err
	}
	log.Printf("[REPORTS] Informe diario generado: %s", filePath)
	return filePath, nil
}

// BuildDailyReport crea el PDF de hoy en memoria
func BuildDailyReport() ([]byte, error) {
	stats, err := db.GetDailyStats()
	if err != nil {
		return nil, err
	}
	correlations, err := db.GetDailyCorrelations(500)
	if err != nil {
		return nil, err
	}

	hostname, _ := os.Hostname()
	dateStr := time.Now().Format("2006-01-02")

	pdf := fpdf.New("P", "mm", "A4", "")
	pdf.AddPage()

	// Título / Cabecera
	pdf.SetFont("Arial", "B", 16)
	pdf.CellFormat(0, 10, "GRAVITY SOC - Informe Diario de Seguridad", "", 1, "C", false, 0, "")
	pdf.Ln(5)

	pdf.SetFont("Arial", "", 12)
	pdf.CellFormat(0, 8, fmt.Sprintf("Fecha: %s", dateStr), "", 1, "L", false, 0, "")
	pdf.CellFormat(0, 8, fmt.Sprintf("Hostname Servidor L2: %s", hostname), "", 1, "L", false, 0, "")
	pdf.Ln(10)

	// Sin eventos no se puede decir que todo este bien: puede no haber sensores
	if stats.TotalEvents == 0 && len(correlations) == 0 {
		pdf.SetFont("Arial", "I", 14)
		pdf.CellFormat(0, 20, "SIN DATOS: hoy no ha llegado ningun evento. Revise los sensores.", "", 1, "C", false, 0, "")
		return salida(pdf)
	}

	// Resumen de Estadisticas
	pdf.SetFont("Arial", "B", 14)
	pdf.Cell(0, 10, "Resumen de Actividad")
	pdf.Ln(10)

	pdf.SetFont("Arial", "", 12)
	pdf.CellFormat(80, 8, "Eventos Totales Ingestados:", "", 0, "L", false, 0, "")
	pdf.CellFormat(0, 8, fmt.Sprintf("%d", stats.TotalEvents), "", 1, "L", false, 0, "")

	pdf.CellFormat(80, 8, "Alertas Sensor de Red (Pi Zero L1):", "", 0, "L", false, 0, "")
	pdf.CellFormat(0, 8, fmt.Sprintf("%d", stats.NetworkAlerts), "", 1, "L", false, 0, "")

	pdf.CellFormat(80, 8, "Alertas Criticas Host (Windows L1):", "", 0, "L", false, 0, "")
	pdf.CellFormat(0, 8, fmt.Sprintf("%d", stats.HostAlerts), "", 1, "L", false, 0, "")
	pdf.Ln(15)

	// Tabla de Amenazas
	pdf.SetFont("Arial", "B", 14)
	pdf.Cell(0, 10, "Amenazas Confirmadas (Correlaciones)")
	pdf.Ln(10)

	if len(correlations) == 0 {
		pdf.SetFont("Arial", "I", 12)
		pdf.Cell(0, 10, "No se registraron correlaciones directas de impacto en esta jornada.")
		pdf.Ln(10)
	} else {
		// Encabezado de la tabla
		pdf.SetFont("Arial", "B", 12)
		pdf.SetFillColor(200, 200, 200)
		for _, c := range []struct {
			ancho  float64
			titulo string
		}{{38, "Primera vez"}, {62, "Dominio"}, {36, "Equipo"}, {38, "Proceso"}, {16, "Veces"}} {
			pdf.CellFormat(c.ancho, 10, c.titulo, "1", 0, "C", true, 0, "")
		}
		pdf.Ln(10)

		// Filas
		pdf.SetFont("Arial", "", 9)
		texto := pdf.UnicodeTranslatorFromDescriptor("")
		for _, m := range correlations {
			hora := m.Timestamp
			if t, err := time.Parse(time.RFC3339, hora); err == nil {
				hora = t.Local().Format("02/01/2006 15:04:05")
			}
			proceso := m.Process[strings.LastIndexAny(m.Process, `\/`)+1:]
			pdf.CellFormat(38, 8, hora, "1", 0, "C", false, 0, "")
			pdf.CellFormat(62, 8, texto(recorta(m.Domain, 34)), "1", 0, "L", false, 0, "")
			pdf.CellFormat(36, 8, texto(recorta(m.Host, 19)), "1", 0, "L", false, 0, "")
			pdf.CellFormat(38, 8, texto(recorta(proceso, 20)), "1", 0, "L", false, 0, "")
			pdf.CellFormat(16, 8, strconv.Itoa(m.Hits), "1", 1, "C", false, 0, "")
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

// recorta deja un texto en n caracteres como mucho para que quepa en su celda
func recorta(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-3]) + "..."
}

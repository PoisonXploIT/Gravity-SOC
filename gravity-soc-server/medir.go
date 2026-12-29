package main

import (
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"gravity-soc-server/db"
	"gravity-soc-server/models"
	"gravity-soc-server/reglas"
)

func listarReglas(out io.Writer) {
	t := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintf(t, "PUNTOS\tMITRE\tQUE SE VIGILA\n")
	for _, r := range reglas.Todas() {
		fmt.Fprintf(t, "%d\t%s\t%s\n", r.Puntos, r.Tecnica, r.Nombre)
	}
	t.Flush()
	fmt.Fprintf(out, "\nSe avisa cuando los indicios de un mismo caso suman %d puntos. Desde %d es alta y desde %d, critica.\n", reglas.Media, reglas.Alta, reglas.Critica)
}

// medirReglas pasa las reglas por los eventos ya guardados. Sirve para saber
// cuanto molestarian antes de fiarse de ellas. No cambia nada.
func medirReglas(detalle bool, out, errOut io.Writer) int {
	ruta := rutaDB()
	if _, err := os.Stat(ruta); err != nil {
		fmt.Fprintf(errOut, "Error: no existe %s. Revisa GRAVITY_DB_PATH\n", ruta)
		return 1
	}
	if err := db.OpenReadOnly(ruta); err != nil {
		fmt.Fprintf(errOut, "Error: %v\n", err)
		return 1
	}
	defer db.DB.Close()

	m := reglas.Nuevo(1) // todos los indicios, tambien los que no avisarian
	type resumen struct {
		veces, max int
		muestra    *reglas.Caso
	}
	porRegla, avisos := map[string]int{}, map[string]*resumen{}
	casos, eventos, inicio := map[string]*reglas.Caso{}, 0, time.Now()
	err := db.EachEvent(func(e db.RecentEvent) {
		eventos += e.Hits
		t, _ := time.Parse(time.RFC3339, e.Timestamp)
		x := models.Event{Timestamp: t, AgentID: e.AgentID, OS: e.OSType, EventType: e.EventType, Severity: e.Severity, RawMessage: e.RawMessage,
			Source:      models.Source{IP: e.SourceIP, Hostname: e.SourceHost, User: e.SourceUser},
			Destination: models.Destination{IP: e.DestinationIP, Port: e.DestinationPort, Domain: e.Domain},
			Process:     models.Process{ID: e.ProcessID, Name: e.ProcessName, CommandLine: e.CommandLine, HashSHA256: e.HashSHA256, ProcessGuid: e.ProcessGUID, ParentImage: e.ParentImage}}
		if c := m.Evaluar(x); c != nil {
			casos[c.AgentID+c.Guid+c.Inicio.String()] = c
		}
	})
	if err != nil {
		fmt.Fprintf(errOut, "Error: %v\n", err)
		return 1
	}
	for _, c := range casos {
		for _, i := range c.Indicios {
			porRegla[i.Regla]++
		}
		if c.Puntos < reglas.Media {
			continue
		}
		k := c.Programa[strings.LastIndexAny(c.Programa, `\/`)+1:] + "\t" + c.Titulo()
		if avisos[k] == nil {
			avisos[k] = &resumen{}
		}
		avisos[k].veces++
		if c.Puntos > avisos[k].max {
			avisos[k].max, avisos[k].muestra = c.Puntos, c
		}
	}
	fmt.Fprintf(out, "%d eventos revisados en %v. %d casos con algun indicio.\n\nINDICIOS\n", eventos, time.Since(inicio).Round(100*time.Millisecond), len(casos))
	t := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	claves := make([]string, 0, len(porRegla))
	for k := range porRegla {
		claves = append(claves, k)
	}
	slices.SortFunc(claves, func(a, b string) int { return porRegla[b] - porRegla[a] })
	for _, k := range claves {
		fmt.Fprintf(t, "  %d\t%s\n", porRegla[k], k)
	}
	t.Flush()
	fmt.Fprintf(out, "\nAVISOS QUE HABRIA DADO, sin contar que los iguales se agrupan\n")
	claves = claves[:0]
	for k := range avisos {
		claves = append(claves, k)
	}
	slices.SortFunc(claves, func(a, b string) int { return avisos[b].max - avisos[a].max })
	for _, k := range claves {
		a := avisos[k]
		fmt.Fprintf(t, "  %d veces\t%s, %d puntos\t%s\n", a.veces, reglas.Gravedad(a.max), a.max, k)
		if detalle {
			t.Flush()
			for _, i := range a.muestra.Indicios {
				fmt.Fprintf(out, "      %+d  %s: %s\n", i.Puntos, i.Nombre, i.Detalle)
			}
			fmt.Fprintf(out, "      %s\n      %s\n", strings.Join(a.muestra.Cadena, " > "), strings.Map(sinControl, a.muestra.Orden))
			if a.muestra.Descifra != "" {
				fmt.Fprintf(out, "      descifrada: %s\n", strings.Map(sinControl, a.muestra.Descifra))
			}
		}
	}
	t.Flush()
	if len(avisos) == 0 {
		fmt.Fprintln(out, "  Ninguno.")
	}
	return 0
}

// sinControl evita que una orden guardada maneje la consola de quien la lee
func sinControl(r rune) rune {
	if r < 0x20 || r >= 0x7f && r < 0xa0 {
		return ' '
	}
	return r
}

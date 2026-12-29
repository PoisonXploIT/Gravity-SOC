package api

import (
	"net/http"
	"time"

	"gravity-soc-server/correlator"
	"gravity-soc-server/db"
)

// delicado son los eventos que usan los ataques, pero tambien Windows, los
// antivirus y los instaladores. Los agentes anteriores los marcaban siempre
// como graves. Si de verdad preocupan lo dicen las reglas, con una alerta.
var delicado = map[string]bool{"create_remote_thread": true, "driver_load": true, "process_access": true, "process_tampering": true, "wmi_persistence": true}

// aviso es lo justo para llamar la atencion: el detalle se mira en la interfaz
type aviso struct {
	ID       int64  `json:"id"`
	Titulo   string `json:"titulo"`
	Gravedad string `json:"gravedad"`
	Equipo   string `json:"equipo"`
	Programa string `json:"programa"`
	Veces    int    `json:"veces"`
}

type sensorCaido struct {
	Nombre string    `json:"nombre"`
	Desde  time.Time `json:"desde"`
}

// avisos dice que hay sin revisar. Lo consulta gravity-avisos.
func avisos(w http.ResponseWriter, _ *http.Request) {
	l, total, err := db.ListAlerts("nueva", "", 50, 0)
	if err != nil {
		falla(w, err)
		return
	}
	claves, err := db.ListKeys()
	if err != nil {
		falla(w, err)
		return
	}
	activa := map[string]bool{}
	for _, k := range claves {
		if k.Role == db.RoleAgent && k.RevokedAt == "" {
			activa[k.Name] = true
		}
	}
	alertas, caidos := make([]aviso, 0, len(l)), []sensorCaido{}
	for _, a := range l {
		x := aviso{ID: a.ID, Titulo: a.Title, Gravedad: a.Severity, Equipo: a.Host, Programa: a.Process, Veces: a.Hits}
		if x.Titulo == "" {
			x.Titulo = "Dominio malicioso: " + a.Domain
		}
		if x.Equipo == "" {
			x.Equipo = a.AgentID
		}
		alertas = append(alertas, x)
	}
	for _, s := range correlator.GetAgentStatus() {
		if s.Status == "down" && activa[s.AgentID] { // si se ha anulado su clave, es a proposito
			caidos = append(caidos, sensorCaido{s.AgentID, s.LastSeen})
		}
	}
	enviaJSON(w, map[string]any{"total": total, "alertas": alertas, "caidos": caidos})
}

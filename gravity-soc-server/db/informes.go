package db

import (
	"time"
)

const formatoDia = "2006-01-02"

// dia es la fecha de un momento en la hora local del servidor
func dia(t time.Time) string { return t.In(time.Local).Format(formatoDia) }

// DiaInformes es un dia del que hay informe
type DiaInformes struct {
	Dia     string `json:"dia"`
	Eventos int    `json:"eventos"`
	Alertas int    `json:"alertas"` // las que empezaron ese dia
}

// ListReportDays devuelve los dias con datos, el mas reciente primero
func ListReportDays() ([]DiaInformes, error) {
	l, donde := []DiaInformes{}, map[string]int{}
	err := recorrer(`SELECT day, SUM(total), 0 FROM activity GROUP BY day ORDER BY day DESC`, func(d string, n int64, _ int) {
		donde[d] = len(l)
		l = append(l, DiaInformes{Dia: d, Eventos: int(n)})
	})
	if err != nil {
		return nil, err
	}
	err = recorrer(`SELECT substr(timestamp, 1, 20), 1, 0 FROM correlations`, func(ts string, _ int64, _ int) {
		if t, err := time.Parse(formatoFecha, ts); err == nil {
			if i, hay := donde[dia(t)]; hay {
				l[i].Alertas++
			}
		}
	})
	return l, err
}

// SensorDia es lo que hizo un sensor en un dia
type SensorDia struct {
	Name   string
	Total  int
	Signal time.Duration // tiempo con senal, en tramos de 10 minutos
}

// Informe reune los datos de un dia. No usa el detalle de los eventos: se
// puede sacar aunque ya se haya borrado.
type Informe struct {
	Dia      time.Time // medianoche, hora local
	Total    int
	Severe   int
	Types    []Count
	Sensors  []SensorDia
	Programs []Count  // los que mas veces se han iniciado
	New      []string // programas que no se habian visto en los dias anteriores
	Previous int      // dias anteriores con los que se ha comparado
	Alerts   []Alert
}

// GetInforme reune los datos de un dia
func GetInforme(cuando time.Time) (Informe, error) {
	ini := inicioDelDia(cuando.In(time.Local))
	fin := ini.AddDate(0, 0, 1)
	i := Informe{Dia: ini}
	hoy := dia(ini)
	if err := DB.QueryRow(`SELECT COALESCE(SUM(total), 0), COALESCE(SUM(severe), 0) FROM activity WHERE day = ?`, hoy).Scan(&i.Total, &i.Severe); err != nil {
		return i, err
	}
	cuenta := func(l *[]Count) func(string, int64, int) {
		return func(n string, t int64, _ int) { *l = append(*l, Count{n, int(t)}) }
	}
	if err := recorrer(`SELECT event_type, SUM(total), 0 FROM activity WHERE day = ? GROUP BY 1 ORDER BY 2 DESC, 1`, cuenta(&i.Types), hoy); err != nil {
		return i, err
	}
	if err := recorrer(`SELECT process_name, SUM(total), 0 FROM activity WHERE day = ? AND event_type = 'process_creation' GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 15`,
		cuenta(&i.Programs), hoy); err != nil {
		return i, err
	}

	sensores := map[string]int{}
	pon := func(n string) *SensorDia {
		if _, hay := sensores[n]; !hay {
			sensores[n] = len(i.Sensors)
			i.Sensors = append(i.Sensors, SensorDia{Name: n})
		}
		return &i.Sensors[sensores[n]]
	}
	if err := recorrer(`SELECT agent_id, SUM(total), 0 FROM activity WHERE day = ? GROUP BY 1 ORDER BY 1`, func(n string, t int64, _ int) { pon(n).Total = int(t) }, hoy); err != nil {
		return i, err
	}
	if err := recorrer(`SELECT agent_id, COUNT(*), 0 FROM agent_signal WHERE slot >= ? AND slot < ? GROUP BY 1 ORDER BY 1`,
		func(n string, t int64, _ int) { pon(n).Signal = time.Duration(t) * SlotSeconds * time.Second }, ini.Unix()/SlotSeconds, fin.Unix()/SlotSeconds); err != nil {
		return i, err
	}

	if err := DB.QueryRow(`SELECT COUNT(DISTINCT day) FROM activity WHERE day < ?`, hoy).Scan(&i.Previous); err != nil {
		return i, err
	}
	var err error
	if i.Previous > 0 {
		if i.New, err = columna(`SELECT DISTINCT process_name FROM activity WHERE day = ? AND event_type = 'process_creation' AND process_name <> ''
			AND process_name NOT IN (SELECT process_name FROM activity WHERE day < ? AND event_type = 'process_creation') ORDER BY 1`, hoy, hoy); err != nil {
			return i, err
		}
	}
	i.Alerts, err = consultaAlertas(`WHERE last_seen >= ? AND timestamp < ? ORDER BY last_seen DESC, id DESC LIMIT 500`, fecha(ini), fecha(fin))
	return i, err
}

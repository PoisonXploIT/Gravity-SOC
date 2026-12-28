package models

import "strings"

// CanonicalAgentID unifica los dos nombres con los que los agentes de Windows
// hasta la 2.0 se presentan: "sensor-win-X" en los eventos y
// "sensor-windows-X" en los latidos.
func CanonicalAgentID(id string) string {
	id = strings.TrimSpace(id)
	if resto, ok := strings.CutPrefix(id, "sensor-win-"); ok {
		return "sensor-windows-" + resto
	}
	return id
}

// NormalizeDomain deja un dominio en minusculas y sin punto final.
func NormalizeDomain(d string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d)), ".")
}

package api

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"gravity-soc-server/correlator"
	"gravity-soc-server/db"
	"gravity-soc-server/reglas"
)

func verReglas(w http.ResponseWriter, _ *http.Request, _ string) {
	x, err := db.ListExceptions()
	if err != nil {
		falla(w, err)
		return
	}
	enviaJSON(w, map[string]any{"umbral": correlator.RulesThreshold(), "reglas": reglas.Todas(), "excepciones": x})
}

func ponExcepcion(w http.ResponseWriter, r *http.Request, usuario string) {
	var p struct {
		Alerta int64
		Nota   string
	}
	if !leeJSON(w, r, &p) {
		return
	}
	if p.Nota = strings.TrimSpace(p.Nota); len(p.Nota) > 1000 {
		mensaje(w, http.StatusBadRequest, "La nota no puede pasar de 1000 caracteres.")
		return
	}
	n, err := correlator.Excuse(p.Alerta, p.Nota, usuario)
	switch {
	case errors.Is(err, db.ErrNotFound):
		mensaje(w, http.StatusNotFound, "Esa alerta no existe o ya se ha purgado.")
		return
	case errors.Is(err, correlator.ErrNoEsPrograma):
		mensaje(w, http.StatusBadRequest, "Esa alerta es de un dominio. Usa «Permitir este dominio».")
		return
	case err == nil:
		err = db.Audit(usuario, "dar por normal", fmt.Sprintf("alerta %d", p.Alerta))
	}
	if err != nil {
		falla(w, err)
		return
	}
	enviaJSON(w, map[string]int{"cerradas": n})
}

func quitaExcepcion(w http.ResponseWriter, r *http.Request, usuario string) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	err := db.DeleteException(id)
	if errors.Is(err, db.ErrNotFound) {
		mensaje(w, http.StatusNotFound, "Esa excepción ya no estaba.")
		return
	}
	if err == nil {
		err = errors.Join(correlator.LoadExceptions(), db.Audit(usuario, "quitar excepcion", strconv.FormatInt(id, 10)))
	}
	if err != nil {
		falla(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

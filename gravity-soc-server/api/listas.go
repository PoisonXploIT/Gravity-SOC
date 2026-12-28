package api

import (
	"errors"
	"net/http"
	"strings"

	"gravity-soc-server/correlator"
	"gravity-soc-server/db"
	"gravity-soc-server/listas"
)

func (s *servidor) estadoListas() []listas.Estado {
	if s.o.Lists == nil {
		return []listas.Estado{}
	}
	return s.o.Lists.Estados()
}

func (s *servidor) verListas(w http.ResponseWriter, _ *http.Request, _ string) {
	d, err := db.ListDomains()
	if err != nil {
		falla(w, err)
		return
	}
	enviaJSON(w, map[string]any{"listas": s.estadoListas(), "dominios": d})
}

func (s *servidor) actualizaListas(w http.ResponseWriter, _ *http.Request, _ string) {
	if s.o.Lists != nil {
		s.o.Lists.ActualizarYa()
	}
	w.WriteHeader(http.StatusAccepted)
}

func ponDominio(w http.ResponseWriter, r *http.Request, usuario string) {
	var p struct{ Dominio, Tipo, Nota string }
	if !leeJSON(w, r, &p) {
		return
	}
	d := listas.Normalizar(p.Dominio)
	p.Nota = strings.TrimSpace(p.Nota)
	switch {
	case d == "":
		mensaje(w, http.StatusBadRequest, "Escribe un dominio completo, como ejemplo.com, sin https:// ni rutas.")
		return
	case p.Tipo != "permitido" && p.Tipo != "vigilado", len(p.Nota) > 1000:
		mensaje(w, http.StatusBadRequest, "Elige si se permite o se vigila. La nota no puede pasar de 1000 caracteres.")
		return
	}
	err := db.SetDomain(db.Domain{Name: d, Kind: p.Tipo, Note: p.Nota, User: usuario})
	if err == nil {
		err = errors.Join(correlator.LoadDomains(), db.Audit(usuario, "dominio "+p.Tipo, d))
	}
	cerradas := 0
	if err == nil && p.Tipo == "permitido" {
		cerradas, err = db.DismissAllowed(d, usuario)
	}
	if err != nil {
		falla(w, err)
		return
	}
	if p.Tipo == "vigilado" {
		go correlator.Review()
	}
	enviaJSON(w, map[string]any{"dominio": d, "cerradas": cerradas})
}

func quitaDominio(w http.ResponseWriter, r *http.Request, usuario string) {
	d := r.PathValue("dominio")
	err := db.DeleteDomain(d)
	if errors.Is(err, db.ErrNotFound) {
		mensaje(w, http.StatusNotFound, "Ese dominio ya no estaba.")
		return
	}
	if err == nil {
		err = errors.Join(correlator.LoadDomains(), db.Audit(usuario, "quitar dominio", d))
	}
	if err != nil {
		falla(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

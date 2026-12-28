// Package web lleva la interfaz dentro del programa: no carga nada de internet.
package web

import (
	"embed"
	"io/fs"
	"net/http"
)

//go:embed estatico
var ficheros embed.FS

// Handler sirve la interfaz
func Handler() http.Handler {
	raiz, err := fs.Sub(ficheros, "estatico")
	if err != nil {
		panic(err) // la carpeta va dentro del programa
	}
	h := http.FileServerFS(raiz)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		// Solo codigo propio: aunque un evento trajera HTML, no se ejecutaria
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; "+
			"img-src 'self' data:; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cache-Control", "no-cache")
		h.ServeHTTP(w, r)
	})
}

package servicio

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// compara dos versiones como 3.0.0-beta.2: -1 si a es mas antigua, 1 si es mas
// nueva y 0 si son la misma o no se sabe.
func compara(a, b string) int {
	na, pa, oka := numeros(a)
	nb, pb, okb := numeros(b)
	if !oka || !okb {
		return 0
	}
	for i := range na {
		if na[i] != nb[i] {
			return signo(na[i] - nb[i])
		}
	}
	switch { // la version final es posterior a sus betas
	case pa == pb:
		return 0
	case pa == "":
		return 1
	case pb == "":
		return -1
	}
	xa, xb := strings.Split(pa, "."), strings.Split(pb, ".")
	for i := 0; i < len(xa) && i < len(xb); i++ {
		m, errM := strconv.Atoi(xa[i])
		n, errN := strconv.Atoi(xb[i])
		if errM == nil && errN == nil && m != n {
			return signo(m - n)
		}
		if c := strings.Compare(xa[i], xb[i]); (errM != nil || errN != nil) && c != 0 {
			return c
		}
	}
	return signo(len(xa) - len(xb))
}

func signo(n int) int {
	switch {
	case n < 0:
		return -1
	case n > 0:
		return 1
	}
	return 0
}

func numeros(v string) (n [3]int, previa string, ok bool) {
	v, _, _ = strings.Cut(strings.TrimSpace(v), " ") // sin el commit
	v, previa, _ = strings.Cut(v, "-")
	partes := strings.Split(v, ".")
	if len(partes) != 3 {
		return n, "", false
	}
	for i, x := range partes {
		var err error
		if n[i], err = strconv.Atoi(x); err != nil {
			return n, "", false
		}
	}
	return n, previa, true
}

// AvisaVersion dice que version hay y cual se pone. Si es mas antigua pregunta,
// porque casi siempre es que se ha abierto el instalador que no era.
func (s Servicio) AvisaVersion(p Preguntas, conserva string) error {
	hay, err := s.Orden("version")
	if err != nil {
		hay = "desconocida"
	}
	fmt.Printf("Ya había una instalación. Se conservan %s.\n  Instalada:  %s\n  Se pone:    %s\n", conserva, hay, VersionLarga())
	switch compara(VersionLarga(), hay) {
	case 0:
		if hay == VersionLarga() {
			fmt.Println("Es la misma versión.")
		}
	case -1:
		seguir, err := p.Confirma("Vas a poner una versión MÁS ANTIGUA. ¿Seguir?", false)
		if err != nil {
			return err
		}
		if !seguir {
			return errors.New("no se ha cambiado nada")
		}
	}
	return nil
}

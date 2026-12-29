package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"sync"
	"time"

	"gravity-soc-comun/servicio"
)

// Uso: gravity-avisos          abre Gravity y se queda avisando
//
//	gravity-avisos inicio   se queda avisando, sin abrir nada (al iniciar sesion)
func main() {
	if err := trabaja(len(os.Args) > 1 && os.Args[1] == "inicio"); err != nil {
		(&ventana{titular: "No se ha podido poner en marcha", detalle: err.Error(), aviso: true, botones: []boton{{2, "Cerrar"}}}).ensena()
		os.Exit(1)
	}
}

func trabaja(callado bool) error {
	s, err := rutas()
	if err != nil {
		return err
	}
	yo, err := os.Executable()
	if err != nil {
		return err
	}
	a, err := s.lee()
	switch {
	case !s.instalado(yo):
		return instala(s, yo, a, err)
	case errors.Is(err, fs.ErrNotExist) && callado:
		return nil // se ha quitado
	case err != nil:
		if a, err = pideAjustes(); err != nil || a.Clave == "" {
			return err
		}
		if err := s.guarda(a); err != nil {
			return err
		}
	}
	if !callado {
		if err := abre(a.Servidor + "/"); err != nil {
			return err
		}
	}
	if enMarcha() != 0 {
		return nil
	}
	return avisa(s, a)
}

// pideAjustes explica como sacar la clave y la lee del portapapeles
func pideAjustes() (ajustes, error) {
	v := &ventana{titular: "Conecta los avisos con Gravity",
		detalle: "1. En Gravity, abre Sensores.\n2. En «Dar de alta», escribe un nombre, como avisos-mi-pc, y elige «Avisos en mi PC (Windows)».\n3. Pulsa Crear clave y después Copiar.\n4. Vuelve aquí.",
		botones: []boton{{10, "Ya los he copiado\nLeo los datos del portapapeles y compruebo la conexión."}, {2, "Ahora no"}}}
	for v.ensena() == 10 {
		a, err := leeAjustes(portapapeles())
		if err == nil {
			var q *consulta
			if q, err = nuevaConsulta(a); err == nil {
				_, err = q.pide(context.Background())
			}
		}
		if err == nil {
			vaciaPortapapeles()
			return a, nil
		}
		v.aviso, v.titular = true, "Todavía no: "+err.Error()+"."
	}
	return ajustes{}, nil
}

func instala(s sitios, yo string, a ajustes, err error) error {
	nuevo := err != nil
	if nuevo {
		if a, err = pideAjustes(); err != nil || a.Clave == "" {
			return err
		}
	}
	if err := errors.Join(paraElOtro(), s.guarda(a)); err != nil {
		return err
	}
	if err := s.copia(yo); err != nil {
		return err
	}
	if err := s.accesos(); err != nil {
		return err
	}
	if err := exec.Command(s.programa, "inicio").Start(); err != nil {
		return err
	}
	if !nuevo {
		dice("Avisos actualizados", "Versión "+servicio.VersionLarga()+". Ya está en marcha.")
		return nil
	}
	if (&ventana{titular: "Listo: Gravity ya puede avisarte", detalle: "Tienes «Gravity SOC» en el escritorio y un icono junto al reloj. Arrancará solo cuando inicies sesión.\n\nSi sale una alerta seria verás una ventana con sonido, y se repetirá cada 5 minutos hasta que la revises.",
		botones: []boton{{10, "Probar cómo suena"}, {2, "Cerrar"}}}).ensena() == 10 {
		prueba(a)
	}
	return nil
}

func prueba(a ajustes) {
	if (&ventana{titular: "Esto es una prueba", detalle: "Así te avisará Gravity de una alerta seria. No ha pasado nada.", aviso: true, sonar: true,
		botones: []boton{{10, "Abrir Gravity"}, {2, "Cerrar"}}}).ensena() == 10 {
		_ = abre(a.Servidor + "/")
	}
}

// avisa se queda en marcha hasta que se cierra desde su menu
func avisa(s sitios, a ajustes) error {
	q, err := nuevaConsulta(a)
	if err != nil {
		return err
	}
	var mu sync.Mutex // protege v y serias
	v, serias := nuevoVigia(), 0
	var actual *ventana // la alarma que se esta viendo
	var vistas []alerta // las que ensena
	b := &bandeja{}
	b.pista.Store("Gravity SOC: conectando")
	b.pulsa = func() { _ = abre(a.Servidor + "/") }
	ctx, fin := context.WithCancel(context.Background())
	defer fin()

	alarma := func(l []alerta) {
		titular, detalle := texto(l)
		mu.Lock()
		vistas = l
		if actual != nil {
			actual.otra.Store(&[2]string{titular, detalle})
			mu.Unlock()
			return
		}
		w := &ventana{titular: titular, detalle: detalle, aviso: true, sonar: true,
			botones: []boton{{10, "Ver en Gravity"}, {2, "Recordar en 5 minutos"}, {12, "Callar durante 1 hora\nSi aparece una alerta nueva, avisará igualmente."}},
			cierra:  func() bool { mu.Lock(); defer mu.Unlock(); return serias == 0 }}
		actual = w
		mu.Unlock()
		pulsado := w.ensena()
		mu.Lock()
		actual, v.ultimo, l = nil, time.Now(), vistas
		if pulsado == 12 {
			v.silencio = time.Now().Add(time.Hour)
		}
		mu.Unlock()
		if pulsado == 10 {
			_ = abre(enlace(a.Servidor, l))
		}
	}
	vigila := func() {
		for {
			t, cancela := context.WithTimeout(ctx, 12*time.Second)
			x, err := q.pide(t)
			cancela()
			if ctx.Err() != nil {
				return
			}
			var o orden
			pista := "Gravity SOC: sin alertas por revisar"
			mu.Lock()
			if err != nil {
				o, pista = v.falla(err, time.Now()), "Gravity SOC: el servidor no responde"
			} else {
				o, serias = v.mira(x, time.Now()), len(x.serias())
				if x.Total == 1 {
					pista = "Gravity SOC: 1 alerta sin revisar"
				} else if x.Total > 1 {
					pista = fmt.Sprintf("Gravity SOC: %d alertas sin revisar", x.Total)
				}
			}
			mu.Unlock()
			b.cuenta(pista)
			if o.Mensaje != "" {
				b.anuncia(o.Mensaje)
			}
			if len(o.Alarma) > 0 {
				go alarma(o.Alarma)
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(cadaCuanto):
			}
		}
	}

	b.menu = func() []boton {
		callar := boton{3, "Callar durante 1 hora"}
		mu.Lock()
		if time.Now().Before(v.silencio) {
			callar = boton{4, "Volver a insistir (callado hasta las " + v.silencio.Format("15:04") + ")"}
		}
		mu.Unlock()
		return []boton{{1, "Abrir Gravity"}, {2, "Probar el aviso"}, callar, {}, {5, "Quitar los avisos de este equipo"}, {6, "Salir hasta el próximo inicio de sesión"}}
	}
	b.elige = func(n int32) {
		switch n {
		case 1:
			_ = abre(a.Servidor + "/")
		case 2:
			prueba(a)
		case 3, 4:
			mu.Lock()
			v.silencio = time.Time{}
			if n == 3 {
				v.silencio = time.Now().Add(time.Hour)
			}
			mu.Unlock()
		case 5:
			if (&ventana{titular: "¿Quitar los avisos de este equipo?", detalle: "Gravity seguirá vigilando, pero aquí no te enterarás con el navegador cerrado. Se borran el acceso directo, el arranque automático y la clave guardada.",
				aviso: true, botones: []boton{{10, "Quitar los avisos"}, {2, "Dejarlo como está"}}}).ensena() != 10 {
				return
			}
			if err := s.quita(); err != nil {
				dice("No se ha podido quitar todo", err.Error())
				return
			}
			dice("Avisos quitados", "Falta un paso: en Gravity, abre Sensores y anula la clave de avisos.")
			b.cierra()
		case 6:
			b.cierra()
		}
	}
	return b.atiende(vigila)
}

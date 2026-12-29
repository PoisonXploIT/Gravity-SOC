package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// La ventana se abre de verdad y se cierra sola, como cuando se revisa la alerta
func TestVentana(t *testing.T) {
	vueltas := 0
	v := &ventana{titular: "Prueba", detalle: "Se cierra sola", aviso: true, botones: []boton{{10, "Una cosa\nCon explicación"}, {2, "Otra"}}}
	v.cierra = func() bool { vueltas++; return vueltas > 2 }
	v.otra.Store(&[2]string{"Prueba cambiada", "Con otro texto"})
	antes := time.Now()
	pulsado, err := v.conBotones()
	if err != nil || pulsado != 2 || vueltas < 3 || v.otra.Load() != nil {
		t.Errorf("boton %d, %d vueltas en %v, error %v", pulsado, vueltas, time.Since(antes), err)
	}
	if n := unsafe.Sizeof(datosIcono{}); n != 976 {
		t.Errorf("NOTIFYICONDATAW mide %d, Windows espera 976", n)
	}
	if n := unsafe.Sizeof(claseVentana{}); n != 80 {
		t.Errorf("WNDCLASSEXW mide %d, Windows espera 80", n)
	}
}

func TestGuardaAccesosYQuita(t *testing.T) {
	d := t.TempDir()
	s := sitios{programa: filepath.Join(d, "programa", "gravity-avisos.exe"), ajustes: filepath.Join(d, "ajustes", "avisos.json"),
		escritorio: filepath.Join(d, "Gravity SOC.lnk"), arranque: filepath.Join(d, "Gravity SOC avisos.lnk")}
	yo, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	a := ajustes{Servidor: "https://pi:8443", Huella: "sha256:x", Clave: "gsoc_secreta"}
	if err := s.guarda(a); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(s.ajustes); bytes.Contains(b, []byte(a.Clave)) {
		t.Error("la clave se guarda sin cifrar")
	}
	if l, err := s.lee(); err != nil || l != a {
		t.Errorf("%+v %v", l, err)
	}
	for i := 0; i < 2; i++ { // la segunda es una actualizacion
		if err := s.copia(yo); err != nil {
			t.Fatal(err)
		}
		if err := s.accesos(); err != nil {
			t.Fatal(err)
		}
	}
	for ruta, dentro := range map[string]string{s.escritorio: s.programa, s.arranque: "inicio"} {
		b, err := os.ReadFile(ruta)
		u, _ := windows.UTF16FromString(dentro)
		var w []byte
		for _, c := range u[:len(u)-1] {
			w = append(w, byte(c), byte(c>>8))
		}
		if err != nil || !bytes.Contains(b, w) {
			t.Errorf("%s no lleva a %q (%v)", filepath.Base(ruta), dentro, err)
		}
	}
	if err := s.quita(); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{s.escritorio, s.arranque, s.ajustes} {
		if _, err := os.Stat(f); err == nil {
			t.Errorf("queda %s", f)
		}
	}
	if err := s.quita(); err != nil {
		t.Errorf("quitarlo dos veces no es un error: %v", err)
	}
}

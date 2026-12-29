// lector comprueba en una maquina desechable que la cuenta sin privilegios de
// un servicio puede leer un registro de eventos protegido de Windows. Usa el de
// seguridad, que exige lo mismo que el de Sysmon. Solo para las pruebas.
package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/exec"
	"time"

	"gravity-soc-comun/servicio"
)

var yo = servicio.Servicio{Programa: "gravity-lector", Corto: "lector", Titulo: "Gravity SOC prueba de lectura", Descripcion: "Prueba"}

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "instalar":
			os.Exit(servicio.ConAdmin(func() error {
				if err := yo.Preparar(servicio.Opciones{Config: map[string]string{"GRAVITY_PRUEBA": "1"}, LeeEventos: true}); err != nil {
					return err
				}
				return yo.Arrancar()
			}))
		case "desinstalar":
			os.Exit(yo.OrdenDesinstalar(os.Args[2:]))
		}
	}
	yo.PreparaRegistro()
	if err := yo.CargarConfig(); err != nil {
		log.Fatal(err)
	}
	err := yo.Ejecutar(func(ctx context.Context) error {
		b, err := exec.CommandContext(ctx, "wevtutil.exe", "qe", "Security", "/c:1", "/f:xml").CombinedOutput()
		quien, _ := exec.CommandContext(ctx, "whoami.exe").Output()
		if err != nil {
			b = []byte(fmt.Sprintf("FALLO %v: %s", err, b))
		} else {
			b = []byte(fmt.Sprintf("LEE %d bytes", len(b)))
		}
		if err := os.WriteFile("resultado.txt", append(append(b, '\n'), quien...), 0o600); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
		case <-time.After(10 * time.Minute):
		}
		return nil
	})
	if err != nil {
		log.Fatal(err)
	}
}

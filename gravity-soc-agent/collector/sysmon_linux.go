package collector

import (
	"context"

	"gravity-soc-agent/models"
)

// StartSysmonCollector no hace nada: Sysmon solo se lee en Windows
func StartSysmonCollector(ctx context.Context, _, _ string, _ func([]models.Event) error) {
	<-ctx.Done()
}

// Check no comprueba nada: en Linux el agente solo lee el log DNS
func Check(context.Context) error { return nil }

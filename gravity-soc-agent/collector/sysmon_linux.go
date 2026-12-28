package collector

import (
	"context"

	"gravity-soc-agent/models"
)

// StartSysmonCollector no hace nada: Sysmon solo se lee en Windows
func StartSysmonCollector(ctx context.Context, _, _ string, _ func([]models.Event) error) {
	<-ctx.Done()
}

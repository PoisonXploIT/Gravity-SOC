package servicio

import "testing"

func TestCompara(t *testing.T) {
	orden := []string{"2.9.9", "3.0.0-alfa", "3.0.0-beta.1", "3.0.0-beta.2 (d895ead)", "3.0.0-beta.10", "3.0.0", "3.0.1", "3.10.0"}
	for i, a := range orden {
		for j, b := range orden {
			if c := compara(a, b); c != signo(i-j) {
				t.Errorf("compara(%q, %q) = %d", a, b, c)
			}
		}
	}
	if compara("desarrollo", "3.0.0") != 0 {
		t.Error("lo que no se sabe no se compara")
	}
}

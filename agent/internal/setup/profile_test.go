package setup

import (
	"strings"
	"testing"
)

func TestRefuseUnsafeProfile(t *testing.T) {
	o := InitOptions{GOOS: "darwin", Ingress: "https://example.invalid", Dir: t.TempDir(), StateDir: t.TempDir()}
	raw := "[[engine]]\nname='sample'\nargv=['/bin/sh']\nsandbox='seatbelt'\noutput='stdout-envelope'\n"
	for _, v := range []string{"claim=false\n" + raw, "ingress='https://other'\n" + raw, strings.Replace(raw, "seatbelt", "none", 1), strings.Replace(raw, "sample", "other", 1), raw + raw} {
		if _, _, err := WorkerProfile([]byte(v), o, []string{"sample"}); err == nil {
			t.Errorf("accepted %s", v)
		}
	}
}

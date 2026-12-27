//go:build !darwin

package agent

import "context"

func (*Agent) resourceLoop(context.Context) {}

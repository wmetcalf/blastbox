package agent

import (
	"context"
	"testing"
	"time"
)

func TestDarwinHostSnapshot(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	sample := readResources(ctx, t.TempDir())
	if sample == nil || sample.CPUCount < 1 || sample.DiskTotalBytes == 0 || sample.MemoryTotalBytes == 0 {
		t.Fatal("no host snapshot")
	}
	t.Logf("%+v", sample)
}

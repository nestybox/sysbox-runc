package configs

import (
	"encoding/json"
	"strings"
	"testing"
)

// SkipDevices is set by "runc update" and must not be persisted in the
// container's state.json, since a container can't be started with it set.
func TestSkipDevicesNotSerialized(t *testing.T) {
	c := &Cgroup{
		Name:      "test",
		Resources: &Resources{SkipDevices: true, CpusetCpus: "0-1"},
	}
	data, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "skip_devices") {
		t.Fatalf("SkipDevices must not be serialized, got %s", data)
	}

	var c2 Cgroup
	if err := json.Unmarshal(data, &c2); err != nil {
		t.Fatal(err)
	}
	if c2.SkipDevices {
		t.Fatal("SkipDevices must not be restored from json")
	}
	if c2.CpusetCpus != "0-1" {
		t.Fatalf("expected CpusetCpus 0-1, got %q", c2.CpusetCpus)
	}
}

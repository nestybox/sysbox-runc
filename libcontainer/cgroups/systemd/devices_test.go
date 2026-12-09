package systemd

import (
	"testing"

	systemdDbus "github.com/coreos/go-systemd/v22/dbus"
	"github.com/opencontainers/runc/libcontainer/configs"
	"github.com/opencontainers/runc/libcontainer/devices"
)

func testDeviceRules() []*devices.Rule {
	return []*devices.Rule{
		{Type: devices.CharDevice, Major: 1, Minor: 3, Permissions: "rwm", Allow: true}, // /dev/null
		{Type: devices.CharDevice, Major: 1, Minor: 5, Permissions: "rwm", Allow: true}, // /dev/zero
	}
}

func hasDeviceProps(props []string) bool {
	for _, p := range props {
		if p == "DevicePolicy" || p == "DeviceAllow" {
			return true
		}
	}
	return false
}

func TestGenerateDevicePropertiesSkipDevices(t *testing.T) {
	r := &configs.Resources{Devices: testDeviceRules()}

	props, err := generateDeviceProperties(r)
	if err != nil {
		t.Fatal(err)
	}
	if names := propNames(props); !hasDeviceProps(names) {
		t.Fatalf("expected DevicePolicy/DeviceAllow properties, got %v", names)
	}

	r.SkipDevices = true
	props, err = generateDeviceProperties(r)
	if err != nil {
		t.Fatal(err)
	}
	if len(props) != 0 {
		t.Fatalf("SkipDevices is set; expected no device properties, got %+v", props)
	}
}

// "runc update" sets SkipDevices; make sure no Device* unit properties are
// sent to systemd in that case, otherwise systemd re-applies the device
// rules (and re-attaches its device eBPF program) on every update.
func TestGenResourcesPropertiesSkipDevices(t *testing.T) {
	for _, skip := range []bool{false, true} {
		c := &configs.Cgroup{
			Resources: &configs.Resources{
				Devices:     testDeviceRules(),
				Memory:      1 << 30,
				CpuShares:   1024,
				PidsLimit:   100,
				SkipDevices: skip,
			},
		}

		gens := map[string]func(*configs.Cgroup) ([]string, error){
			"v1": func(c *configs.Cgroup) ([]string, error) {
				props, err := genV1ResourcesProperties(c, nil)
				return propNames(props), err
			},
			"v2": func(c *configs.Cgroup) ([]string, error) {
				props, err := genV2ResourcesProperties(c, nil)
				return propNames(props), err
			},
		}
		for name, gen := range gens {
			names, err := gen(c)
			if err != nil {
				t.Fatalf("%s (SkipDevices=%v): %v", name, skip, err)
			}
			if got := hasDeviceProps(names); got == skip {
				t.Errorf("%s (SkipDevices=%v): unexpected device properties presence (%v): %v", name, skip, got, names)
			}
			if len(names) == 0 {
				t.Errorf("%s (SkipDevices=%v): expected non-device properties, got none", name, skip)
			}
		}
	}
}

func propNames(props []systemdDbus.Property) []string {
	var names []string
	for _, p := range props {
		names = append(names, p.Name)
	}
	return names
}

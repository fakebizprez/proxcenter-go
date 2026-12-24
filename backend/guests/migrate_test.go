package guests

import (
	"reflect"
	"testing"
)

func TestDecidesAboutTheStorageOfAMigration(t *testing.T) {
	storages := map[string]object{
		"zfs": {"type": "zfspool"}, "lvm": {"type": "lvmthin"}, "nfs": {"type": "nfs"}, "san": {"type": "lvm", "shared": 1.0, "nodes": "a, b"},
	}
	config := object{"scsi0": "zfs:d0", "scsi1": "lvm:d1", "net0": "x:y", "ide2": "lvm:iso,media=cdrom"}
	both := []string{"zfs:d0", "lvm:d1"}
	for name, tt := range map[string]struct {
		m          migration
		underHA    bool
		replicated []string
		running    bool
		config     object
		want       plan
	}{
		"plain":                       {m: migration{target: "b", storage: "lvm"}, want: direct},
		"already there":               {m: migration{target: "b", storage: "zfs"}, underHA: true, config: object{"scsi0": "zfs:d0", "scsi1": "nfs:d1"}, want: direct},
		"replicated to the target":    {m: migration{target: "b", storage: "san"}, replicated: []string{"b"}, want: plan{Kind: "blocked", Reason: "replicated", Volumes: both[:1]}},
		"replicated elsewhere":        {m: migration{target: "b", storage: "san"}, replicated: []string{"c"}, want: direct},
		"replicated elsewhere, HA":    {m: migration{target: "b", storage: "san"}, underHA: true, replicated: []string{"c"}, want: plan{Kind: "blocked", Reason: "replicated", Volumes: both[:1]}},
		"HA to an unknown storage":    {m: migration{target: "b", storage: "what"}, underHA: true, want: plan{Kind: "blocked", Reason: "ha-target-not-shared", Volumes: both}},
		"HA to a storage not here":    {m: migration{guest: guest{node: "z"}, target: "b", storage: "san"}, underHA: true, want: plan{Kind: "blocked", Reason: "ha-target-not-shared", Volumes: both}},
		"HA to a shared storage":      {m: migration{guest: guest{node: "b"}, target: "a", storage: "san"}, underHA: true, running: true, want: plan{Kind: "move-first", Disks: []disk{{"scsi0", "zfs:d0", true}, {"scsi1", "lvm:d1", false}}}},
		"HA with a running container": {m: migration{guest: guest{node: "b", kind: "lxc"}, storage: "san"}, underHA: true, running: true, want: plan{Kind: "blocked", Reason: "ha-running-container", Volumes: both}},
		"HA with a running TPM state": {m: migration{guest: guest{node: "b"}, storage: "san"}, underHA: true, running: true, config: object{"tpmstate0": "lvm:t", "scsi0": "lvm:d"}, want: plan{Kind: "blocked", Reason: "ha-tpm-running", Volumes: []string{"lvm:t"}}},
	} {
		if tt.config == nil {
			tt.config = config
		}
		if got := tt.m.decide(tt.config, storages, tt.underHA, tt.replicated, tt.running); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%s: %+v, want %+v", name, got, tt.want)
		}
	}
}

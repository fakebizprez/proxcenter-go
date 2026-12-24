package hypervisors

import (
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/api"
)

// hypervVM is a machine of a Hyper-V host.
type hypervVM struct {
	id, name, state    string
	cpus, memory, size float64
	disks              []string // as Windows names them
	mounts             []string // the same on a node that has mounted the share
	generation         float64
}

// psQuote makes a text one literal of PowerShell, which also ends one at a
// curly quote.
func psQuote(s string) string {
	return "'" + pattern(`['‘-‛]`).ReplaceAllString(s, "''") + "'"
}

// sharePath sets $sharePath to the folder behind a share, null when unknown.
func sharePath(share string) string {
	if share == "" {
		return "$sharePath = $null"
	}
	return `$sharePath = $null
      try { $sharePath = (Get-SmbShare -Name ` + psQuote(share) + ` -ErrorAction Stop).Path } catch {}`
}

// Every command costs the start of PowerShell, so the machines and their disks
// come from one script. The list takes the size of a disk file, because Get-VHD
// opens each file and is slow. For one machine the exact size counts.
const (
	hypervListScript = `
      %s
      $out = @()
      foreach ($vm in Get-VM) {
        $disks = @()
        foreach ($hdd in Get-VMHardDiskDrive -VM $vm) {
          $size = 0
          try {
            $file = Get-Item -LiteralPath $hdd.Path -ErrorAction Stop
            $size = $file.Length
          } catch {}
          $disks += @{Path=$hdd.Path; SizeBytes=$size}
        }
        $out += @{
          VMId = $vm.VMId.ToString()
          Name = $vm.Name
          State = [int]$vm.State
          ProcessorCount = $vm.ProcessorCount
          MemoryMB = [math]::Round($vm.MemoryAssigned/1MB)
          MemoryStartupMB = [math]::Round($vm.MemoryStartup/1MB)
          DynamicMemoryMaxMB = [math]::Round($vm.MemoryMaximum/1MB)
          Generation = $vm.Generation
          Disks = $disks
        }
      }
      @{ SharePath = $sharePath; VMs = @($out) } | ConvertTo-Json -Compress -Depth 5
    `
	hypervVMScript = `
      %s
      $vm = Get-VM -Id %s
      if (-not $vm) { throw "VM not found: %s" }

      $disks = @()
      $hdds = Get-VMHardDiskDrive -VM $vm
      foreach ($hdd in $hdds) {
        $size = 0
        try {
          $vhd = Get-VHD -Path $hdd.Path -ErrorAction SilentlyContinue
          if ($vhd) { $size = $vhd.FileSize }
        } catch {}
        $disks += @{Path=$hdd.Path; SizeBytes=$size}
      }

      $nics = @()
      foreach ($nic in @(Get-VMNetworkAdapter -VM $vm)) {
        $nics += @{MacAddress=$nic.MacAddress}
      }

      @{
        SharePath = $sharePath
        VMId = $vm.VMId.ToString()
        Name = $vm.Name
        State = $vm.State
        ProcessorCount = $vm.ProcessorCount
        MemoryMB = [math]::Round($vm.MemoryAssigned/1MB)
        MemoryStartupMB = [math]::Round($vm.MemoryStartup/1MB)
        DynamicMemoryMaxMB = [math]::Round($vm.MemoryMaximum/1MB)
        Generation = $vm.Generation
        Disks = $disks
        Nics = $nics
      } | ConvertTo-Json -Compress -Depth 4
    `
	hypervHostScript = `@{Hostname=$env:COMPUTERNAME; Version=(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').ProductName} | ConvertTo-Json`
)

// parsePowerShell reads the JSON a script printed.
func parsePowerShell(out string) (any, error) {
	var v any
	if json.Unmarshal([]byte(strings.TrimSpace(out)), &v) != nil {
		return nil, failed("The Hyper-V host sent an answer that is not valid JSON")
	}
	return v, nil
}

// several takes an array of PowerShell, which writes one with a single item as
// that item.
func several(v any) []any {
	if !truthy(v) {
		return nil
	}
	if l, ok := v.([]any); ok {
		return l
	}
	return []any{v}
}

var hypervStates = map[int64]string{2: "Running", 3: "Off", 4: "Stopping", 6: "Saved", 9: "Paused", 10: "Starting", 11: "Reset", 32773: "Saving", 32776: "Pausing", 32777: "Resuming", 32779: "FastSaved", 32780: "FastSaving"}

// hypervState reads a state, which PowerShell gives as a number or a name.
func hypervState(v any) string {
	if s, ok := v.(string); ok {
		if !pattern(`^\s*[+-]?\d`).MatchString(s) {
			return s
		}
		return either(hypervStates[leading(s)], "Other")
	}
	return either(hypervStates[int64(num(v))], "Other")
}

func readHypervVM(v any, share string) hypervVM {
	vm := hypervVM{
		id: str(at(v, "VMId")), name: either(str(at(v, "Name")), "Unknown"), state: hypervState(at(v, "State")), cpus: num(at(v, "ProcessorCount")),
		// A machine that is off has no memory. What it starts with counts then,
		// and its maximum only without that.
		memory: num(at(v, "MemoryMB"), at(v, "MemoryStartupMB"), at(v, "DynamicMemoryMaxMB")), generation: num(at(v, "Generation"), 1.0),
		disks: []string{}, mounts: []string{},
	}
	for _, d := range several(at(v, "Disks")) {
		size, _ := at(d, "SizeBytes").(float64)
		vm.size += size
		if path := str(at(d, "Path")); path != "" {
			vm.disks = append(vm.disks, path)
			vm.mounts = append(vm.mounts, hypervMount(path, share))
		}
	}
	return vm
}

// hypervMount is where a disk is on a node with the share at /mnt/hyperv. Only
// its name is known when it is outside the share.
func hypervMount(path, share string) string {
	const root = "/mnt/hyperv/"
	clean := func(s string) string { return strings.TrimRight(strings.ReplaceAll(s, "/", `\`), `\`) }
	parts := func(s string) []string { return strings.FieldsFunc(s, func(r rune) bool { return r == '\\' }) }
	disk, folder := clean(path), clean(share)
	if folder != "" && len(disk) > len(folder) && strings.EqualFold(disk[:len(folder)], folder) && disk[len(folder)] == '\\' {
		// A ".." would lead out of the share.
		if inside := parts(disk[len(folder):]); len(inside) > 0 && !slices.Contains(inside, "..") {
			return root + strings.Join(inside, "/")
		}
	}
	all := parts(disk)
	switch {
	case len(all) == 0:
		return root + path
	case all[len(all)-1] == "..":
		return root
	}
	return root + all[len(all)-1]
}

func newWinRM(s Source) *winRM {
	// Only the address says whether to use TLS. Node also turned it off when
	// the certificate need not be checked, and sent the password in the clear.
	scheme, port := "http", 5985
	if strings.HasPrefix(s.BaseURL, "https") {
		scheme, port = "https", 5986
	}
	return &winRM{newRemote("Hyper-V host", s.Insecure), fmt.Sprintf("%s://%s:%d/wsman", scheme, host(s.BaseURL), port), basic(s)}
}

func hypervStatus(c *api.Call) error {
	s, err := view(c, "hyperv")
	if err != nil {
		return err
	}
	w := newWinRM(s)
	defer w.remote.close()
	out, err := w.run(c.Context(), hypervHostScript)
	var found any
	if err == nil {
		found, err = parsePowerShell(out)
	}
	if err != nil {
		c.Log.Warn("a Hyper-V host did not answer", "connection", s.ID, "error", err)
		if m := err.Error(); strings.Contains(m, "401") || strings.Contains(m, "Unauthorized") || strings.Contains(m, "credentials") {
			return c.JSON(http.StatusOK, object{"data": object{"status": "auth_error", "host": s.BaseURL, "warning": "Invalid credentials or Basic auth not enabled on WinRM"}})
		}
		return api.Refuse(http.StatusBadGateway, "Hyper-V host unreachable: "+err.Error())
	}
	return c.JSON(http.StatusOK, object{"data": object{
		"connected": true, "status": "online", "type": "hyperv", "name": s.Name, "host": s.BaseURL,
		"hostname": either(str(at(found, "Hostname")), "unknown"), "version": either(str(at(found, "Version")), "unknown"),
	}})
}

func hypervList(c *api.Call) error {
	s, err := view(c, "hyperv")
	if err != nil {
		return err
	}
	w := newWinRM(s)
	defer w.remote.close()
	out, err := w.run(c.Context(), strings.TrimSpace(fmt.Sprintf(hypervListScript, sharePath(s.Share))))
	if err != nil {
		return answer(http.StatusInternalServerError, err)
	}
	found, err := parsePowerShell(out)
	if err != nil {
		return answer(http.StatusInternalServerError, err)
	}
	vms := []object{}
	for _, v := range several(at(found, "VMs")) {
		vm := readHypervVM(v, str(at(found, "SharePath")))
		o := object{"vmid": vm.id, "name": vm.name, "status": status(vm.state, "Running", "Paused"), "power_state": vm.state, "diskPaths": vm.disks, "diskMountPaths": vm.mounts, "generation": vm.generation}
		some(o, "cpu", vm.cpus)
		some(o, "memory_size_MiB", vm.memory)
		some(o, "committed", vm.size)
		vms = append(vms, o)
	}
	return c.JSON(http.StatusOK, object{"data": object{"vms": vms, "connectionName": s.Name}})
}

var hypervID = regexp.MustCompile(`^[0-9a-fA-F-]{36}$`)

func hypervMachine(c *api.Call) error {
	s, err := view(c, "hyperv")
	if err != nil {
		return err
	}
	id := c.Param("vmid")
	if !hypervID.MatchString(id) {
		return api.Refuse(http.StatusInternalServerError, "Invalid VM ID format: "+id)
	}
	w := newWinRM(s)
	defer w.remote.close()
	out, err := w.run(c.Context(), strings.TrimSpace(fmt.Sprintf(hypervVMScript, sharePath(s.Share), psQuote(id), id)))
	if err != nil {
		return answer(http.StatusInternalServerError, err)
	}
	found, err := parsePowerShell(out)
	if err != nil {
		return answer(http.StatusInternalServerError, err)
	}
	vm := readHypervVM(found, str(at(found, "SharePath")))
	firmware := "bios"
	if vm.generation == 2 {
		firmware = "efi"
	}
	return c.JSON(http.StatusOK, object{"data": object{
		"vmid": either(vm.id, id), "name": vm.name, "status": status(vm.state, "Running", "Paused"), "powerState": vm.state, "numCPU": vm.cpus, "memoryMB": vm.memory, "committed": vm.size,
		"guestOS": fmt.Sprintf("Hyper-V Gen %v", vm.generation), "firmware": firmware, "diskPaths": vm.disks, "diskMountPaths": vm.mounts, "connectionId": s.ID, "connectionName": s.Name,
	}})
}

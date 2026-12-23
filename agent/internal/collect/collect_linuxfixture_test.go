package collect

// Fixture tests for the Linux collector. testdata/linux-* are trimmed copies
// of four machines' /proc and /sys: a hybrid Intel laptop, an AMD desktop
// with an amdgpu card, a Raspberry Pi whose only sensor is a thermal zone,
// and a KVM guest with no sensors at all. Each test copies its tree to a
// temporary directory, so it can change counters between samples.

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rexyrex/Rex-Boing-Remote/agent/internal/wire"
)

// copyFixture copies testdata/name into a temporary directory. Paths in
// testdata spell ":" as "%3A" (Windows cannot check out a colon); the copy
// restores it where the OS allows.
func linuxTCopyFixture(t *testing.T, name string) string {
	t.Helper()
	src := filepath.Join("testdata", name)
	dst := t.TempDir()
	err := filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, path)
		if runtime.GOOS != "windows" {
			rel = strings.ReplaceAll(rel, "%3A", ":")
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		if d.Name() == ".keep" {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
	return dst
}

func linuxTNeedColons(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("sysfs names with ':' cannot exist on Windows")
	}
}

// fixture returns a collector over a fresh copy of a fixture tree.
func linuxTFixture(t *testing.T, name string) (*linuxCollector, string) {
	t.Helper()
	root := linuxTCopyFixture(t, name)
	c := newLinuxCollector(root)
	c.statfs = func(path string) (linuxFSSize, error) {
		return linuxFSSize{total: 100 << 30, avail: 40 << 30, free: 45 << 30}, nil
	}
	return c, root
}

func linuxTPut(t *testing.T, root, rel, content string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// pause makes the next sample's window about d long, without sleeping.
func linuxTPause(c *linuxCollector, d time.Duration) {
	c.window.last = c.window.last.Add(-d)
	c.procs.lastScan = c.procs.lastScan.Add(-d)
	c.procs.lastRead = c.procs.lastRead.Add(-d)
}

func linuxTNear(t *testing.T, what string, got, want, tol float64) {
	t.Helper()
	if math.Abs(got-want) > tol {
		t.Errorf("%s = %v, want %v ± %v", what, got, want, tol)
	}
}

func linuxTF64(p *float64) float64 {
	if p == nil {
		return math.NaN()
	}
	return *p
}

// statLines builds a /proc/stat with the given total and per-core lines.
func linuxTStatLines(all [8]uint64, cores [][8]uint64) string {
	line := func(name string, v [8]uint64) string {
		return fmt.Sprintf("%s %d %d %d %d %d %d %d %d 0 0\n", name, v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7])
	}
	s := line("cpu ", all)
	for i, c := range cores {
		s += line(fmt.Sprintf("cpu%d", i), c)
	}
	return s + "intr 1 2 3\nctxt 4\nbtime 1791327353\nprocesses 5\n"
}

func TestLinuxHost(t *testing.T) {
	cases := []struct {
		fixture string
		want    wire.Host
	}{
		{"linux-intel-hybrid", wire.Host{Hostname: "carbon", ModelName: "ThinkPad X1 Carbon Gen 10", Vendor: "Lenovo",
			ChipName: "12th Gen Intel Core i7-1260P", OSName: "Fedora Linux", OSVersion: "40", Kernel: "6.9.7-200.fc40.x86_64",
			PhysicalCores: 12, LogicalCores: 16, PerformanceCores: 4, EfficiencyCores: 8, MemoryBytes: 32_000_000 * 1024,
			BootTime: 1791327353000, Virtualization: "none"}},
		{"linux-amd-desktop", wire.Host{Hostname: "ryzen", ModelName: "X670E Taichi", Vendor: "ASRock", ChipName: "AMD Ryzen 7 7700X",
			OSName: "Ubuntu", OSVersion: "24.04.1 LTS", Kernel: "6.8.0-45-generic", PhysicalCores: 8, LogicalCores: 16,
			MemoryBytes: 65_000_000 * 1024, BootTime: 1791327353000, Virtualization: "none"}},
		{"linux-rpi", wire.Host{Hostname: "pi", ModelName: "Raspberry Pi 4 Model B Rev 1.4", ChipName: "Cortex-A72",
			OSName: "Debian GNU/Linux", OSVersion: "12", Kernel: "6.6.51+rpt-rpi-v8", PhysicalCores: 4, LogicalCores: 4,
			MemoryBytes: 3_884_000 * 1024, BootTime: 1791327353000, Virtualization: "none"}},
		{"linux-vm", wire.Host{Hostname: "vps", ModelName: "Standard PC (Q35 + ICH9, 2009)", Vendor: "QEMU", ChipName: "AMD EPYC 7763",
			OSName: "Debian GNU/Linux", OSVersion: "12", Kernel: "6.1.0-25-cloud-amd64", PhysicalCores: 2, LogicalCores: 2,
			MemoryBytes: 2_000_000 * 1024, BootTime: 1791327353000, Virtualization: "kvm"}},
	}
	for _, tc := range cases {
		c, _ := linuxTFixture(t, tc.fixture)
		if got := c.Host(); got != tc.want {
			t.Errorf("%s:\n got %+v\nwant %+v", tc.fixture, got, tc.want)
		}
	}
}

func TestLinuxCapabilities(t *testing.T) {
	want := map[string]string{
		"linux-intel-hybrid": "cpu memory gpu sensors fans power battery pressure network disk processes system",
		"linux-amd-desktop":  "cpu memory gpu sensors fans power pressure network disk processes system",
		"linux-rpi":          "cpu memory sensors pressure network disk processes system",
		"linux-vm":           "cpu memory network disk processes system",
	}
	for name, w := range want {
		if name == "linux-intel-hybrid" && runtime.GOOS == "windows" {
			continue // its RAPL zones need ':' in their names
		}
		if runtime.GOOS == "windows" {
			// RAPL zones are named intel-rapl:N, which a Windows checkout
			// cannot create, so no fixture there reports power.
			w = strings.Replace(w, " power", "", 1)
		}
		c, _ := linuxTFixture(t, name)
		if got := strings.Join(c.Capabilities(), " "); got != w {
			t.Errorf("%s: capabilities %q, want %q", name, got, w)
		}
	}
}

func TestLinuxCPU(t *testing.T) {
	c, root := linuxTFixture(t, "linux-intel-hybrid")
	s := c.Sample(wire.DetailVitals)
	if !s.Resync || s.CPU == nil || s.CPU.Idle != 1 || s.CPU.Total != 0 {
		t.Fatalf("first sample should be a fresh baseline: %+v", s.CPU)
	}
	if s.CPU.Kinds != "PPPPPPPPEEEEEEEE" || len(s.CPU.PerCore) != 16 {
		t.Errorf("kinds %q, %d cores", s.CPU.Kinds, len(s.CPU.PerCore))
	}
	if linuxTF64(s.CPU.ClockMHz) != 2500 || linuxTF64(s.CPU.PerformanceClockMHz) != 3000 || linuxTF64(s.CPU.EfficiencyClockMHz) != 2000 {
		t.Errorf("clocks %v %v %v", linuxTF64(s.CPU.ClockMHz), linuxTF64(s.CPU.PerformanceClockMHz), linuxTF64(s.CPU.EfficiencyClockMHz))
	}
	if *s.CPU.Load != [3]float64{0.48, 0.95, 0.81} || *s.CPU.Threads != 1234 || *s.CPU.Processes != 6 {
		t.Errorf("load %v threads %d processes %d", *s.CPU.Load, *s.CPU.Threads, *s.CPU.Processes)
	}

	// Vitals read the clocks every linuxClockEvery and repeat them in
	// between; full samples read them every time.
	for i := 0; i < 16; i++ {
		linuxTPut(t, root, fmt.Sprintf("sys/devices/system/cpu/cpu%d/cpufreq/scaling_cur_freq", i), "4000000\n")
	}
	clock := func(s *wire.Sample) float64 { return linuxTF64(s.CPU.ClockMHz) }
	if got := clock(c.Sample(wire.DetailVitals)); got != 2500 {
		t.Errorf("vitals re-read the clocks within %v: %v", linuxClockEvery, got)
	}
	if got := clock(c.Sample(wire.DetailFull)); got != 4000 {
		t.Errorf("full sample clock %v", got)
	}
	for i := 0; i < 16; i++ {
		linuxTPut(t, root, fmt.Sprintf("sys/devices/system/cpu/cpu%d/cpufreq/scaling_cur_freq", i), "1000000\n")
	}
	if s := c.Sample(wire.DetailVitals); clock(s) != 4000 || linuxTF64(s.CPU.PerformanceClockMHz) != 4000 {
		t.Errorf("vitals clocks between reads: %v, P %v", clock(s), linuxTF64(s.CPU.PerformanceClockMHz))
	}
	c.cpu.clocksAt = c.cpu.clocksAt.Add(-linuxClockEvery)
	if got := clock(c.Sample(wire.DetailVitals)); got != 1000 {
		t.Errorf("vitals clocks after %v: %v", linuxClockEvery, got)
	}

	// Baseline: every field at 1000; then 1000 more ticks split
	// user 600, system 100, idle 200, iowait 50, irq 25, softirq 25.
	base := [8]uint64{1000, 1000, 1000, 1000, 1000, 1000, 1000, 1000}
	next := [8]uint64{1600, 1000, 1100, 1200, 1050, 1025, 1025, 1000}
	busy := [8]uint64{1100, 1000, 1000, 1000, 1000, 1000, 1000, 1000} // core 0: all user
	idle := [8]uint64{1000, 1000, 1000, 1100, 1000, 1000, 1000, 1000} // core 1: all idle
	linuxTPut(t, root, "proc/stat", linuxTStatLines(base, [][8]uint64{base, base}))
	c.Sample(wire.DetailVitals)
	linuxTPut(t, root, "proc/stat", linuxTStatLines(next, [][8]uint64{busy, idle}))
	linuxTPause(c, time.Second)
	s = c.Sample(wire.DetailVitals)
	cpu := s.CPU
	linuxTNear(t, "user", cpu.User, 0.6, 1e-9)
	linuxTNear(t, "system", cpu.System, 0.15, 1e-9)
	linuxTNear(t, "idle", cpu.Idle, 0.2, 1e-9)
	linuxTNear(t, "iowait", linuxTF64(cpu.IOWait), 0.05, 1e-9)
	linuxTNear(t, "total", cpu.Total, 0.75, 1e-9)
	if len(cpu.PerCore) != 2 || cpu.PerCore[0] != 1 || cpu.PerCore[1] != 0 {
		t.Errorf("perCore %v", cpu.PerCore)
	}
	if cpu.Kinds != "PP" {
		t.Errorf("kinds after the cpu set changed: %q", cpu.Kinds)
	}

	// A long gap is a resync: rates drop back to a fresh baseline.
	linuxTPut(t, root, "proc/stat", linuxTStatLines([8]uint64{9000, 1000, 1100, 1200, 1050, 1025, 1025, 1000}, [][8]uint64{busy, idle}))
	linuxTPause(c, MaxGap+time.Second)
	s = c.Sample(wire.DetailVitals)
	if !s.Resync || s.CPU.Total != 0 || s.CPU.Idle != 1 || s.CPU.PerCore[0] != 0 {
		t.Errorf("resync sample: resync=%v %+v", s.Resync, s.CPU)
	}
}

func TestLinuxCoreKinds(t *testing.T) {
	ids := func(n int) []int {
		out := make([]int, n)
		for i := range out {
			out[i] = i
		}
		return out
	}
	tree := func(files map[string]string) string {
		root := t.TempDir()
		for k, v := range files {
			linuxTPut(t, root, k, v)
		}
		return root
	}
	kinds := func(root string, n int) string {
		m, _ := linuxDetectKinds(root, ids(n))
		b := make([]byte, n)
		for i := range b {
			b[i] = '?'
			if k, ok := m[i]; ok {
				b[i] = k
			}
		}
		return string(b)
	}
	cpu := func(i int, file, v string) (string, string) {
		return fmt.Sprintf("sys/devices/system/cpu/cpu%d/%s", i, file), v
	}

	// Arrow Lake on a kernel without the hybrid PMUs (the NUC): max clocks
	// are misreported for the E-cores, base clocks tell the truth.
	files := map[string]string{}
	for i := 0; i < 16; i++ {
		base, max := "2500000", "6400000"
		switch {
		case i >= 14:
			base, max = "700000", "2500000"
		case i >= 6:
			base, max = "2100000", "6200000"
		}
		k, v := cpu(i, "cpufreq/base_frequency", base)
		files[k] = v
		k, v = cpu(i, "cpufreq/cpuinfo_max_freq", max)
		files[k] = v
	}
	if got := kinds(tree(files), 16); got != "PPPPPPEEEEEEEEEE" {
		t.Errorf("base_frequency kinds %q", got)
	}

	// big.LITTLE by capacity (RK3588: 4 × A55 at 414, 4 × A76 at 1024).
	files = map[string]string{}
	for i := 0; i < 8; i++ {
		v := "414"
		if i >= 4 {
			v = "1024"
		}
		k, val := cpu(i, "cpu_capacity", v)
		files[k] = val
	}
	if got := kinds(tree(files), 8); got != "EEEEPPPP" {
		t.Errorf("capacity kinds %q", got)
	}

	// Favoured cores of a homogeneous chip (Turbo Boost Max 3.0) are not
	// P-cores.
	files = map[string]string{}
	for i := 0; i < 8; i++ {
		v := "4800000"
		if i < 2 {
			v = "5100000"
		}
		k, val := cpu(i, "cpufreq/cpuinfo_max_freq", v)
		files[k] = val
	}
	if got := kinds(tree(files), 8); got != "????????" {
		t.Errorf("favoured cores kinds %q", got)
	}

	// A genuine split by maximum clock alone.
	files = map[string]string{}
	for i := 0; i < 4; i++ {
		v := "3000000"
		if i < 2 {
			v = "4400000"
		}
		k, val := cpu(i, "cpufreq/cpuinfo_max_freq", v)
		files[k] = val
	}
	if got := kinds(tree(files), 4); got != "PPEE" {
		t.Errorf("max_freq kinds %q", got)
	}
	if got := kinds(t.TempDir(), 2); got != "??" {
		t.Errorf("no topology kinds %q", got)
	}

	// Big cores binned differently (an RK3588S: 1024 and 1001 beside 414)
	// are all P; a homogeneous chip binned that way has no kinds.
	for _, tc := range []struct {
		caps []string
		want string
	}{
		{[]string{"414", "414", "414", "414", "1024", "1024", "1001", "1001"}, "EEEEPPPP"},
		{[]string{"1024", "1024", "1001", "1001"}, "????"},
		{[]string{"1024", "1024", "1024", "1024"}, "????"},
	} {
		files = map[string]string{}
		for i, v := range tc.caps {
			k, val := cpu(i, "cpu_capacity", v)
			files[k] = val
		}
		if got := kinds(tree(files), len(tc.caps)); got != tc.want {
			t.Errorf("capacities %v: kinds %q, want %q", tc.caps, got, tc.want)
		}
	}

	// A homogeneous machine sends no kinds at all.
	for _, name := range []string{"linux-amd-desktop", "linux-vm", "linux-rpi"} {
		c, _ := linuxTFixture(t, name)
		if k := c.Sample(wire.DetailFull).CPU.Kinds; k != "" {
			t.Errorf("%s sent kinds %q", name, k)
		}
	}
}

func TestLinuxMemory(t *testing.T) {
	c, root := linuxTFixture(t, "linux-intel-hybrid")
	s := c.Sample(wire.DetailVitals)
	m := s.Memory
	kb := uint64(1024)
	if m.Total != 32_000_000*kb || m.Used != 12_000_000*kb || *m.Available != 20_000_000*kb || *m.App != m.Used {
		t.Errorf("memory %+v", m)
	}
	if *m.Cached != (12_000_000+1_000_000-800_000)*kb || *m.Buffers != 500_000*kb || *m.Free != 2_000_000*kb {
		t.Errorf("cached %d buffers %d free %d", *m.Cached, *m.Buffers, *m.Free)
	}
	linuxTNear(t, "pressure", linuxTF64(m.Pressure), 0.375, 1e-9)
	if m.PressureLevel != "normal" || m.Swap.Total != 8_388_604*kb || m.Swap.Used != 388_604*kb {
		t.Errorf("level %q swap %+v", m.PressureLevel, m.Swap)
	}
	if m.Swap.InRate != nil {
		t.Errorf("swap rates on the first sample")
	}
	linuxTPut(t, root, "proc/vmstat", "pswpin 110\npswpout 220\n")
	linuxTPause(c, time.Second)
	s = c.Sample(wire.DetailVitals)
	linuxTNear(t, "swap in", linuxTF64(s.Memory.Swap.InRate), 10*4096/s.Interval, 1e-6)
	linuxTNear(t, "swap out", linuxTF64(s.Memory.Swap.OutRate), 20*4096/s.Interval, 1e-6)

	for name, level := range map[string]string{"linux-amd-desktop": "critical", "linux-vm": "warning", "linux-rpi": "normal"} {
		c, _ := linuxTFixture(t, name)
		if got := c.Sample(wire.DetailVitals).Memory.PressureLevel; got != level {
			t.Errorf("%s pressure level %q, want %q", name, got, level)
		}
	}
	psi := &linuxPSI{hasMem: true, hasMemF: true}
	for _, tc := range []struct {
		avail      float64
		some, full float64
		want       string
	}{{0.5, 0, 0, "normal"}, {0.5, 10, 0, "warning"}, {0.5, 1, 5, "critical"}, {0.04, 0, 0, "critical"}, {0.08, 0, 0, "normal"}} {
		psi.memory, psi.memFull = tc.some, tc.full
		if got := linuxPressureLevel(tc.avail, psi); got != tc.want {
			t.Errorf("PSI level(%v, some %v, full %v) = %q, want %q", tc.avail, tc.some, tc.full, got, tc.want)
		}
	}
	if linuxPressureLevel(0.08, nil) != "warning" || linuxPressureLevel(0.2, nil) != "normal" {
		t.Errorf("level without PSI")
	}
}

func TestLinuxPressure(t *testing.T) {
	c, _ := linuxTFixture(t, "linux-intel-hybrid")
	p := c.Sample(wire.DetailVitals).Pressure
	if p == nil || p.CPU != 1.25 || p.Memory != 0.5 || p.IO != 2 || linuxTF64(p.MemoryFull) != 0 || linuxTF64(p.IOFull) != 1 {
		t.Errorf("pressure %+v", p)
	}
	vm, _ := linuxTFixture(t, "linux-vm")
	if p := vm.Sample(wire.DetailVitals).Pressure; p != nil {
		t.Errorf("a kernel without PSI reported %+v", p)
	}
}

func TestLinuxIntelGPU(t *testing.T) {
	c, root := linuxTFixture(t, "linux-intel-hybrid")
	s := c.Sample(wire.DetailVitals)
	if len(s.GPUs) != 1 {
		t.Fatalf("gpus %+v", s.GPUs)
	}
	g := s.GPUs[0]
	if g.Name != "Intel Iris Xe Graphics" || g.Vendor != "intel" || g.Utilization != 0 || linuxTF64(g.ClockMHz) != 700 || linuxTF64(g.MaxClockMHz) != 1400 {
		t.Errorf("first sample %+v", g)
	}
	// 500 ms of RC6 (idle) residency in a one-second window: 50 % busy.
	linuxTPut(t, root, "sys/class/drm/card1/gt/gt0/rc6_residency_ms", "1000500\n")
	linuxTPause(c, time.Second)
	s = c.Sample(wire.DetailVitals)
	linuxTNear(t, "busy", s.GPUs[0].Utilization, 1-0.5/s.Interval, 1e-9)
	linuxTNear(t, "render", s.GPUs[0].Engines["render"], s.GPUs[0].Utilization, 1e-12)

	// Runtime-suspended: idle, and none of its counters are read.
	linuxTPut(t, root, "sys/class/drm/card1/device/power/runtime_status", "suspended\n")
	linuxTPut(t, root, "sys/class/drm/card1/gt/gt0/rc6_residency_ms", "1000500\n")
	s = c.Sample(wire.DetailVitals)
	if g := s.GPUs[0]; g.Utilization != 0 || linuxTF64(g.ClockMHz) != 0 {
		t.Errorf("suspended gpu %+v", g)
	}
}

func TestLinuxAMDGPU(t *testing.T) {
	c, root := linuxTFixture(t, "linux-amd-desktop")
	s := c.Sample(wire.DetailFull)
	if len(s.GPUs) != 1 {
		t.Fatalf("gpus %+v", s.GPUs)
	}
	g := s.GPUs[0]
	if g.Name != "AMD Radeon RX 7900 XT/7900 XTX/7900 GRE/7900M" || g.Vendor != "amd" || g.Utilization != 0.37 ||
		*g.MemoryUsed != 2_147_483_648 || *g.MemoryTotal != 25_753_026_560 || linuxTF64(g.Celsius) != 52 || linuxTF64(g.Watts) != 64 ||
		linuxTF64(g.FanRPM) != 1350 || linuxTF64(g.FanPercent) != 40 || linuxTF64(g.ClockMHz) != 1200 || linuxTF64(g.MaxClockMHz) != 2526 {
		t.Errorf("amd gpu %+v", g)
	}
	if s.Power == nil || linuxTF64(s.Power.GPUWatts) != 64 || linuxTF64(s.Thermal.GPUCelsius) != 52 {
		t.Errorf("gpu power/temperature not propagated: %+v %+v", s.Power, s.Thermal)
	}
	linuxTPut(t, root, "sys/class/drm/card0/device/power/runtime_status", "suspended\n")
	linuxTPut(t, root, "sys/class/hwmon/hwmon7/device/power/runtime_status", "suspended\n")
	s = c.Sample(wire.DetailFull)
	if g := s.GPUs[0]; g.Utilization != 0 || g.MemoryUsed != nil || g.Celsius != nil || g.Watts != nil {
		t.Errorf("a suspended GPU was read: %+v", g)
	}
	for _, sen := range s.Thermal.Sensors {
		if sen.Category == "GPU" {
			t.Errorf("suspended GPU sensor read: %+v", sen)
		}
	}
}

// A GPU asleep when the agent starts has its clock states read once it
// wakes; a power1_average that cannot be read gives way to power1_input.
func TestLinuxAMDGPUWakesAndPowerFallback(t *testing.T) {
	c, root := linuxTFixture(t, "linux-amd-desktop")
	dev := "sys/class/drm/card0/device/"
	hw := dev + "hwmon/hwmon7/"
	linuxTPut(t, root, dev+"power/runtime_status", "suspended\n")
	if g := c.Sample(wire.DetailVitals).GPUs[0]; g.MaxClockMHz != nil {
		t.Fatalf("asleep at start, yet a max clock: %v", *g.MaxClockMHz)
	}
	linuxTPut(t, root, dev+"power/runtime_status", "active\n")
	// Listed, but the firmware cannot answer it: every read fails.
	if err := os.Remove(filepath.Join(root, hw, "power1_average")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, hw, "power1_average"), 0o755); err != nil {
		t.Fatal(err)
	}
	linuxTPut(t, root, hw+"power1_input", "80000000\n")
	c.rediscoverNext()
	c.gpu.cards[0].hwPowerAlt = filepath.Join(root, hw, "power1_input") // found at discovery on a real system
	g := c.Sample(wire.DetailVitals).GPUs[0]
	if linuxTF64(g.MaxClockMHz) != 2526 {
		t.Errorf("max clock after waking: %v", g.MaxClockMHz)
	}
	if linuxTF64(g.Watts) != 80 {
		t.Errorf("watts from power1_input: %v", g.Watts)
	}
	if g = c.Sample(wire.DetailVitals).GPUs[0]; linuxTF64(g.Watts) != 80 {
		t.Errorf("power1_input not kept: %v", g.Watts)
	}
}

func linuxTSensorKeys(th *wire.Thermal) string {
	var keys []string
	for _, s := range th.Sensors {
		keys = append(keys, s.Key)
	}
	return strings.Join(keys, " ")
}

// linuxTFakeNVIDIA stands in for nvidia.Reader.
type linuxTFakeNVIDIA struct {
	gpus, asleep []wire.GPU
	err          string
	reads        int // GPUs calls, each of which may run nvidia-smi
}

func (f *linuxTFakeNVIDIA) GPUs() []wire.GPU   { f.reads++; return f.gpus }
func (f *linuxTFakeNVIDIA) Asleep() []wire.GPU { return f.asleep }
func (f *linuxTFakeNVIDIA) Err() string        { return f.err }

func TestLinuxNVIDIASuspended(t *testing.T) {
	linuxTNeedColons(t)
	c, root := linuxTFixture(t, "linux-intel-hybrid")
	nv := &linuxTFakeNVIDIA{gpus: []wire.GPU{{Name: "NVIDIA GeForce RTX 4090 Laptop GPU", Vendor: "nvidia", Utilization: 0.5, Celsius: wire.F(60)}}}
	c.nvidia = nv
	dev := "sys/bus/pci/devices/0000:01:00.0/"
	linuxTPut(t, root, dev+"vendor", "0x10de\n")
	linuxTPut(t, root, dev+"class", "0x030000\n")
	linuxTPut(t, root, dev+"device", "0x2684\n")
	linuxTPut(t, root, dev+"power/runtime_status", "suspended\n")
	linuxTPut(t, root, "sys/bus/pci/devices/0000:01:00.1/vendor", "0x10de\n") // its HDMI audio function
	linuxTPut(t, root, "sys/bus/pci/devices/0000:01:00.1/class", "0x040300\n")

	nvidiaOf := func(s *wire.Sample) []wire.GPU {
		var out []wire.GPU
		for _, g := range s.GPUs {
			if g.Vendor == "nvidia" {
				out = append(out, g)
			}
		}
		return out
	}
	// Asleep since the agent started: named from pci.ids, idle, and
	// nvidia-smi is never run.
	g := nvidiaOf(c.Sample(wire.DetailVitals))
	if len(g) != 1 || g[0].Name != "NVIDIA GeForce RTX 4090" || g[0].Utilization != 0 || g[0].Celsius != nil || nv.reads != 0 {
		t.Fatalf("suspended dGPU %+v after %d nvidia-smi reads", g, nv.reads)
	}
	nv.asleep = []wire.GPU{{Name: "NVIDIA GeForce RTX 4090 Laptop GPU", Vendor: "nvidia"}}
	if g := nvidiaOf(c.Sample(wire.DetailVitals)); len(g) != 1 || g[0].Name != "NVIDIA GeForce RTX 4090 Laptop GPU" || nv.reads != 0 {
		t.Errorf("suspended dGPU seen before %+v", g)
	}
	linuxTPut(t, root, dev+"power/runtime_status", "active\n")
	if g := nvidiaOf(c.Sample(wire.DetailVitals)); len(g) != 1 || g[0].Utilization != 0.5 || nv.reads != 1 {
		t.Errorf("awake dGPU %+v after %d reads", g, nv.reads)
	}
	// Without runtime PM in sysfs the GPU is always read.
	os.Remove(filepath.Join(root, dev+"power/runtime_status"))
	c.rediscoverNext()
	if c.Sample(wire.DetailVitals); nv.reads != 2 {
		t.Errorf("nvidia-smi skipped without a runtime_status")
	}
}

func TestLinuxThermalIntel(t *testing.T) {
	c, root := linuxTFixture(t, "linux-intel-hybrid")
	th := c.Sample(wire.DetailFull).Thermal
	if got := linuxTSensorKeys(th); got != "pkg c0 c4 c8 c9 nvme0 nvme0s1 acpi1 thinkpad wifi" {
		t.Errorf("sensor keys %q", got)
	}
	pkg := th.Sensors[0]
	if pkg.Label != "CPU package" || pkg.Category != "CPU" || pkg.Celsius != 61 || linuxTF64(pkg.Critical) != 100 {
		t.Errorf("package sensor %+v", pkg)
	}
	for _, s := range th.Sensors {
		if s.Key == "nvme0s1" && s.High != nil {
			t.Errorf("an absurd NVMe limit (65261 °C) was kept: %v", *s.High)
		}
		if s.Key == "nvme0" && (s.Label != "NVMe Composite" || linuxTF64(s.High) != 82.85) {
			t.Errorf("nvme composite %+v", s)
		}
	}
	if linuxTF64(th.CPUCelsius) != 61 || linuxTF64(th.StorageCelsius) != 38.9 || linuxTF64(th.PeakCelsius) != 63 || th.State != "nominal" {
		t.Errorf("headlines cpu %v storage %v peak %v state %q", linuxTF64(th.CPUCelsius), linuxTF64(th.StorageCelsius), linuxTF64(th.PeakCelsius), th.State)
	}
	if len(th.Fans) != 1 || th.Fans[0].Label != "Fan 1" || th.Fans[0].RPM != 2900 || linuxTF64(th.Fans[0].MaxRPM) != 2900 || linuxTF64(th.Fans[0].MinRPM) != 0 {
		t.Errorf("fans %+v", th.Fans)
	}

	// Vitals carry only the headline values.
	v := c.Sample(wire.DetailVitals).Thermal
	if v.Sensors != nil || v.Fans != nil || linuxTF64(v.CPUCelsius) != 61 || linuxTF64(v.PeakCelsius) != 61 {
		t.Errorf("vitals thermal %+v", v)
	}

	for temp, state := range map[string]string{"92000": "serious", "98000": "critical", "89000": "nominal"} {
		linuxTPut(t, root, "sys/class/hwmon/hwmon3/temp1_input", temp+"\n")
		if got := c.Sample(wire.DetailVitals).Thermal.State; got != state {
			t.Errorf("state at %s m°C = %q, want %q", temp, got, state)
		}
	}
}

func TestLinuxThermalAMD(t *testing.T) {
	c, _ := linuxTFixture(t, "linux-amd-desktop")
	th := c.Sample(wire.DetailFull).Thermal
	if got := linuxTSensorKeys(th); got != "tctl ccd1 gpu gpuj gpumem dimm0 dimm1 nvme0 nvme1 nvme1s1 sda systin cputin" {
		t.Errorf("sensor keys %q", got)
	}
	labels := map[string]string{}
	for _, s := range th.Sensors {
		labels[s.Key] = s.Label + "/" + s.Category
	}
	for k, want := range map[string]string{"tctl": "CPU Tctl/CPU", "ccd1": "CPU CCD 1/CPU", "gpuj": "GPU junction/GPU",
		"dimm1": "Memory DIMM 1/Memory", "nvme1": "NVMe 1 Composite/Storage", "sda": "Drive sda/Storage", "systin": "SYSTIN/Other"} {
		if labels[k] != want {
			t.Errorf("%s = %q, want %q", k, labels[k], want)
		}
	}
	if linuxTF64(th.CPUCelsius) != 71.3 || linuxTF64(th.GPUCelsius) != 52 || linuxTF64(th.StorageCelsius) != 51.9 || linuxTF64(th.PeakCelsius) != 71.3 {
		t.Errorf("headlines %+v", th)
	}
	var fans []string
	for _, f := range th.Fans {
		fans = append(fans, fmt.Sprintf("%s %.0f %.0f-%.0f", f.Label, f.RPM, linuxTF64(f.MinRPM), linuxTF64(f.MaxRPM)))
	}
	if got := strings.Join(fans, ", "); got != "Fan 1 1100 0-1100, Rear Fan 650 300-2000, GPU fan 1350 0-3300" {
		t.Errorf("fans %q (the unconnected fan2 must be left out)", got)
	}
}

func TestLinuxThermalZoneFallback(t *testing.T) {
	c, _ := linuxTFixture(t, "linux-rpi")
	th := c.Sample(wire.DetailFull).Thermal
	if th == nil || len(th.Sensors) != 1 {
		t.Fatalf("thermal %+v", th)
	}
	s := th.Sensors[0]
	if s.Key != "cpu" || s.Label != "CPU" || s.Category != "CPU" || s.Celsius != 51.1 || linuxTF64(s.Critical) != 110 {
		t.Errorf("zone sensor %+v", s)
	}
	if linuxTF64(th.CPUCelsius) != 51.1 || th.State != "nominal" || !c.thermal.zones {
		t.Errorf("headline %v state %q", linuxTF64(th.CPUCelsius), th.State)
	}
	// The hybrid laptop has coretemp, so its x86_pkg_temp zone stays out.
	c2, _ := linuxTFixture(t, "linux-intel-hybrid")
	c2.Sample(wire.DetailFull)
	if c2.thermal.zones {
		t.Errorf("thermal zones used although hwmon has a CPU sensor")
	}
	vm, _ := linuxTFixture(t, "linux-vm")
	if th := vm.Sample(wire.DetailFull).Thermal; th != nil {
		t.Errorf("a VM reported thermal %+v", th)
	}
}

func TestLinuxStorageSensorCadence(t *testing.T) {
	c, root := linuxTFixture(t, "linux-intel-hybrid")
	if got := linuxTF64(c.Sample(wire.DetailVitals).Thermal.StorageCelsius); got != 38.9 {
		t.Fatalf("storage %v", got)
	}
	linuxTPut(t, root, "sys/class/hwmon/hwmon2/temp1_input", "50000\n")
	if got := linuxTF64(c.Sample(wire.DetailVitals).Thermal.StorageCelsius); got != 38.9 {
		t.Errorf("NVMe read again within %v: %v", linuxSlowEvery, got)
	}
	for _, s := range c.thermal.sensors {
		s.readAt = s.readAt.Add(-linuxSlowEvery)
	}
	if got := linuxTF64(c.Sample(wire.DetailVitals).Thermal.StorageCelsius); got != 50 {
		t.Errorf("NVMe not refreshed after %v: %v", linuxSlowEvery, got)
	}
}

// linuxTSensor returns the discovered sensor with the given key.
func linuxTSensor(t *testing.T, c *linuxCollector, key string) *linuxTempSensor {
	t.Helper()
	for _, s := range c.thermal.sensors {
		if s.key == key {
			return s
		}
	}
	t.Fatalf("no sensor %q", key)
	return nil
}

func linuxTHasSensor(th *wire.Thermal, key string) bool {
	for _, s := range th.Sensors {
		if s.Key == key {
			return true
		}
	}
	return false
}

func TestLinuxSlowReads(t *testing.T) {
	slow, fast := 2*linuxSlowRead, linuxSlowRead/2
	cases := []struct {
		reads []time.Duration
		every time.Duration // cadence after them
	}{
		{[]time.Duration{slow}, 0},
		{[]time.Duration{slow, slow}, 0},
		{[]time.Duration{slow, slow, slow}, linuxSlowEvery},
		{[]time.Duration{slow, slow, slow, slow, slow}, linuxSlowEvery},
		{[]time.Duration{slow, slow, fast, slow, slow}, 0},
		{[]time.Duration{slow, slow, slow, fast}, 0}, // re-tested while demoted, and fast again
		{[]time.Duration{slow, slow, slow, fast, slow}, 0},
	}
	for i, tc := range cases {
		s := &linuxTempSensor{}
		for _, d := range tc.reads {
			s.slowReads = linuxNextSlowReads(s.slowReads, d)
		}
		if got := s.cadence(); got != tc.every {
			t.Errorf("case %d: cadence %v after %v, want %v", i, got, tc.reads, tc.every)
		}
	}
	// A drive's own slower pace is kept.
	if s := (&linuxTempSensor{every: linuxSATAEvery, slowReads: linuxSlowAfter}); s.cadence() != linuxSATAEvery {
		t.Errorf("demoted drivetemp cadence %v", s.cadence())
	}
}

func TestLinuxSlowSensorDemotion(t *testing.T) {
	c, root := linuxTFixture(t, "linux-intel-hybrid")
	pkg := filepath.Join(root, "sys/class/hwmon/hwmon3/temp1_input")
	var mu sync.Mutex
	slow := true
	c.readTemp = func(path string) (int64, bool) {
		mu.Lock()
		s := slow && path == pkg
		mu.Unlock()
		if s {
			time.Sleep(2 * linuxSlowRead)
		}
		return linuxReadInt(path)
	}
	setPkg := func(milli string) { linuxTPut(t, root, "sys/class/hwmon/hwmon3/temp1_input", milli+"\n") }
	cpu := func() float64 { return linuxTF64(c.Sample(wire.DetailVitals).Thermal.CPUCelsius) }

	// One slow read under load does not demote the CPU package.
	cpu()
	setPkg("70000")
	if got := cpu(); got != 70 {
		t.Fatalf("package after one slow read = %v, want it read every sample", got)
	}
	cpu() // the third slow read in a row
	setPkg("75000")
	if got := cpu(); got != 70 {
		t.Errorf("package after three slow reads = %v, want the last value repeated", got)
	}
	// Re-tested on the slow cadence; a fast read restores it.
	mu.Lock()
	slow = false
	mu.Unlock()
	linuxTSensor(t, c, "pkg").readAt = time.Now().Add(-linuxSlowEvery)
	if got := cpu(); got != 75 {
		t.Errorf("demoted package not re-read after %v: %v", linuxSlowEvery, got)
	}
	setPkg("80000")
	if got := cpu(); got != 80 {
		t.Errorf("package not restored after a fast read: %v", got)
	}
	// Rediscovery keeps nothing of the old demotion.
	c.rediscoverNext()
	setPkg("81000")
	if got := cpu(); got != 81 || linuxTSensor(t, c, "pkg").cadence() != 0 {
		t.Errorf("after rediscovery: %v, cadence %v", got, linuxTSensor(t, c, "pkg").cadence())
	}
}

func TestLinuxHungDriveSensor(t *testing.T) {
	c, root := linuxTFixture(t, "linux-intel-hybrid")
	nvme := filepath.Join(root, "sys/class/hwmon/hwmon2") + string(filepath.Separator)
	var mu sync.Mutex
	block := false
	reads := map[string]int{}
	release := make(chan struct{})
	c.readTemp = func(path string) (int64, bool) {
		mu.Lock()
		hang := block && strings.HasPrefix(path, nvme)
		if hang {
			reads[path]++
		}
		mu.Unlock()
		if hang {
			<-release // a dying drive
		}
		return linuxReadInt(path)
	}
	if got := linuxTF64(c.Sample(wire.DetailFull).Thermal.StorageCelsius); got != 38.9 {
		t.Fatalf("storage %v", got)
	}
	mu.Lock()
	block = true
	mu.Unlock()
	due := func() {
		for _, s := range c.thermal.sensors {
			s.readAt = s.readAt.Add(-linuxSlowEvery)
		}
	}
	due()
	start := time.Now()
	th := c.Sample(wire.DetailFull).Thermal
	if d := time.Since(start); d > time.Second {
		t.Fatalf("a hung drive held the sample for %v", d)
	}
	if linuxTF64(th.StorageCelsius) != 38.9 || linuxTF64(th.CPUCelsius) != 61 {
		t.Errorf("while the drive hangs: storage %v cpu %v, want the last value and a live CPU", linuxTF64(th.StorageCelsius), linuxTF64(th.CPUCelsius))
	}
	due()
	c.Sample(wire.DetailFull)
	mu.Lock()
	if len(reads) != 2 || reads[nvme+"temp1_input"] != 1 || reads[nvme+"temp2_input"] != 1 {
		t.Errorf("reads of a hung drive %v, want one per sensor", reads)
	}
	mu.Unlock()

	// Unanswered for a minute: the value is no longer shown.
	for _, s := range c.thermal.sensors {
		if s.async != nil {
			s.async.mu.Lock()
			s.async.since = s.async.since.Add(-linuxSensorHung)
			s.async.mu.Unlock()
		}
	}
	if th := c.Sample(wire.DetailFull).Thermal; th.StorageCelsius != nil || linuxTHasSensor(th, "nvme0") {
		t.Errorf("a drive hung for %v still reports %v", linuxSensorHung, linuxTF64(th.StorageCelsius))
	}
	linuxTPut(t, root, "sys/class/hwmon/hwmon2/temp1_input", "41000\n")
	close(release)
	deadline := time.Now().Add(2 * time.Second)
	for linuxTF64(c.Sample(wire.DetailFull).Thermal.StorageCelsius) != 41 {
		if time.Now().After(deadline) {
			t.Fatal("the drive's temperature never came back")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestLinuxDriveTempFullOnly(t *testing.T) {
	c, root := linuxTFixture(t, "linux-amd-desktop")
	sata := filepath.Join(root, "sys/class/hwmon/hwmon6/temp1_input")
	linuxTPut(t, root, "sys/class/hwmon/hwmon6/temp1_input", "60000\n")
	var mu sync.Mutex
	reads := 0
	c.readTemp = func(path string) (int64, bool) {
		if path == sata {
			mu.Lock()
			reads++
			mu.Unlock()
		}
		return linuxReadInt(path)
	}
	count := func() int {
		mu.Lock()
		defer mu.Unlock()
		return reads
	}
	// Vitals (the menu bar, background history) never touch the SATA
	// drive, so it can spin down.
	for i := 0; i < 2; i++ {
		if th := c.Sample(wire.DetailVitals).Thermal; linuxTF64(th.StorageCelsius) != 51.9 || count() != 0 {
			t.Fatalf("vitals storage %v after %d drivetemp reads", linuxTF64(th.StorageCelsius), count())
		}
	}
	th := c.Sample(wire.DetailFull).Thermal
	if linuxTF64(th.StorageCelsius) != 60 || !linuxTHasSensor(th, "sda") || count() != 1 {
		t.Errorf("full storage %v, %d reads", linuxTF64(th.StorageCelsius), count())
	}
	// Back to vitals: the dashboard's reading is not carried along.
	if th := c.Sample(wire.DetailVitals).Thermal; linuxTF64(th.StorageCelsius) != 51.9 || count() != 1 {
		t.Errorf("vitals after full: storage %v, %d reads", linuxTF64(th.StorageCelsius), count())
	}
}

func TestLinuxThermalZoneChips(t *testing.T) {
	// An RK3588 on a mainline kernel: every thermal zone has an hwmon
	// device named after it.
	root := t.TempDir()
	chips := []struct{ name, milli string }{
		{"soc_thermal", "45000"}, {"bigcore0_thermal", "47100"}, {"bigcore2_thermal", "48200"},
		{"littlecore_thermal", "46000"}, {"center_thermal", "44000"}, {"gpu_thermal", "43500"}, {"npu_thermal", "49900"},
	}
	for i, ch := range chips {
		dir := fmt.Sprintf("sys/class/hwmon/hwmon%d/", i)
		linuxTPut(t, root, dir+"name", ch.name+"\n")
		linuxTPut(t, root, dir+"temp1_input", ch.milli+"\n")
	}
	c := newLinuxCollector(root)
	th := c.Sample(wire.DetailFull).Thermal
	labels := map[string]string{}
	for _, s := range th.Sensors {
		labels[s.Key] = s.Label + "/" + s.Category
	}
	for k, want := range map[string]string{"bigcore0": "CPU bigcore0/CPU", "bigcore2": "CPU bigcore2/CPU", "littleco": "CPU littlecore/CPU",
		"gpu": "GPU/GPU", "soc": "SoC/SoC", "centerth": "center_thermal 1/Other", "nputherm": "npu_thermal 1/Other"} {
		if labels[k] != want {
			t.Errorf("%s = %q, want %q (all: %v)", k, labels[k], want, labels)
		}
	}
	if linuxTF64(th.CPUCelsius) != 48.2 || linuxTF64(th.GPUCelsius) != 43.5 || linuxTF64(th.SoCCelsius) != 45 || linuxTF64(th.PeakCelsius) != 48.2 {
		t.Errorf("headlines cpu %v gpu %v soc %v peak %v", linuxTF64(th.CPUCelsius), linuxTF64(th.GPUCelsius), linuxTF64(th.SoCCelsius), linuxTF64(th.PeakCelsius))
	}
	if v := c.Sample(wire.DetailVitals).Thermal; linuxTF64(v.CPUCelsius) != 48.2 || linuxTF64(v.GPUCelsius) != 43.5 {
		t.Errorf("vitals headlines %+v", v)
	}
}

func TestLinuxRAPL(t *testing.T) {
	linuxTNeedColons(t)
	c, root := linuxTFixture(t, "linux-intel-hybrid")
	if p := c.Sample(wire.DetailVitals).Power; p.PackageWatts != nil || p.CPUWatts != nil {
		t.Errorf("watts on the first sample: %+v", p)
	}
	linuxTPut(t, root, "sys/class/powercap/intel-rapl:0/energy_uj", "55000000\n")
	linuxTPut(t, root, "sys/class/powercap/intel-rapl:0:0/energy_uj", "52000000\n")
	linuxTPut(t, root, "sys/class/powercap/intel-rapl:1/energy_uj", "99000000\n") // psys: not counted
	linuxTPause(c, time.Second)
	s := c.Sample(wire.DetailVitals)
	linuxTNear(t, "package", linuxTF64(s.Power.PackageWatts), 5/s.Interval, 0.006)
	linuxTNear(t, "core", linuxTF64(s.Power.CPUWatts), 2/s.Interval, 0.006)
	if linuxTF64(s.Power.SystemWatts) != 7.25 {
		t.Errorf("battery system watts %v", linuxTF64(s.Power.SystemWatts))
	}
	if n := c.Notices(); len(n) != 0 {
		t.Errorf("notices with readable RAPL: %+v", n)
	}

	// The AMD box's counter wraps at max_energy_range_uj.
	a, aroot := linuxTFixture(t, "linux-amd-desktop")
	a.Sample(wire.DetailVitals)
	linuxTPut(t, aroot, "sys/class/powercap/intel-rapl:0/energy_uj", "4000000\n")
	linuxTPause(a, time.Second)
	s = a.Sample(wire.DetailVitals)
	linuxTNear(t, "wrapped package", linuxTF64(s.Power.PackageWatts), 4.00085/s.Interval, 0.006)
}

// A two-socket server reports package power only when both packages gave
// a reading: one that failed would halve it for a sample.
func TestLinuxRAPLTwoPackages(t *testing.T) {
	linuxTNeedColons(t)
	c, root := linuxTFixture(t, "linux-intel-hybrid")
	pkg1 := "sys/class/powercap/intel-rapl:2/"
	linuxTPut(t, root, pkg1+"name", "package-1\n")
	linuxTPut(t, root, pkg1+"energy_uj", "1000000\n")
	linuxTPut(t, root, pkg1+"max_energy_range_uj", "262143328850\n")
	c.Sample(wire.DetailVitals)
	linuxTPut(t, root, "sys/class/powercap/intel-rapl:0/energy_uj", "55000000\n")
	linuxTPut(t, root, pkg1+"energy_uj", "6000000\n")
	linuxTPause(c, time.Second)
	s := c.Sample(wire.DetailVitals)
	linuxTNear(t, "two packages", linuxTF64(s.Power.PackageWatts), 10/s.Interval, 0.012)
	if err := os.Remove(filepath.Join(root, pkg1, "energy_uj")); err != nil {
		t.Fatal(err)
	}
	linuxTPut(t, root, "sys/class/powercap/intel-rapl:0/energy_uj", "60000000\n")
	linuxTPause(c, time.Second)
	if s = c.Sample(wire.DetailVitals); s.Power != nil && s.Power.PackageWatts != nil {
		t.Errorf("one package of two reported: %v", *s.Power.PackageWatts)
	}
}

func TestLinuxRAPLDenied(t *testing.T) {
	linuxTNeedColons(t)
	if os.Geteuid() == 0 {
		t.Skip("root reads everything")
	}
	c, root := linuxTFixture(t, "linux-intel-hybrid")
	for _, z := range []string{"intel-rapl:0", "intel-rapl:0:0", "intel-rapl:0:1", "intel-rapl:1"} {
		if err := os.Chmod(filepath.Join(root, "sys/class/powercap", z, "energy_uj"), 0); err != nil {
			t.Fatal(err)
		}
	}
	s := c.Sample(wire.DetailVitals)
	if s.Power == nil || s.Power.PackageWatts != nil || s.Power.CPUWatts != nil {
		t.Errorf("power with denied RAPL: %+v", s.Power)
	}
	n := c.Notices()
	if len(n) != 1 || n[0].Code != "rapl-denied" || n[0].Type != "notice" {
		t.Errorf("notices %+v", n)
	}
	var power *Check
	for _, ch := range c.Doctor() {
		if ch.Name == "Power" {
			ch := ch
			power = &ch
		}
	}
	if power == nil || power.OK || !strings.Contains(power.Fix, linuxRAPLRule) || !strings.Contains(power.Fix, linuxRAPLRuleFile) ||
		!strings.Contains(power.Fix, linuxRAPLChmod) {
		t.Errorf("doctor power check %+v", power)
	}
}

func TestLinuxBattery(t *testing.T) {
	c, root := linuxTFixture(t, "linux-intel-hybrid")
	b := c.Sample(wire.DetailFull).Battery
	if b == nil || !b.Present || b.Percentage != 0.81 || b.Charging || b.PluggedIn || linuxTF64(b.SystemWatts) != 7.25 ||
		*b.TimeRemainingMinutes != 380 || *b.CycleCount != 112 || *b.DesignCapacity != 3682 || *b.MaxCapacity != 3669 ||
		linuxTF64(b.Voltage) != 16.8 || b.ChargingWatts != nil {
		t.Errorf("battery %+v", b)
	}
	linuxTPut(t, root, "sys/class/power_supply/BAT0/status", "Charging\n")
	linuxTPut(t, root, "sys/class/power_supply/AC/online", "1\n")
	b = c.Sample(wire.DetailVitals).Battery
	if !b.Charging || !b.PluggedIn || linuxTF64(b.ChargingWatts) != 7.25 || b.SystemWatts != nil {
		t.Errorf("charging battery %+v", b)
	}
	for _, name := range []string{"linux-amd-desktop", "linux-vm"} {
		c, _ := linuxTFixture(t, name)
		if b := c.Sample(wire.DetailFull).Battery; b != nil {
			t.Errorf("%s has no battery, got %+v", name, b)
		}
	}
}

// Two batteries (ThinkPads drain one, then the other): the time left is
// both batteries' energy over the combined draw, not the first one's.
func TestLinuxBatteryTwo(t *testing.T) {
	c, root := linuxTFixture(t, "linux-intel-hybrid")
	bat1 := "sys/class/power_supply/BAT1/"
	for f, v := range map[string]string{"type": "Battery", "status": "Unknown", "energy_now": "20000000",
		"energy_full": "23000000", "power_now": "0", "capacity": "87"} {
		linuxTPut(t, root, bat1+f, v+"\n")
	}
	b := c.Sample(wire.DetailFull).Battery
	if b.TimeRemainingMinutes == nil || *b.TimeRemainingMinutes != 546 /* 66 Wh at 7.25 W */ {
		t.Errorf("two batteries: %v minutes", b.TimeRemainingMinutes)
	}
	linuxTNear(t, "combined percentage", b.Percentage, 66.0/79.8, 1e-9)
}

// A battery that counts charge (µAh) rather than energy, as many do
// through ACPI: the time left is charge over current.
func TestLinuxBatteryCharge(t *testing.T) {
	c, root := linuxTFixture(t, "linux-intel-hybrid")
	bat := "sys/class/power_supply/BAT0/"
	for _, f := range []string{"energy_now", "energy_full", "energy_full_design", "power_now"} {
		if err := os.Remove(filepath.Join(root, bat, f)); err != nil {
			t.Fatal(err)
		}
	}
	for f, v := range map[string]string{"charge_now": "3000000", "charge_full": "3500000",
		"charge_full_design": "3600000", "current_now": "1234500"} {
		linuxTPut(t, root, bat+f, v+"\n")
	}
	b := c.Sample(wire.DetailFull).Battery
	if b.TimeRemainingMinutes == nil || *b.TimeRemainingMinutes != 145 /* 3 Ah at 1.2345 A */ {
		t.Errorf("charge battery: %v minutes", b.TimeRemainingMinutes)
	}
	if linuxTF64(b.Amperage) != -1.235 || *b.MaxCapacity != 3500 {
		t.Errorf("charge battery %+v (amperage %v)", b, linuxTF64(b.Amperage))
	}
	linuxTPut(t, root, bat+"status", "Charging\n")
	b = c.Sample(wire.DetailFull).Battery
	if b.TimeRemainingMinutes == nil || *b.TimeRemainingMinutes != 24 /* 0.5 Ah to go */ {
		t.Errorf("charging: %v minutes", b.TimeRemainingMinutes)
	}
}

func linuxTNetdevFile(rows ...string) string {
	s := "Inter-|   Receive |  Transmit\n face |bytes packets|bytes packets\n"
	for _, r := range rows {
		f := strings.Fields(r)
		s += fmt.Sprintf("%s: %s 1 0 0 0 0 0 0 %s 1 0 0 0 0 0 0\n", f[0], f[1], f[2])
	}
	return s
}

func TestLinuxNetwork(t *testing.T) {
	c, root := linuxTFixture(t, "linux-intel-hybrid")
	n := c.Sample(wire.DetailFull).Network
	if n.RX != 0 || n.TX != 0 || n.PrimaryInterface != "wlp0s20f3" || len(n.Interfaces) != 2 {
		t.Fatalf("first sample %+v", n)
	}
	if i := n.Interfaces[0]; i.Name != "wlp0s20f3" || !i.Up || i.SpeedMbps != nil {
		t.Errorf("wifi %+v", i)
	}
	if i := n.Interfaces[1]; i.Name != "tailscale0" || !i.Up {
		t.Errorf("tunnel %+v", i)
	}
	linuxTPut(t, root, "proc/net/dev", linuxTNetdevFile("lo 9000 9000", "wlp0s20f3 1001000 200500", "docker0 100300 300", "tailscale0 7100 8000"))
	linuxTPause(c, time.Second)
	s := c.Sample(wire.DetailFull)
	n = s.Network
	linuxTNear(t, "rx", n.RX, 1000/s.Interval, 1e-6)
	linuxTNear(t, "tx", n.TX, 500/s.Interval, 1e-6)
	if n.RXTotal != 1000 || n.TXTotal != 500 {
		t.Errorf("totals %d %d", n.RXTotal, n.TXTotal)
	}
	linuxTNear(t, "tunnel rx", n.Interfaces[1].RX, 100/s.Interval, 1e-6)

	// An interface that disappears is forgotten.
	linuxTPut(t, root, "proc/net/dev", linuxTNetdevFile("wlp0s20f3 1001000 200500"))
	c.Sample(wire.DetailVitals)
	if _, ok := c.net.ifaces["docker0"]; ok {
		t.Errorf("vanished interface kept")
	}

	a, aroot := linuxTFixture(t, "linux-amd-desktop")
	n = a.Sample(wire.DetailFull).Network
	if n.PrimaryInterface != "wg0" || len(n.Interfaces) != 2 || n.Interfaces[0].Name != "wg0" || linuxTF64(n.Interfaces[1].SpeedMbps) != 2500 {
		t.Errorf("amd interfaces %+v", n)
	}
	// Only the physical NIC counts: not its VLAN, the bridge, the veth or the tunnel.
	linuxTPut(t, aroot, "proc/net/dev", linuxTNetdevFile("enp14s0 5000100 6000000", "br-1a2b3c 9100 100", "veth1234 9050 50", "enp14s0.100 9777 777", "wg0 9000 2000"))
	linuxTPause(a, time.Second)
	s = a.Sample(wire.DetailVitals)
	linuxTNear(t, "amd rx", s.Network.RX, 100/s.Interval, 1e-6)
	if s.Network.Interfaces != nil || s.Network.PrimaryInterface != "" {
		t.Errorf("vitals carry the interface list: %+v", s.Network)
	}
}

// linuxTNetTree replaces a fixture's /sys/class/net. Each interface lists
// the entries of its sysfs directory: "device" and the like become
// directories, "master=br0" a symlink to that interface.
func linuxTNetTree(t *testing.T, root string, ifaces map[string][]string) {
	t.Helper()
	net := filepath.Join(root, "sys/class/net")
	if err := os.RemoveAll(net); err != nil {
		t.Fatal(err)
	}
	for name, entries := range ifaces {
		linuxTPut(t, root, "sys/class/net/"+name+"/operstate", "up\n")
		for _, e := range entries {
			if target, ok := strings.CutPrefix(e, "master="); ok {
				if err := os.Symlink(filepath.Join("..", target), filepath.Join(net, name, "master")); err != nil {
					t.Skipf("no symlinks here: %v", err)
				}
				continue
			}
			if err := os.MkdirAll(filepath.Join(net, name, e), 0o755); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestLinuxNetworkContainer(t *testing.T) {
	// Inside Docker, LXC or nspawn the machine's interface is a veth with no
	// device link. A Docker-in-Docker bridge, its ports, a VLAN on eth0 and
	// a tunnel must still not count.
	c, root := linuxTFixture(t, "linux-vm")
	linuxTNetTree(t, root, map[string][]string{
		"lo": nil, "eth0": nil, "docker0": {"bridge"}, "veth9": {"brport"}, "eth0.5": {"lower_eth0"}, "tailscale0": nil,
	})
	linuxTPut(t, root, "proc/net/route", "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n"+
		"eth0\t00000000\t010011AC\t0003\t0\t0\t0\t00000000\n")
	linuxTPut(t, root, "proc/net/dev", linuxTNetdevFile("lo 100 100", "eth0 1000 2000", "docker0 100 100", "veth9 100 100", "eth0.5 100 100", "tailscale0 100 100"))
	c.Sample(wire.DetailFull)
	linuxTPut(t, root, "proc/net/dev", linuxTNetdevFile("lo 900 900", "eth0 6000 4000", "docker0 900 900", "veth9 900 900", "eth0.5 900 900", "tailscale0 900 900"))
	linuxTPause(c, time.Second)
	s := c.Sample(wire.DetailFull)
	n := s.Network
	linuxTNear(t, "container rx", n.RX, 5000/s.Interval, 1e-6)
	linuxTNear(t, "container tx", n.TX, 2000/s.Interval, 1e-6)
	if n.RXTotal != 5000 || n.TXTotal != 2000 {
		t.Errorf("container totals %d %d", n.RXTotal, n.TXTotal)
	}
	var names []string
	for _, i := range n.Interfaces {
		names = append(names, i.Name)
	}
	if got := strings.Join(names, " "); got != "eth0 tailscale0" || n.PrimaryInterface != "eth0" {
		t.Errorf("container interfaces %q, primary %q", got, n.PrimaryInterface)
	}

	// A 32-bit counter (32-bit kernels, some Pi NIC drivers) wraps at 4 GiB.
	linuxTPut(t, root, "proc/net/dev", linuxTNetdevFile("eth0 4294967000 4000"))
	linuxTPause(c, time.Second)
	c.Sample(wire.DetailVitals)
	linuxTPut(t, root, "proc/net/dev", linuxTNetdevFile("eth0 1000 4000"))
	linuxTPause(c, time.Second)
	s = c.Sample(wire.DetailVitals)
	linuxTNear(t, "rx across the wrap", s.Network.RX, 1296/s.Interval, 1e-6)
	if s.Network.RXTotal != 5000+(4294967000-6000)+1296 {
		t.Errorf("total across the wrap %d", s.Network.RXTotal)
	}
}

func TestLinuxNetworkFailover(t *testing.T) {
	// Azure accelerated networking: the Mellanox VF is enslaved to the
	// synthetic NIC, whose counters already include it. A NIC bridged into
	// br0 still counts: bridges have no device link.
	c, root := linuxTFixture(t, "linux-vm")
	linuxTNetTree(t, root, map[string][]string{
		"lo": nil, "eth0": {"device"}, "enP30832s1": {"device", "master=eth0"},
		"enp2s0": {"device", "master=br0"}, "br0": {"bridge"},
	})
	linuxTPut(t, root, "proc/net/dev", linuxTNetdevFile("eth0 1000 1000", "enP30832s1 1000 1000", "enp2s0 1000 1000", "br0 1000 1000"))
	c.Sample(wire.DetailVitals)
	linuxTPut(t, root, "proc/net/dev", linuxTNetdevFile("eth0 3000 1000", "enP30832s1 2900 1000", "enp2s0 1500 1000", "br0 1500 1000"))
	linuxTPause(c, time.Second)
	s := c.Sample(wire.DetailVitals)
	linuxTNear(t, "failover rx", s.Network.RX, 2500/s.Interval, 1e-6)
	if s.Network.RXTotal != 2500 {
		t.Errorf("failover total %d: the VF was counted twice", s.Network.RXTotal)
	}
}

func TestLinuxDisk(t *testing.T) {
	c, root := linuxTFixture(t, "linux-amd-desktop")
	d := c.Sample(wire.DetailFull).Disk
	var whole []string
	for name, dev := range c.disk.devs {
		if dev.whole {
			whole = append(whole, name)
		}
	}
	if got := strings.Join(linuxSorted(whole), " "); got != "nvme0n1 nvme1n1 sda" {
		t.Errorf("whole disks %q", got)
	}
	var vols []string
	for _, v := range d.Volumes {
		vols = append(vols, v.Name+":"+v.FS)
	}
	if got := strings.Join(vols, " "); got != "/:ext4 /boot/efi:vfat /tank:zfs /mnt/backup:xfs /mnt/nas:cifs /games:ext4" {
		t.Errorf("volumes %q", got)
	}
	if v := d.Volumes[0]; v.Total != 100<<30 || v.Available != 40<<30 || v.Used == nil || *v.Used != 55<<30 || v.Mount != "/" {
		t.Errorf("root volume %+v", v)
	}
	linuxTPut(t, root, "proc/diskstats", linuxTDiskstatsFile("259 0 nvme0n1 18 20", "8 0 sda 50 76", "8 1 sda1 900 900", "9 0 md0 900 900"))
	linuxTPause(c, time.Second)
	s := c.Sample(wire.DetailVitals)
	linuxTNear(t, "read", s.Disk.Read, 8*512/s.Interval, 1e-6)
	linuxTNear(t, "write", s.Disk.Write, 16*512/s.Interval, 1e-6)
	if s.Disk.ReadTotal != 8*512 || s.Disk.WriteTotal != 16*512 || s.Disk.Volumes != nil {
		t.Errorf("totals %d %d volumes %v", s.Disk.ReadTotal, s.Disk.WriteTotal, s.Disk.Volumes)
	}
	if _, ok := c.disk.devs["nvme1n1"]; ok {
		t.Errorf("vanished disk kept")
	}

	i, _ := linuxTFixture(t, "linux-intel-hybrid")
	vols = nil
	for _, v := range i.Sample(wire.DetailFull).Disk.Volumes {
		vols = append(vols, v.Name)
	}
	if got := strings.Join(vols, "|"); got != "/|/boot/efi|/run/media/alex/My Stick" {
		t.Errorf("laptop volumes %q", got)
	}
	p, _ := linuxTFixture(t, "linux-rpi")
	p.Sample(wire.DetailVitals)
	if dev := p.disk.devs["mmcblk0boot0"]; dev == nil || dev.whole || !p.disk.devs["mmcblk0"].whole {
		t.Errorf("mmc boot partitions must not count as disks")
	}

	// A disk mounted at /var/lib/docker (or kubelet's) is the user's, often
	// the one that fills up; what the runtimes mount beneath stays hidden.
	vols = nil
	for _, m := range linuxVolumeMounts([]linuxMount{
		{majmin: "259:2", root: "/", point: "/", fs: "ext4", source: "/dev/nvme0n1p2"},
		{majmin: "259:5", root: "/", point: "/var/lib/docker", fs: "xfs", source: "/dev/nvme1n1p1"},
		{majmin: "8:17", root: "/", point: "/var/lib/docker/volumes/pg/_data", fs: "ext4", source: "/dev/sdb1"},
		{majmin: "8:33", root: "/", point: "/var/lib/kubelet", fs: "ext4", source: "/dev/sdc1"},
		{majmin: "8:49", root: "/", point: "/var/lib/kubelet/pods/x/volumes/y", fs: "ext4", source: "/dev/sdd1"},
		{majmin: "8:65", root: "/", point: "/snap", fs: "ext4", source: "/dev/sde1"},
		{majmin: "8:81", root: "/", point: "/snap/data/1", fs: "ext4", source: "/dev/sdf1"},
	}) {
		vols = append(vols, m.point)
	}
	if got := strings.Join(vols, " "); got != "/ /var/lib/docker /var/lib/kubelet /snap" {
		t.Errorf("runtime mounts %q", got)
	}

	// Inside a container the root is an overlay, and it is the disk the
	// agent sees; overlays elsewhere are image layers.
	vols = nil
	for _, m := range linuxVolumeMounts([]linuxMount{
		{majmin: "0:52", root: "/", point: "/", fs: "overlay", source: "overlay"},
		{majmin: "0:60", root: "/", point: "/var/lib/docker/overlay2/abc/merged", fs: "overlay", source: "overlay"},
		{majmin: "0:61", root: "/", point: "/mnt/layer", fs: "overlay", source: "overlay"},
		{majmin: "259:2", root: "/var/lib/docker/containers/abc/hosts", point: "/etc/hosts", fs: "ext4", source: "/dev/nvme0n1p2"},
	}) {
		vols = append(vols, m.point)
	}
	if got := strings.Join(vols, " "); got != "/" {
		t.Errorf("container mounts %q", got)
	}

	// A dataset of the root pool mounted before "/" does not hide it.
	vols = nil
	for _, m := range linuxVolumeMounts([]linuxMount{
		{majmin: "0:30", root: "/", point: "/home", fs: "zfs", source: "rpool/USERDATA/home"},
		{majmin: "0:26", root: "/", point: "/", fs: "zfs", source: "rpool/ROOT/ubuntu"},
		{majmin: "0:31", root: "/", point: "/boot", fs: "zfs", source: "bpool/BOOT/ubuntu"},
	}) {
		vols = append(vols, m.point)
	}
	if got := strings.Join(vols, " "); got != "/ /boot" {
		t.Errorf("zfs mounts %q", got)
	}
}

func linuxTDiskstatsFile(rows ...string) string {
	s := ""
	for _, r := range rows {
		f := strings.Fields(r)
		s += fmt.Sprintf(" %s %s %s 1 0 %s 0 1 0 %s 0 0 0 0 0 0 0 0 0 0\n", f[0], f[1], f[2], f[3], f[4])
	}
	return s
}

func TestLinuxSlowNetworkStatfs(t *testing.T) {
	c, _ := linuxTFixture(t, "linux-amd-desktop")
	release := make(chan struct{})
	var mu sync.Mutex
	calls := 0
	c.statfs = func(path string) (linuxFSSize, error) {
		if strings.HasSuffix(filepath.ToSlash(path), "/mnt/nas") {
			mu.Lock()
			calls++
			mu.Unlock()
			<-release // a dead CIFS server
		}
		return linuxFSSize{total: 10 << 30, avail: 5 << 30, free: 5 << 30}, nil
	}
	start := time.Now()
	vols := c.readVolumes()
	if time.Since(start) > time.Second {
		t.Fatalf("a hung network mount blocked the sample for %v", time.Since(start))
	}
	for _, v := range vols {
		if v.Name == "/mnt/nas" {
			t.Errorf("hung mount reported %+v", v)
		}
	}
	c.readVolumes() // still pending: must not start a second statfs
	mu.Lock()
	if calls != 1 {
		t.Errorf("%d statfs calls for one hung mount", calls)
	}
	mu.Unlock()
	close(release)
	deadline := time.Now().Add(2 * time.Second)
	for {
		found := false
		for _, v := range c.readVolumes() {
			found = found || v.Name == "/mnt/nas"
		}
		if found {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the mount never came back")
		}
		time.Sleep(10 * time.Millisecond)
	}

	// A server that answers with an error (a stale handle) takes the
	// mount out, rather than leaving its last size up for good.
	c.statfs = func(path string) (linuxFSSize, error) {
		if strings.HasSuffix(filepath.ToSlash(path), "/mnt/nas") {
			return linuxFSSize{}, errors.New("stale file handle")
		}
		return linuxFSSize{total: 10 << 30, avail: 5 << 30, free: 5 << 30}, nil
	}
	for _, v := range c.readVolumes() {
		if v.Name == "/mnt/nas" {
			t.Errorf("a failing mount kept its old size: %+v", v)
		}
	}
}

func TestLinuxSystem(t *testing.T) {
	c, _ := linuxTFixture(t, "linux-intel-hybrid")
	units := make(chan []string, 1)
	units <- []string{"nginx.service", "backup.timer"}
	c.failedUnits = func(ctx context.Context) ([]string, error) { return <-units, nil }
	s := c.sampleSystem(time.Now())
	if s.Uptime != 837844.58 || !*s.RebootRequired || s.RebootReason != "kernel 6.10.3-200.fc40.x86_64 installed" ||
		*s.Containers != 2 || s.Updates != nil {
		t.Errorf("laptop system %+v", s)
	}
	deadline := time.Now().Add(2 * time.Second)
	for len(s.FailedServices) == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
		s = c.sampleSystem(time.Now())
	}
	if strings.Join(s.FailedServices, ",") != "nginx.service,backup.timer" {
		t.Errorf("failed units %v", s.FailedServices)
	}

	a, _ := linuxTFixture(t, "linux-amd-desktop")
	s = a.Sample(wire.DetailFull).System
	if !*s.RebootRequired || s.RebootReason != "linux-image-6.8.0-47-generic, linux-base" || *s.Updates != 5 ||
		*s.SecurityUpdates != 2 || *s.Containers != 3 {
		t.Errorf("desktop system %+v", s)
	}
	p, _ := linuxTFixture(t, "linux-rpi")
	s = p.Sample(wire.DetailFull).System
	if *s.RebootRequired || s.Containers != nil {
		t.Errorf("a Pi with its other flavour's kernel installed: %+v", s)
	}
	// Vitals never carry processes, and carry the system section only every
	// half minute, so the fleet list learns about restarts without a dashboard.
	d, _ := linuxTFixture(t, "linux-amd-desktop")
	if v := d.Sample(wire.DetailVitals); v.Processes != nil || v.System == nil {
		t.Errorf("the first vitals sample should carry system and no processes")
	}
	if v := d.Sample(wire.DetailVitals); v.System != nil {
		t.Errorf("the system section should not repeat within half a minute")
	}
}

func TestLinuxProcesses(t *testing.T) {
	c, root := linuxTFixture(t, "linux-intel-hybrid")
	first := c.Sample(wire.DetailFull)
	p := first.Processes
	if p == nil || p.Count != 6 || p.GPUAttribution || len(p.Rank["cpu"]) != 0 || len(p.Rank["memory"]) != 4 {
		t.Fatalf("first scan %+v", p)
	}
	// A baseline scan measured no rates, and says so: interval 0, which
	// history skips.
	if p.Interval != 0 {
		t.Errorf("baseline interval = %v", p.Interval)
	}
	// The CPU section, read before the scan, carries the scan's counts.
	if first.CPU.Processes == nil || *first.CPU.Processes != 6 || first.CPU.Zombies == nil || *first.CPU.Zombies != 1 {
		t.Errorf("full sample counts: processes %v zombies %v", first.CPU.Processes, first.CPU.Zombies)
	}
	rows := map[int32]wire.ProcessRow{}
	for _, r := range p.Rows {
		rows[r.PID] = r
	}
	if r := rows[1234]; r.Name != "Web Content" || r.User != "alex" || r.Threads != 25 || r.Memory != 100000*4096 ||
		r.Cmd != "/usr/lib64/firefox/firefox -contentproc -childID 1" || r.Start != (1791327353+500)*1e6 {
		t.Errorf("firefox %+v", r)
	}
	if r := rows[1300]; r.Name != "gnome-shell-calendar-server" {
		t.Errorf("truncated comm not expanded: %+v", r)
	}
	if r := rows[1400]; r.User != "27" || r.Cmd != "/usr/sbin/mysqld --user=mysql --password=•••" {
		t.Errorf("mysqld %+v", r)
	}
	if z := c.Sample(wire.DetailVitals).CPU.Zombies; z == nil || *z != 1 {
		t.Errorf("zombies %v", z)
	}

	// 100 more ticks (1 s of CPU) and 1 MB read over two seconds.
	linuxTPut(t, root, "proc/1234/stat", strings.Replace(linuxTReadFile(t, root, "proc/1234/stat"), " 5000 1000 ", " 5100 1000 ", 1))
	linuxTPut(t, root, "proc/1234/io", "read_bytes: 2000000\nwrite_bytes: 2000000\n")
	linuxTPause(c, 2*time.Second)
	p = c.Sample(wire.DetailFull).Processes
	// The window is the two seconds wound back plus however long this test
	// took to get here, which on a busy CI runner is a noticeable fraction
	// of a second; the rates are judged against the window actually used.
	if p.Interval < 2 || p.Interval > 2.6 {
		t.Errorf("interval = %v, want 2 s plus the test's own run time", p.Interval)
	}
	rows = map[int32]wire.ProcessRow{}
	for _, r := range p.Rows {
		rows[r.PID] = r
	}
	linuxTNear(t, "firefox cpu", rows[1234].CPU, 100/p.Interval, 0.3)
	linuxTNear(t, "firefox disk read", rows[1234].DiskRead, 1e6/p.Interval, 3000)
	if p.Rank["cpu"][0] != 1234 || p.Rank["disk"][0] != 1234 {
		t.Errorf("rank %v", p.Rank)
	}

	// Between scans the last table is repeated.
	if again := c.Sample(wire.DetailFull).Processes; again != p {
		t.Errorf("process table rescanned within %v", linuxProcMinGap)
	}

	// A process born since the last scan has no baseline: its CPU is all
	// its time over its life so far (80 ticks in its one second), not 0.
	linuxTPut(t, root, "proc/uptime", "837850.00 0\n")
	linuxTPut(t, root, "proc/1600/stat", "1600 (cc1) R 1 1600 1600 0 -1 0 0 0 0 0 60 20 0 0 20 0 1 0 83784900 1000 2000 0\n")
	linuxTPut(t, root, "proc/1600/status", "Name:\tcc1\nUid:\t1000\t1000\t1000\t1000\n")
	linuxTPut(t, root, "proc/1600/cmdline", "cc1\x00main.c\x00")
	linuxTPause(c, 2*time.Second)
	p = c.Sample(wire.DetailFull).Processes
	rows = map[int32]wire.ProcessRow{}
	for _, r := range p.Rows {
		rows[r.PID] = r
	}
	linuxTNear(t, "new process cpu", rows[1600].CPU, 80, 0.1)
	if p.Rank["cpu"][0] != 1600 {
		t.Errorf("the new process does not rank: %v", p.Rank["cpu"])
	}
	os.RemoveAll(filepath.Join(root, "proc/1600"))

	// A reused pid is a new process; an exited one is forgotten.
	linuxTPut(t, root, "proc/1234/stat", strings.Replace(linuxTReadFile(t, root, "proc/1234/stat"), " 50000 ", " 90000 ", 1))
	os.RemoveAll(filepath.Join(root, "proc/1300"))
	linuxTPause(c, 2*time.Second)
	p = c.Sample(wire.DetailFull).Processes
	for _, r := range p.Rows {
		if r.PID == 1234 && r.CPU != 0 {
			t.Errorf("reused pid inherited CPU time: %+v", r)
		}
	}
	for k := range c.procs.prev {
		if k.pid == 1300 {
			t.Errorf("exited process kept in state")
		}
	}
	if p.Count != 5 {
		t.Errorf("count %d", p.Count)
	}

	// A very slow scan spaces the next ones out, but never so far apart
	// that no two scans could measure a rate again.
	c.procs.lastDur = 10 * time.Second
	linuxTPause(c, linuxProcMaxGap)
	if p = c.Sample(wire.DetailFull).Processes; p.Interval < linuxProcMaxGap.Seconds() || p.Interval > MaxGap.Seconds() {
		t.Errorf("after a slow scan: interval %v", p.Interval)
	}

	// Vitals do not scan: an old zombie count is dropped, not repeated.
	linuxTPause(c, MaxGap+time.Second)
	c.procs.lastScan = c.procs.lastScan.Add(-MaxGap - time.Second)
	if z := c.Sample(wire.DetailVitals).CPU.Zombies; z != nil {
		t.Errorf("stale zombies %v", *z)
	}
}

// Go's monotonic clock stops while the machine is suspended, so a sample
// after resume looks one second after the last; the suspend check makes
// it a resync, and RAPL counters reset by the resume give no spike.
func TestLinuxResyncAfterSuspend(t *testing.T) {
	linuxTNeedColons(t)
	c, root := linuxTFixture(t, "linux-intel-hybrid")
	slept := false
	c.slept = func() bool { return slept }
	c.Sample(wire.DetailVitals)
	linuxTPause(c, time.Second)
	if s := c.Sample(wire.DetailVitals); s.Resync {
		t.Fatalf("resync without a suspend")
	}
	slept = true
	linuxTPut(t, root, "sys/class/powercap/intel-rapl:0/energy_uj", "5\n")
	linuxTPause(c, time.Second)
	s := c.Sample(wire.DetailVitals)
	if !s.Resync {
		t.Errorf("no resync after a suspend")
	}
	if s.Power != nil && s.Power.PackageWatts != nil {
		t.Errorf("package power across a suspend: %v", *s.Power.PackageWatts)
	}
}

func TestLinuxProcessSettles(t *testing.T) {
	// A worker described in its first moments still shows its parent's
	// command line; once it has settled it is described once more.
	c, root := linuxTFixture(t, "linux-intel-hybrid")
	uptime := 837844.58
	linuxTPut(t, root, "proc/1700/stat", fmt.Sprintf("1700 (gunicorn) S 1 1700 1700 0 -1 0 0 0 0 0 1 1 0 0 20 0 1 0 %d 1000 2000 0\n", int((uptime-0.5)*100)))
	linuxTPut(t, root, "proc/1700/status", "Name:\tgunicorn\nUid:\t1000\t1000\t1000\t1000\n")
	linuxTPut(t, root, "proc/1700/cmdline", "/usr/bin/python3\x00/usr/bin/gunicorn\x00app:main\x00")
	cmd := func() string {
		linuxTPut(t, root, "proc/uptime", fmt.Sprintf("%.2f 0\n", uptime))
		for _, r := range c.Sample(wire.DetailFull).Processes.Rows {
			if r.PID == 1700 {
				return r.Cmd
			}
		}
		t.Fatal("no row for pid 1700")
		return ""
	}
	if got := cmd(); got != "/usr/bin/python3 /usr/bin/gunicorn app:main" {
		t.Fatalf("young worker cmd %q", got)
	}
	linuxTPut(t, root, "proc/1700/cmdline", "gunicorn: worker [app]")
	for _, step := range []struct {
		age  float64
		want string
	}{
		{1.5, "/usr/bin/python3 /usr/bin/gunicorn app:main"}, // not settled yet
		{2.5, "gunicorn: worker [app]"},
		{3.5, "gunicorn: worker [app]"},
	} {
		if step.age == 3.5 {
			linuxTPut(t, root, "proc/1700/cmdline", "gunicorn: renamed again")
		}
		uptime = 837844.58 - 0.5 + step.age
		linuxTPause(c, time.Second)
		if got := cmd(); got != step.want {
			t.Errorf("at %.1f s: cmd %q, want %q", step.age, got, step.want)
		}
	}
	// Processes that were old when first seen are described once.
	for k, info := range c.procs.prev {
		if k.pid != 1700 && info.recheck {
			t.Errorf("pid %d marked for another description", k.pid)
		}
	}
}

func TestLinuxProcIODenied(t *testing.T) {
	if os.Geteuid() == 0 || runtime.GOOS == "windows" {
		t.Skip("needs file permissions that apply")
	}
	c, root := linuxTFixture(t, "linux-intel-hybrid")
	io := filepath.Join(root, "proc/1234/io")
	if err := os.Chmod(io, 0); err != nil {
		t.Fatal(err)
	}
	c.Sample(wire.DetailFull)
	if err := os.Chmod(io, 0o644); err != nil {
		t.Fatal(err)
	}
	linuxTPut(t, root, "proc/1234/io", "read_bytes: 9000000\nwrite_bytes: 9000000\n")
	linuxTPause(c, 2*time.Second)
	p := c.Sample(wire.DetailFull).Processes
	for k, info := range c.procs.prev {
		if k.pid == 1234 && (!info.ioDenied || info.ioOK) {
			t.Errorf("another user's io was asked again: %+v", info)
		}
	}
	found := false
	for _, r := range p.Rows {
		if r.PID == 1234 {
			found = true
			if r.DiskRead != 0 || r.Name != "Web Content" {
				t.Errorf("denied io row %+v", r)
			}
		}
	}
	if !found {
		t.Errorf("a process whose io is denied lost its row")
	}
}

func TestLinuxReadProcLong(t *testing.T) {
	dir := t.TempDir()
	var buf []byte
	for _, n := range []int{100, 4095, 4096, 4097, 20000} {
		want := strings.Repeat("x", n)
		p := filepath.Join(dir, fmt.Sprint(n))
		if err := os.WriteFile(p, []byte(want), 0o644); err != nil {
			t.Fatal(err)
		}
		got, err := linuxReadProc(p, &buf)
		if err != nil || string(got) != want {
			t.Errorf("%d bytes: read %d, %v", n, len(got), err)
		}
	}
}

func TestLinuxMountinfoOptionalFields(t *testing.T) {
	data := "29 1 259:2 / / rw,relatime - ext4 /dev/nvme0n1p2 rw\n" + // none
		"36 29 98:0 / /mnt/one rw,noatime master:1 - ext3 /dev/sdb1 rw\n" +
		"37 29 8:17 /data /mnt/two rw shared:2 master:1 - xfs /dev/sdc1 rw\n" +
		"38 29 8:18 / /mnt/broken rw shared:3 xfs /dev/sdd1 rw\n" // no separator: skipped
	got := linuxParseMountinfo([]byte(data))
	want := []linuxMount{
		{majmin: "259:2", root: "/", point: "/", fs: "ext4", source: "/dev/nvme0n1p2"},
		{majmin: "98:0", root: "/", point: "/mnt/one", fs: "ext3", source: "/dev/sdb1"},
		{majmin: "8:17", root: "/data", point: "/mnt/two", fs: "xfs", source: "/dev/sdc1"},
	}
	if len(got) != len(want) {
		t.Fatalf("mounts %+v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("mount %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestLinuxContainerCount(t *testing.T) {
	hex := strings.Repeat("ab", 32)
	cases := []struct {
		name  string
		dirs  []string
		files []string
		want  int // -1: no runtime, no count
	}{
		{"proxmox, cgroup v2",
			[]string{"lxc/101/ns", "lxc/102", "lxc.monitor/101", "lxc.monitor/102", "lxc.pivot", "system.slice/pve-container@101.service"},
			[]string{"cgroup.controllers", "lxc/cgroup.procs", "lxc/cpu.max"}, 2},
		{"proxmox, cgroup v1",
			[]string{"memory/lxc/101", "cpu,cpuacct/lxc/101", "pids/lxc/101", "systemd/lxc/101", "memory/lxc/105"}, nil, 2},
		{"lxc 4 on cgroup v1",
			[]string{"memory/lxc.payload.web", "memory/lxc.monitor.web", "pids/lxc.payload.web", "memory/lxc.pivot"}, nil, 1},
		{"docker systemd driver, cgroup v1",
			[]string{"systemd/system.slice/docker-" + hex + ".scope", "systemd/system.slice/docker.service",
				"memory/system.slice/docker-" + hex + ".scope", "systemd/system.slice/containerd.service"}, nil, 1},
		{"docker systemd driver, hybrid",
			[]string{"systemd/system.slice/docker-" + hex + ".scope", "unified/system.slice/docker-" + hex + ".scope"}, nil, 1},
		{"docker systemd driver, cgroup v2",
			[]string{"system.slice/docker-" + hex + ".scope", "system.slice/docker-" + strings.Repeat("cd", 32) + ".scope"}, []string{"cgroup.controllers"}, 2},
		{"no runtime", []string{"system.slice/sshd.service"}, []string{"cgroup.controllers"}, -1},
	}
	for _, tc := range cases {
		root := t.TempDir()
		for _, d := range tc.dirs {
			if err := os.MkdirAll(filepath.Join(root, "sys/fs/cgroup", d), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		for _, f := range tc.files {
			linuxTPut(t, root, "sys/fs/cgroup/"+f, "")
		}
		n, ok := newLinuxCollector(root).countContainers()
		if !ok {
			n = -1
		}
		if n != tc.want {
			t.Errorf("%s: %d containers, want %d", tc.name, n, tc.want)
		}
	}
}

func linuxTReadFile(t *testing.T, root, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestLinuxDoctor(t *testing.T) {
	vm, _ := linuxTFixture(t, "linux-vm")
	checks := map[string]Check{}
	for _, ch := range vm.Doctor() {
		checks[ch.Name] = ch
	}
	if ch := checks["Pressure"]; ch.OK || !strings.Contains(ch.Fix, "psi=1") {
		t.Errorf("pressure check %+v", ch)
	}
	if ch := checks["Sensors"]; ch.OK || ch.Fix != "" || !strings.Contains(ch.Detail, "Virtual machines") {
		t.Errorf("sensors check %+v", ch)
	}
	if ch := checks["CPU"]; !ch.OK || !strings.Contains(ch.Detail, "no clock readings") {
		t.Errorf("cpu check %+v", ch)
	}
	if ch := checks["Agent"]; !strings.Contains(ch.Detail, "kvm") {
		t.Errorf("agent check %+v", ch)
	}

	// Bare metal without a CPU sensor driver gets the modprobe hint, and a
	// failing nvidia-smi is reported.
	a, aroot := linuxTFixture(t, "linux-amd-desktop")
	os.RemoveAll(filepath.Join(aroot, "sys/class/hwmon/hwmon2"))
	a.nvidia = &linuxTFakeNVIDIA{err: "nvidia-smi failed: exit status 18"}
	for _, ch := range a.Doctor() {
		if ch.Name == "Sensors" && (ch.OK || !strings.Contains(ch.Fix, "modprobe k10temp")) {
			t.Errorf("sensors check without k10temp %+v", ch)
		}
		if ch.Name == "GPU" && (ch.OK || !strings.Contains(ch.Detail, "exit status 18") || ch.Fix == "") {
			t.Errorf("GPU check with a failing nvidia-smi %+v", ch)
		}
	}
}

// TestLinuxSamplerPanics checks that a broken section drops only itself.
func TestLinuxSamplerPanics(t *testing.T) {
	c, root := linuxTFixture(t, "linux-vm")
	one := [8]uint64{100, 0, 100, 100, 0, 0, 0, 0}
	two := [8]uint64{200, 0, 200, 200, 0, 0, 0, 0}
	linuxTPut(t, root, "proc/stat", linuxTStatLines(one, [][8]uint64{one, one}))
	c.Sample(wire.DetailVitals)
	c.cpu.prevCores = nil // corrupt state: the next per-core delta indexes past it
	linuxTPut(t, root, "proc/stat", linuxTStatLines(two, [][8]uint64{two, two}))
	s := c.Sample(wire.DetailVitals)
	if s.CPU != nil {
		t.Errorf("a panicking CPU sampler still returned %+v", s.CPU)
	}
	if s.Memory == nil || s.Network == nil {
		t.Errorf("other sections were lost: %+v", s)
	}
	if s = c.Sample(wire.DetailVitals); s.CPU == nil {
		t.Errorf("the CPU section did not recover")
	}
}

func TestLinuxMissingRoot(t *testing.T) {
	c := newLinuxCollector(filepath.Join(t.TempDir(), "nothing"))
	c.statfs = func(string) (linuxFSSize, error) { return linuxFSSize{}, errors.New("no") }
	s := c.Sample(wire.DetailFull)
	if s == nil || s.CPU != nil || s.Memory != nil || s.Thermal != nil || len(s.GPUs) != 0 {
		t.Errorf("empty root sample %+v", s)
	}
	if len(c.Doctor()) == 0 {
		t.Errorf("no doctor checks")
	}
	_ = c.Host()
}

// A drive's limits are commands to the drive, as its temperature is: one that
// doesn't answer them must hold up neither discovery nor the hello.
func TestLinuxSlowDriveLimits(t *testing.T) {
	c, _ := linuxTFixture(t, "linux-intel-hybrid")
	release := make(chan struct{})
	var limitReads atomic.Int32
	c.readTemp = func(path string) (int64, bool) {
		if strings.HasSuffix(path, "_max") || strings.HasSuffix(path, "_crit") {
			limitReads.Add(1)
			<-release
		}
		return linuxReadInt(path)
	}
	drive := func(s *wire.Sample) *wire.Sensor {
		for i, sensor := range s.Thermal.Sensors {
			if sensor.Category == "Storage" {
				return &s.Thermal.Sensors[i]
			}
		}
		t.Fatal("the fixture has no drive")
		return nil
	}
	began := time.Now()
	c.Capabilities()
	s := c.Sample(wire.DetailFull)
	if took := time.Since(began); took > time.Second {
		t.Errorf("a stuck drive held the first sample up for %v", took)
	}
	if d := drive(s); d.High != nil || d.Celsius == 0 {
		t.Errorf("while its limits are stuck: %+v", d)
	}
	close(release)
	deadline := time.Now().Add(2 * time.Second)
	for drive(s).High == nil && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
		s = c.Sample(wire.DetailFull)
	}
	if d := drive(s); d.High == nil {
		t.Errorf("the limits never arrived: %+v", d)
	}
	// Known limits are kept, not asked for again with every rediscovery.
	reads := limitReads.Load()
	c.rediscoverNext()
	if d := drive(c.Sample(wire.DetailFull)); d.High == nil || limitReads.Load() != reads {
		t.Errorf("after rediscovery: %+v, %d more reads", d, limitReads.Load()-reads)
	}
}

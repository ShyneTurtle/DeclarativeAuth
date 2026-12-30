// Package metrics defines the metrics served on /metrics, and writes them in
// the Prometheus text format. That format is a few lines of text per metric,
// so this does without the official client library and its dependencies.
package metrics

import (
	"bytes"
	"fmt"
	"math"
	"net/http"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Registry holds every metric of the process.
type Registry struct {
	LoginAttemptsTotal   *Counter // protocol, result
	LoginDurationSeconds *Histogram
	ActiveSessions       *Gauge
	LDAPBindsTotal       *Counter // result
	LDAPSearchesTotal    *Counter
	ConfigReloadTotal    *Counter // result
	ConfigReloadDuration *Histogram
	ConfigReloadChanges  *Counter // type
	LoginLockoutsTotal   *Counter // dimension
	SMTPSendTotal        *Counter // purpose, result
	SMTPTestTotal        *Counter // result
	DBPoolAcquireSeconds *Summary
	DBPoolConnections    *Gauge // state
	TLSCertExpiry        *Gauge // listener

	mu      sync.Mutex
	metrics []metric
	collect []func()
}

type metric interface{ write(*bytes.Buffer) }

// defaultBuckets suit durations of requests, in seconds.
var defaultBuckets = []float64{.005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5, 10}

// New builds a Registry with all metrics registered.
func New() *Registry {
	r := &Registry{}
	r.LoginAttemptsTotal = r.counter("declarativeauth_login_attempts_total", "Login attempts by protocol and result.", "protocol", "result")
	r.LoginDurationSeconds = r.histogram("declarativeauth_login_duration_seconds", "Login latency, directly measuring the <1s login SLO.", "protocol")
	r.ActiveSessions = r.gauge("declarativeauth_active_sessions", "Number of active (non-revoked, non-expired) sessions.")
	r.LDAPBindsTotal = r.counter("declarativeauth_ldap_binds_total", "LDAP bind attempts by result.", "result")
	r.LDAPSearchesTotal = r.counter("declarativeauth_ldap_searches_total", "Total LDAP search requests.")
	r.ConfigReloadTotal = r.counter("declarativeauth_config_reload_total", "Declarative config reload attempts by result.", "result")
	r.ConfigReloadDuration = r.histogram("declarativeauth_config_reload_duration_seconds", "Time to parse+validate+resolve a config reload.")
	r.ConfigReloadChanges = r.counter("declarativeauth_config_reload_changes_total", "Entities added/removed/modified per reload, by type.", "type")
	r.LoginLockoutsTotal = r.counter("declarativeauth_login_lockouts_total", "Brute-force backoff activations by dimension.", "dimension")
	r.SMTPSendTotal = r.counter("declarativeauth_smtp_send_total", "Outbound emails by purpose and result.", "purpose", "result")
	r.SMTPTestTotal = r.counter("declarativeauth_smtp_test_total", "Admin-triggered SMTP test sends by result.", "result")
	r.DBPoolAcquireSeconds = &Summary{desc: desc{name: "declarativeauth_db_pool_acquire_duration_seconds", help: "Time to acquire a Postgres connection from the pool."}}
	r.metrics = append(r.metrics, r.DBPoolAcquireSeconds)
	r.DBPoolConnections = r.gauge("declarativeauth_db_pool_connections", "Postgres pool connections by state.", "state")
	r.TLSCertExpiry = r.gauge("declarativeauth_tls_cert_expiry_timestamp_seconds", "Unix timestamp of the currently loaded certificate's NotAfter, by listener.", "listener")
	r.runtimeMetrics()
	return r
}

// OnCollect registers f to run before each scrape, to update metrics that are
// read from somewhere rather than counted as things happen.
func (r *Registry) OnCollect(f func()) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.collect = append(r.collect, f)
}

// Handler serves every metric.
func (r *Registry) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		r.mu.Lock()
		for _, f := range r.collect {
			f()
		}
		var b bytes.Buffer
		for _, m := range r.metrics {
			m.write(&b)
		}
		r.mu.Unlock()
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		_, _ = w.Write(b.Bytes())
	})
}

func (r *Registry) counter(name, help string, labels ...string) *Counter {
	c := &Counter{newValues(name, help, "counter", labels)}
	r.metrics = append(r.metrics, c)
	return c
}

func (r *Registry) gauge(name, help string, labels ...string) *Gauge {
	g := &Gauge{newValues(name, help, "gauge", labels)}
	r.metrics = append(r.metrics, g)
	return g
}

func (r *Registry) histogram(name, help string, labels ...string) *Histogram {
	h := &Histogram{desc: desc{name: name, help: help, labels: labels}, series: map[string]*histogramSeries{}}
	r.metrics = append(r.metrics, h)
	return h
}

type desc struct {
	name, help string
	labels     []string
}

func (d desc) header(b *bytes.Buffer, kind string) {
	fmt.Fprintf(b, "# HELP %s %s\n# TYPE %s %s\n", d.name, d.help, d.name, kind)
}

var labelEscaper = strings.NewReplacer(`\`, `\\`, "\n", `\n`, `"`, `\"`)

// key renders label values as they appear in the output, `a="x",b="y"`.
func (d desc) key(values []string) string {
	if len(values) != len(d.labels) {
		panic(fmt.Sprintf("metric %s has labels %v, got values %v", d.name, d.labels, values))
	}
	parts := make([]string, len(values))
	for i, v := range values {
		parts[i] = d.labels[i] + `="` + labelEscaper.Replace(v) + `"`
	}
	return strings.Join(parts, ",")
}

func braces(parts ...string) string {
	var set []string
	for _, p := range parts {
		if p != "" {
			set = append(set, p)
		}
	}
	if len(set) == 0 {
		return ""
	}
	return "{" + strings.Join(set, ",") + "}"
}

func number(v float64) string {
	if math.IsInf(v, 1) {
		return "+Inf"
	}
	return strconv.FormatFloat(v, 'g', -1, 64)
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// values is one number per combination of label values.
type values struct {
	desc
	kind   string
	mu     sync.Mutex
	series map[string]float64
}

func newValues(name, help, kind string, labels []string) *values {
	v := &values{desc: desc{name: name, help: help, labels: labels}, kind: kind, series: map[string]float64{}}
	if len(labels) == 0 {
		v.series[""] = 0
	}
	return v
}

func (v *values) write(b *bytes.Buffer) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if len(v.series) == 0 {
		return
	}
	v.header(b, v.kind)
	for _, k := range sortedKeys(v.series) {
		fmt.Fprintf(b, "%s%s %s\n", v.name, braces(k), number(v.series[k]))
	}
}

// Counter is a number that only goes up, per combination of label values.
type Counter struct{ *values }

// Inc adds one.
func (c *Counter) Inc(labels ...string) { c.Add(1, labels...) }

// Add adds n.
func (c *Counter) Add(n float64, labels ...string) {
	k := c.key(labels)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.series[k] += n
}

// Gauge is a number that goes up and down, per combination of label values.
type Gauge struct{ *values }

// Set replaces the value.
func (g *Gauge) Set(n float64, labels ...string) {
	k := g.key(labels)
	g.mu.Lock()
	defer g.mu.Unlock()
	g.series[k] = n
}

// Histogram counts observations by size.
type Histogram struct {
	desc
	mu     sync.Mutex
	series map[string]*histogramSeries
}

type histogramSeries struct {
	buckets []uint64 // observations up to each of defaultBuckets, not cumulative
	count   uint64
	sum     float64
}

// Observe records one duration.
func (h *Histogram) Observe(d time.Duration, labels ...string) {
	k := h.key(labels)
	h.mu.Lock()
	defer h.mu.Unlock()
	s := h.series[k]
	if s == nil {
		s = &histogramSeries{buckets: make([]uint64, len(defaultBuckets))}
		h.series[k] = s
	}
	if i := sort.SearchFloat64s(defaultBuckets, d.Seconds()); i < len(s.buckets) {
		s.buckets[i]++
	}
	s.count++
	s.sum += d.Seconds()
}

func (h *Histogram) write(b *bytes.Buffer) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.series) == 0 {
		return
	}
	h.header(b, "histogram")
	for _, k := range sortedKeys(h.series) {
		s := h.series[k]
		total := uint64(0)
		for i, le := range defaultBuckets {
			total += s.buckets[i]
			fmt.Fprintf(b, "%s_bucket%s %d\n", h.name, braces(k, `le="`+number(le)+`"`), total)
		}
		fmt.Fprintf(b, "%s_bucket%s %d\n", h.name, braces(k, `le="+Inf"`), s.count)
		fmt.Fprintf(b, "%s_sum%s %s\n%s_count%s %d\n", h.name, braces(k), number(s.sum), h.name, braces(k), s.count)
	}
}

// Summary is a total duration and a number of times.
type Summary struct {
	desc
	mu    sync.Mutex
	count int64
	sum   time.Duration
}

// Set replaces both.
func (s *Summary) Set(count int64, sum time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.count, s.sum = count, sum
}

func (s *Summary) write(b *bytes.Buffer) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.header(b, "summary")
	fmt.Fprintf(b, "%s_sum %s\n%s_count %d\n", s.name, number(s.sum.Seconds()), s.name, s.count)
}

// runtimeMetrics adds the usual figures about the process, under the names
// that existing dashboards know. Those read from /proc exist on Linux only.
func (r *Registry) runtimeMetrics() {
	goroutines := r.gauge("go_goroutines", "Number of goroutines that currently exist.")
	heap := r.gauge("go_memstats_heap_alloc_bytes", "Bytes of heap memory in use.")
	fromOS := r.gauge("go_memstats_sys_bytes", "Bytes of memory obtained from the operating system.")
	gcs := r.counter("go_gc_cycles_total", "Number of completed garbage collections.")
	r.gauge("go_info", "Information about the Go environment.", "version").Set(1, runtime.Version())
	r.gauge("process_start_time_seconds", "Start time of the process, as a Unix timestamp.").Set(float64(time.Now().Unix()))
	resident := r.gauge("process_resident_memory_bytes", "Resident memory size in bytes.")
	cpu := r.counter("process_cpu_seconds_total", "Total user and system CPU time spent, in seconds.")
	fds := r.gauge("process_open_fds", "Number of open file descriptors.")
	r.OnCollect(func() {
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		goroutines.Set(float64(runtime.NumGoroutine()))
		heap.Set(float64(m.HeapAlloc))
		fromOS.Set(float64(m.Sys))
		gcs.set(float64(m.NumGC))
		if entries, err := os.ReadDir("/proc/self/fd"); err == nil {
			fds.Set(float64(len(entries)))
		}
		stat, err := os.ReadFile("/proc/self/stat")
		if err != nil {
			return
		}
		// Fields are counted from after the command name, which may itself
		// contain spaces: utime, stime and rss are the 14th, 15th and 24th.
		_, after, _ := strings.Cut(string(stat), ") ")
		if f := strings.Fields(after); len(f) > 21 {
			utime, _ := strconv.ParseFloat(f[11], 64)
			stime, _ := strconv.ParseFloat(f[12], 64)
			pages, _ := strconv.ParseFloat(f[21], 64)
			cpu.set((utime + stime) / 100) // USER_HZ, 100 on every architecture Go supports
			resident.Set(pages * float64(os.Getpagesize()))
		}
	})
}

// set is for a counter kept by something else.
func (c *Counter) set(n float64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.series[""] = n
}

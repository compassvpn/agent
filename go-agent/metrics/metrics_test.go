package metrics

import (
	"context"
	"fmt"
	"io"
	"maps"
	"math"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/klauspost/compress/snappy"
	"github.com/prometheus/common/model"
	"google.golang.org/protobuf/encoding/protowire"

	"github.com/compassvpn/agent/env"
)

const nodeText = `# HELP node_cpu_seconds_total Seconds the CPUs spent in each mode.
# TYPE node_cpu_seconds_total counter
node_cpu_seconds_total{cpu="0",mode="idle"} 1000.5
node_cpu_seconds_total{cpu="0",mode="user"} 20
node_cpu_seconds_total{cpu="0",mode="steal"} 1
node_cpu_seconds_total{cpu="1",mode="idle"} 990
# HELP node_cpu_guest_seconds_total Seconds the CPUs spent in guests.
# TYPE node_cpu_guest_seconds_total counter
node_cpu_guest_seconds_total{cpu="0",mode="nice"} 0
# HELP node_filesystem_avail_bytes Filesystem space available to non-root users in bytes.
# TYPE node_filesystem_avail_bytes gauge
node_filesystem_avail_bytes{device="/dev/sda1",device_error="",fstype="ext4",mountpoint="/"} 3e+10
node_filesystem_avail_bytes{device="/dev/loop0",device_error="",fstype="squashfs",mountpoint="/snap/core"} 0
# HELP node_load1 1m load average.
# TYPE node_load1 gauge
node_load1 0.25
# HELP node_memory_MemFree_bytes Memory information field MemFree_bytes.
# TYPE node_memory_MemFree_bytes gauge
node_memory_MemFree_bytes 5e+08
# HELP node_network_receive_bytes_total Network device statistic receive_bytes.
# TYPE node_network_receive_bytes_total counter
node_network_receive_bytes_total{device="eth0"} 12345
node_network_receive_bytes_total{device="lo"} 99
node_network_receive_bytes_total{device="veth1a2b"} 5
node_network_receive_bytes_total{device="br-0f1e"} 5
node_network_receive_bytes_total{device="docker0"} 5
node_network_receive_bytes_total{device="io"} 5
node_network_receive_bytes_total{device="ion0"} 6
# HELP node_network_transmit_bytes_total Network device statistic transmit_bytes.
# TYPE node_network_transmit_bytes_total counter
node_network_transmit_bytes_total{device="wg0"} 7
`

const exporterText = `# HELP xray_up Indicate scrape succeeded or not
# TYPE xray_up gauge
xray_up 1
# HELP xray_traffic_downlink_bytes_total Number of received bytes
# TYPE xray_traffic_downlink_bytes_total counter
xray_traffic_downlink_bytes_total{dimension="inbound",target="vless-hu-cdn"} 1024
# HELP xray_unique_users_by_asn Unique users per ASN in time window (top-N)
# TYPE xray_unique_users_by_asn gauge
xray_unique_users_by_asn{asn="AS64500",org=""} 2
# HELP xray_memstats_alloc_bytes Bytes of allocated heap objects
# TYPE xray_memstats_alloc_bytes gauge
xray_memstats_alloc_bytes 1e+06
# HELP xray_scrape_duration_seconds Scrape duration in seconds
# TYPE xray_scrape_duration_seconds gauge
xray_scrape_duration_seconds 0.01
# HELP xray_scrapes_total Total number of scrapes performed
# TYPE xray_scrapes_total counter
xray_scrapes_total 3
# HELP go_goroutines Number of goroutines that currently exist.
# TYPE go_goroutines gauge
go_goroutines 12
# HELP go_gc_duration_seconds A summary of the wall-time pause (stop-the-world) duration in garbage collection cycles.
# TYPE go_gc_duration_seconds summary
go_gc_duration_seconds{quantile="0"} 1e-05
go_gc_duration_seconds{quantile="1"} 0.001
go_gc_duration_seconds_sum 0.01
go_gc_duration_seconds_count 5
# HELP promhttp_metric_handler_requests_total Total number of scrapes by HTTP status code.
# TYPE promhttp_metric_handler_requests_total counter
promhttp_metric_handler_requests_total{code="200"} 4
`

// vpnText is tester.Exposition's format, with an empty country.
const vpnText = `# HELP vpn_config vpn config up(working) or down(not working).
# TYPE vpn_config gauge
vpn_config{config_link="vless://a@b.example:443?type=tcp&security=reality#x-1",config_name="x-1",machine_id="m1",ip="203.0.113.10",country="",config_protocol="vless",config_host="b.example",config_port="443",config_cipher="none",config_security="reality",config_type="tcp"} 87
vpn_config{config_link="vless://a@b.example:8080?type=httpupgrade#y-1",config_name="y-1",machine_id="m1",ip="203.0.113.10",country="",config_protocol="vless",config_host="b.example",config_port="8080",config_cipher="none",config_security="none",config_type="httpupgrade"} -1
`

var (
	cfg = Config{Donor: "donor-1", Instance: "203.0.113.10"}

	wantNode = []string{
		`prometheus.scrape.node_exporter node_cpu_seconds_total{cpu="0", mode="idle"} 1000.5`,
		`prometheus.scrape.node_exporter node_cpu_seconds_total{cpu="1", mode="idle"} 990`,
		`prometheus.scrape.node_exporter node_filesystem_avail_bytes{device="/dev/loop0", fstype="squashfs", mountpoint="/snap/core"} 0`,
		`prometheus.scrape.node_exporter node_filesystem_avail_bytes{device="/dev/sda1", fstype="ext4", mountpoint="/"} 30000000000`,
		`prometheus.scrape.node_exporter node_memory_MemFree_bytes 500000000`,
		`prometheus.scrape.node_exporter node_network_receive_bytes_total{device="eth0"} 12345`,
		`prometheus.scrape.node_exporter node_network_receive_bytes_total{device="ion0"} 6`,
		`prometheus.scrape.node_exporter node_network_transmit_bytes_total{device="wg0"} 7`,
	}
	wantExporter = []string{
		`prometheus.scrape.xray_exporter up 1`,
		`prometheus.scrape.xray_exporter xray_scrapes_total 3`,
		`prometheus.scrape.xray_exporter xray_traffic_downlink_bytes_total{dimension="inbound", target="vless-hu-cdn"} 1024`,
		`prometheus.scrape.xray_exporter xray_unique_users_by_asn{asn="AS64500"} 2`,
		`prometheus.scrape.xray_exporter xray_up 1`,
	}
	wantVPN = []string{
		`prometheus.scrape.xray up 1`,
		`prometheus.scrape.xray vpn_config{config_cipher="none", config_host="b.example", config_link="vless://a@b.example:443?type=tcp&security=reality#x-1", config_name="x-1", config_port="443", config_protocol="vless", config_security="reality", config_type="tcp", ip="203.0.113.10", machine_id="m1"} 87`,
		`prometheus.scrape.xray vpn_config{config_cipher="none", config_host="b.example", config_link="vless://a@b.example:8080?type=httpupgrade#y-1", config_name="y-1", config_port="8080", config_protocol="vless", config_security="none", config_type="httpupgrade", ip="203.0.113.10", machine_id="m1"} -1`,
	}
)

// lines formats samples as `job name{labels} value`, sorted. It checks the
// donor and instance labels and the timestamp of every sample on the way.
func lines(t *testing.T, ss model.Vector, ts model.Time) []string {
	t.Helper()
	var out []string
	for _, s := range ss {
		m := maps.Clone(s.Metric)
		if m["donor"] != "donor-1" || m["instance"] != "203.0.113.10" || s.Timestamp != ts {
			t.Errorf("%v at %d: wrong donor, instance or time", m, s.Timestamp)
		}
		job := m["job"]
		delete(m, "donor")
		delete(m, "instance")
		delete(m, "job")
		out = append(out, fmt.Sprintf("%s %s %s", job, m, s.Value))
	}
	slices.Sort(out)
	return out
}

func check(t *testing.T, what string, got, want []string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Errorf("%s:\ngot  %s\nwant %s", what, strings.Join(got, "\n     "), strings.Join(want, "\n     "))
	}
}

func TestCollect(t *testing.T) {
	check(t, "node_exporter", lines(t, collect(cfg, "prometheus.scrape.node_exporter", keepNode, nodeText, nil, 1000), 1000), wantNode)
	check(t, "xray_exporter", lines(t, collect(cfg, "prometheus.scrape.xray_exporter", keepExporter, exporterText, nil, 1000), 1000), wantExporter)
	check(t, "vpn_config", lines(t, collect(cfg, "prometheus.scrape.xray", nil, vpnText, nil, 1000), 1000), wantVPN)

	// A failed scrape or parse leaves only up 0, which node_exporter's rules drop.
	check(t, "failed node_exporter", lines(t, collect(cfg, "prometheus.scrape.node_exporter", keepNode, "", io.EOF, 1000), 1000), nil)
	check(t, "failed xray_exporter", lines(t, collect(cfg, "prometheus.scrape.xray_exporter", keepExporter, "", io.EOF, 1000), 1000),
		[]string{"prometheus.scrape.xray_exporter up 0"})
	check(t, "bad vpn_config", lines(t, collect(cfg, "prometheus.scrape.xray", nil, "vpn_config{ 1\n", nil, 1000), 1000),
		[]string{"prometheus.scrape.xray up 0"})
}

func TestParseTypes(t *testing.T) {
	ss, err := parse(`# TYPE a_seconds histogram
a_seconds_bucket{le="0.5"} 1
a_seconds_bucket{le="+Inf"} 2
a_seconds_sum 1.5
a_seconds_count 2
# TYPE b summary
b{quantile="0.9"} 7
b_sum 9
b_count 3
c{x="1"} 4 1234
`, 1000)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, s := range ss {
		got = append(got, fmt.Sprintf("%s %s @%d", s.Metric, s.Value, s.Timestamp))
	}
	slices.Sort(got)
	check(t, "parsed", got, []string{
		`a_seconds_bucket{le="+Inf"} 2 @1000`,
		`a_seconds_bucket{le="0.5"} 1 @1000`,
		`a_seconds_count 2 @1000`,
		`a_seconds_sum 1.5 @1000`,
		`b_count 3 @1000`,
		`b_sum 9 @1000`,
		`b{quantile="0.9"} 7 @1000`,
		`c{x="1"} 4 @1234`,
	})
}

type field struct {
	num protowire.Number
	b   []byte
	v   uint64
}

// fields splits a protobuf message into its fields. allowed lists each field
// as "number:type", and any other field fails the test.
func fields(t *testing.T, b []byte, allowed ...string) []field {
	t.Helper()
	types := map[protowire.Type]string{protowire.BytesType: "bytes", protowire.Fixed64Type: "fixed64", protowire.VarintType: "varint"}
	var out []field
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 || !slices.Contains(allowed, fmt.Sprintf("%d:%s", num, types[typ])) {
			t.Fatalf("unexpected field %d of type %d", num, typ)
		}
		b = b[n:]
		f := field{num: num}
		switch typ {
		case protowire.BytesType:
			f.b, n = protowire.ConsumeBytes(b)
		case protowire.Fixed64Type:
			f.v, n = protowire.ConsumeFixed64(b)
		default:
			f.v, n = protowire.ConsumeVarint(b)
		}
		if n < 0 {
			t.Fatal(protowire.ParseError(n))
		}
		b = b[n:]
		out = append(out, f)
	}
	return out
}

// decode reads a remote write 1.0 WriteRequest back: timeseries = 1;
// TimeSeries labels = 1, samples = 2; Label name = 1, value = 2; Sample
// value = 1 (double), timestamp = 2 (int64).
func decode(t *testing.T, b []byte) model.Vector {
	t.Helper()
	var out model.Vector
	for _, ts := range fields(t, b, "1:bytes") {
		s := &model.Sample{Metric: model.Metric{}}
		var names []model.LabelName
		for _, f := range fields(t, ts.b, "1:bytes", "2:bytes") {
			if f.num == 1 {
				l := fields(t, f.b, "1:bytes", "2:bytes")
				if len(l) != 2 || l[0].num != 1 || l[1].num != 2 {
					t.Fatalf("bad label %v", l)
				}
				names = append(names, model.LabelName(l[0].b))
				s.Metric[model.LabelName(l[0].b)] = model.LabelValue(l[1].b)
				continue
			}
			for _, sf := range fields(t, f.b, "1:fixed64", "2:varint") {
				if sf.num == 1 {
					s.Value = model.SampleValue(math.Float64frombits(sf.v))
				} else {
					s.Timestamp = model.Time(sf.v)
				}
			}
		}
		if !slices.IsSorted(names) {
			t.Errorf("labels not sorted by name: %v", names)
		}
		out = append(out, s)
	}
	return out
}

func TestWriteRequest(t *testing.T) {
	in := model.Vector{
		{Metric: model.Metric{"__name__": "a", "Z": "upper", "b": "x\ny", "job": "j"}, Value: 1.5, Timestamp: 1764000000123},
		{Metric: model.Metric{"__name__": "up"}, Value: 0, Timestamp: 1},
		{Metric: model.Metric{"__name__": "c"}, Value: model.SampleValue(math.Inf(-1)), Timestamp: 2},
	}
	got := decode(t, writeRequest(in))
	if len(got) != len(in) {
		t.Fatalf("got %d series", len(got))
	}
	for i := range in {
		if !got[i].Equal(in[i]) {
			t.Errorf("series %d: got %v, want %v", i, got[i], in[i])
		}
	}
}

func TestPush(t *testing.T) {
	serve := func(text string) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			io.WriteString(w, text)
		}))
	}
	node, exporter := serve(nodeText), serve(exporterText)
	defer node.Close()
	defer exporter.Close()
	var got *http.Request
	var series model.Vector
	status := http.StatusNoContent
	rw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r
		body, _ := io.ReadAll(r.Body)
		b, err := snappy.Decode(nil, body) // the block format, not the stream format
		if err != nil {
			t.Error(err)
		}
		series = decode(t, b)
		w.WriteHeader(status)
		io.WriteString(w, "out of order sample\n")
	}))
	defer rw.Close()

	c := cfg
	c.URL, c.User, c.Password = rw.URL+"/api/prom", "user", "secret"
	before := model.Now()
	n, err := push(context.Background(), c, vpnText, node.URL+"/metrics", exporter.URL+"/scrape")
	if err != nil {
		t.Fatal(err)
	}
	user, pass, _ := got.BasicAuth()
	if got.Method != "POST" || got.URL.Path != "/api/prom/push" || user != "user" || pass != "secret" ||
		got.Header.Get("Content-Encoding") != "snappy" || got.Header.Get("Content-Type") != "application/x-protobuf" ||
		got.Header.Get("X-Prometheus-Remote-Write-Version") != "0.1.0" {
		t.Errorf("got %s %s as %q:%q with headers %v", got.Method, got.URL.Path, user, pass, got.Header)
	}
	if n != len(series) || len(series) == 0 {
		t.Errorf("sent %d samples, decoded %d", n, len(series))
	}
	ts := series[0].Timestamp
	if ts < before || ts > model.Now() {
		t.Errorf("timestamp %d isn't the scrape time", ts)
	}
	check(t, "pushed", lines(t, series, ts), slices.Sorted(slices.Values(slices.Concat(wantNode, wantExporter, wantVPN))))

	// A URL that ends in /push is kept, and a target that's down only costs its up.
	c.URL += "/push"
	node.Close()
	if _, err := push(context.Background(), c, vpnText, node.URL+"/metrics", exporter.URL+"/scrape"); err != nil {
		t.Fatal(err)
	}
	if got.URL.Path != "/api/prom/push" {
		t.Errorf("posted to %s", got.URL.Path)
	}
	check(t, "pushed without node_exporter", lines(t, series, series[0].Timestamp), slices.Sorted(slices.Values(slices.Concat(wantExporter, wantVPN))))

	status = http.StatusBadRequest
	if _, err := push(context.Background(), c, vpnText, node.URL+"/metrics", exporter.URL+"/scrape"); err == nil ||
		!strings.Contains(err.Error(), "400 Bad Request out of order sample") || strings.Contains(err.Error(), "secret") {
		t.Errorf("got %v", err)
	}
	if _, err := push(context.Background(), Config{}, vpnText, "", ""); err == nil {
		t.Error("no error without a URL")
	}
}

func TestFromEnv(t *testing.T) {
	c := FromEnv(env.Env{"ALLOY_REMOTE_WRITE_URL": "https://a/api/prom", "GRAFANA_AGENT_REMOTE_WRITE_URL": "https://b",
		"GRAFANA_AGENT_REMOTE_WRITE_USER": "old-user", "ALLOY_REMOTE_WRITE_PASSWORD": "pw"}, "203.0.113.10")
	want := Config{URL: "https://a/api/prom", User: "old-user", Password: "pw", Donor: "compass", Instance: "203.0.113.10"}
	if c != want {
		t.Errorf("got %+v", c)
	}
}

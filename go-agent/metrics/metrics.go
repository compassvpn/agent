// Package metrics does Alloy's old job: scrape node-exporter and xray-exporter
// on loopback, add the vpn_config gauges, apply metric-forwarder's rules and
// labels, and send it all in one remote write request.
package metrics

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/klauspost/compress/snappy"
	"github.com/prometheus/common/expfmt"
	"github.com/prometheus/common/model"
	"google.golang.org/protobuf/encoding/protowire"

	"github.com/compassvpn/agent/env"
	"github.com/compassvpn/agent/logx"
)

type Config struct {
	URL      string // ALLOY_REMOTE_WRITE_URL, "/push" is appended like metric-forwarder did
	User     string
	Password string
	Donor    string
	Instance string // the public IPv4 address
}

// FromEnv reads metric-forwarder's settings: ALLOY_REMOTE_WRITE_URL, _USER
// and _PASSWORD, each falling back to its GRAFANA_AGENT_REMOTE_WRITE_ name,
// and DONOR.
func FromEnv(e env.Env, instance string) Config {
	rw := func(k string) string {
		return e.Get("ALLOY_REMOTE_WRITE_"+k, e["GRAFANA_AGENT_REMOTE_WRITE_"+k])
	}
	return Config{URL: rw("URL"), User: rw("USER"), Password: rw("PASSWORD"),
		Donor: e.Get("DONOR", "compass"), Instance: instance}
}

// metric-forwarder's relabel rules.
var (
	nodeNames = regexp.MustCompile(`^(?:node_network_receive_bytes_total|node_network_transmit_bytes_total|` +
		`node_cpu_seconds_total|node_memory_MemTotal_bytes|node_memory_MemFree_bytes|node_memory_Cached_bytes|` +
		`node_memory_Buffers_bytes|node_filesystem_size_bytes|node_filesystem_avail_bytes)$`)
	nodeDevices  = regexp.MustCompile(`^(?:veth.*|io|br.*|lo|docker.*)$`)
	exporterDrop = regexp.MustCompile(`^(?:go_.*|xray_memstats_.*|xray_scrape_.*|scrape_.*|promhttp_.*)$`)
)

func keepNode(m model.Metric) bool {
	name := m[model.MetricNameLabel]
	return nodeNames.MatchString(string(name)) && (name != "node_cpu_seconds_total" || m["mode"] == "idle") &&
		!nodeDevices.MatchString(string(m["device"]))
}

func keepExporter(m model.Metric) bool {
	return !exporterDrop.MatchString(string(m[model.MetricNameLabel]))
}

var client = &http.Client{Timeout: 30 * time.Second}

// Push scrapes, relabels and sends one batch. It returns how many samples it sent.
func Push(ctx context.Context, c Config, vpnConfig string) (int, error) {
	return push(ctx, c, vpnConfig,
		fmt.Sprintf("http://127.0.0.1:%d/metrics", env.NodeExporterPort),
		fmt.Sprintf("http://127.0.0.1:%d/scrape", env.XrayExporterPort))
}

func push(ctx context.Context, c Config, vpnConfig, nodeURL, exporterURL string) (int, error) {
	if c.URL == "" {
		return 0, errors.New("no remote write URL")
	}
	now := model.Now()
	node, nodeErr := scrape(ctx, nodeURL)
	exporter, exporterErr := scrape(ctx, exporterURL)
	ss := collect(c, "prometheus.scrape.node_exporter", keepNode, node, nodeErr, now)
	ss = append(ss, collect(c, "prometheus.scrape.xray_exporter", keepExporter, exporter, exporterErr, now)...)
	ss = append(ss, collect(c, "prometheus.scrape.xray", nil, vpnConfig, nil, now)...)

	url := c.URL
	if !strings.HasSuffix(url, "/push") {
		url += "/push"
	}
	req, err := http.NewRequestWithContext(ctx, "POST", url, bytes.NewReader(snappy.Encode(nil, writeRequest(ss))))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Encoding", "snappy")
	req.Header.Set("Content-Type", "application/x-protobuf")
	req.Header.Set("X-Prometheus-Remote-Write-Version", "0.1.0")
	req.SetBasicAuth(c.User, c.Password)
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 200))
		return 0, fmt.Errorf("remote write: %s %s", resp.Status, bytes.TrimSpace(body))
	}
	return len(ss), nil
}

// scrape fetches one target's metrics in the text format.
func scrape(ctx context.Context, url string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %s", resp.Status)
	}
	b, err := io.ReadAll(resp.Body)
	return string(b), err
}

// collect is one scrape and relabel pair of metric-forwarder's Alloy config:
// parse the target's text, add Alloy's up series (0 when the scrape or the
// parse failed), keep what the job's rules keep, then set job, instance and
// donor and drop empty labels. Like in Alloy, the rules see up too, so
// node_exporter's keep rule drops it.
func collect(c Config, job string, keep func(model.Metric) bool, text string, err error, now model.Time) model.Vector {
	var ss model.Vector
	if err == nil {
		ss, err = parse(text, now)
	}
	up := model.SampleValue(1)
	if err != nil {
		logx.Debug("Scrape failed", "job", job, "error", err)
		ss, up = nil, 0
	}
	ss = append(ss, &model.Sample{Metric: model.Metric{model.MetricNameLabel: "up"}, Value: up, Timestamp: now})
	var out model.Vector
	for _, s := range ss {
		if keep != nil && !keep(s.Metric) {
			continue
		}
		s.Metric["job"] = model.LabelValue(job)
		s.Metric["instance"] = model.LabelValue(c.Instance)
		s.Metric["donor"] = model.LabelValue(c.Donor)
		maps.DeleteFunc(s.Metric, func(_ model.LabelName, v model.LabelValue) bool { return v == "" })
		out = append(out, s)
	}
	return out
}

// parse reads the text format into samples, one per series, with histograms
// and summaries split into their _bucket, _sum and _count series.
func parse(text string, now model.Time) (model.Vector, error) {
	p := expfmt.NewTextParser(model.UTF8Validation)
	fams, err := p.TextToMetricFamilies(strings.NewReader(text))
	if err != nil {
		return nil, err
	}
	return expfmt.ExtractSamples(&expfmt.DecodeOptions{Timestamp: now}, slices.Collect(maps.Values(fams))...)
}

// writeRequest encodes remote write 1.0's WriteRequest, one TimeSeries per
// sample with its labels sorted by name.
func writeRequest(ss model.Vector) []byte {
	field := func(b []byte, num protowire.Number, v []byte) []byte {
		return protowire.AppendBytes(protowire.AppendTag(b, num, protowire.BytesType), v)
	}
	var req []byte
	for _, s := range ss {
		var ts []byte
		for _, name := range slices.Sorted(maps.Keys(s.Metric)) {
			ts = field(ts, 1, field(field(nil, 1, []byte(name)), 2, []byte(s.Metric[name])))
		}
		sample := protowire.AppendTag(nil, 1, protowire.Fixed64Type)
		sample = protowire.AppendFixed64(sample, math.Float64bits(float64(s.Value)))
		sample = protowire.AppendTag(sample, 2, protowire.VarintType)
		sample = protowire.AppendVarint(sample, uint64(s.Timestamp))
		req = field(req, 1, field(ts, 2, sample))
	}
	return req
}

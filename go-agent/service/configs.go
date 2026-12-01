package service

import (
	"cmp"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/prometheus/common/expfmt"
	"github.com/prometheus/common/model"

	"github.com/compassvpn/agent/env"
)

// Configs prints the client links with their last test results.
func Configs() error {
	metrics := ""
	c := http.Client{Timeout: 5 * time.Second}
	if resp, err := c.Get(fmt.Sprintf("http://127.0.0.1:%d/metrics", env.MetricsPort)); err == nil {
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		metrics = string(b)
	}
	links, _ := os.ReadFile(env.StateDir + "/links.txt")
	fmt.Print(listing(metrics, string(links)))
	return nil
}

// listing prints each link under its name and result, like agent.sh's
// configs. Before the first test run, the endpoint has no vpn_config samples
// yet, so it lists links.txt as not tested.
func listing(metrics, links string) string {
	var b strings.Builder
	p := expfmt.NewTextParser(model.UTF8Validation)
	fams, _ := p.TextToMetricFamilies(strings.NewReader(metrics))
	for _, m := range fams["vpn_config"].GetMetric() {
		l := map[string]string{}
		for _, lp := range m.GetLabel() {
			l[lp.GetName()] = lp.GetValue()
		}
		result := "-1"
		if v := m.GetGauge().GetValue(); v != -1 {
			result = strconv.FormatFloat(v, 'f', -1, 64) + " ms"
		}
		fmt.Fprintf(&b, "%s (%s)\n%s\n\n", cmp.Or(l["config_name"], "unknown"), result, l["config_link"])
	}
	if b.Len() == 0 {
		for _, link := range strings.Fields(links) {
			_, name, _ := strings.Cut(link, "#")
			if n, err := url.PathUnescape(name); err == nil {
				name = n
			}
			fmt.Fprintf(&b, "%s (not tested yet)\n%s\n\n", cmp.Or(name, "unknown"), link)
		}
	}
	if b.Len() == 0 {
		return "No configs yet, the agent may still be starting\n"
	}
	return "\n" + b.String()
}

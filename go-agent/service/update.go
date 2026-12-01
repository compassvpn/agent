package service

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/compassvpn/agent/env"
	"github.com/compassvpn/agent/logx"
)

const releaseURL = "https://api.github.com/repos/compassvpn/agent/releases/latest"

// Update replaces the binary with the latest release and restarts the agent.
func Update(version string) error {
	if os.Geteuid() != 0 {
		return errors.New("update needs root")
	}
	url := cmp.Or(os.Getenv("COMPASSVPN_UPDATE_URL"), releaseURL)
	// The new binary's start also rewrites the units, in case the release changed them.
	return update(url, version, env.Bin, func() error {
		cmd := exec.Command(env.Bin, "start", env.File)
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		return cmd.Run()
	})
}

// update installs the release at url over bin when it's newer than version,
// then calls restart.
func update(url, version, bin string, restart func() error) error {
	if version == "dev" {
		logx.Info("Development build, not updating")
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	resp, err := get(ctx, url)
	if err != nil {
		return err
	}
	var rel struct {
		Tag    string `json:"tag_name"`
		Assets []struct {
			Name string `json:"name"`
			URL  string `json:"browser_download_url"`
		} `json:"assets"`
	}
	err = json.NewDecoder(resp.Body).Decode(&rel)
	resp.Body.Close()
	if err != nil {
		return fmt.Errorf("read the release: %w", err)
	}
	if !newer(rel.Tag, version) {
		logx.Info("Already up to date", "version", version)
		return nil
	}

	name := "compassvpn-agent-linux-" + runtime.GOARCH
	urls := map[string]string{}
	for _, a := range rel.Assets {
		urls[a.Name] = a.URL
	}
	if urls[name] == "" || urls["checksums.txt"] == "" {
		return fmt.Errorf("release %s lacks %s or checksums.txt", rel.Tag, name)
	}
	if resp, err = get(ctx, urls["checksums.txt"]); err != nil {
		return err
	}
	sums, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		return err
	}
	want := checksum(string(sums), name)
	if want == "" {
		return fmt.Errorf("checksums.txt of %s has no %s", rel.Tag, name)
	}

	logx.Info("Updating", "from", version, "to", rel.Tag)
	if resp, err = get(ctx, urls[name]); err != nil {
		return err
	}
	defer resp.Body.Close()
	tmp := bin + ".new"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	h := sha256.New()
	_, err = io.Copy(io.MultiWriter(f, h), resp.Body)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if got := hex.EncodeToString(h.Sum(nil)); err == nil && got != want {
		err = fmt.Errorf("checksum mismatch for %s %s: got %s, want %s", name, rel.Tag, got, want)
	}
	if err == nil {
		err = os.Chmod(tmp, 0o755)
	}
	if err == nil {
		err = os.Rename(tmp, bin)
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	logx.Info("Updated, restarting", "version", rel.Tag)
	return restart()
}

func get(ctx context.Context, url string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	return resp, nil
}

// newer reports whether tag is a later semver than version, comparing the
// numbers as numbers. A release beats its own pre-releases. Anything that
// isn't vX.Y.Z, such as "dev", never counts as newer or older.
func newer(tag, version string) bool {
	t, tPre, ok1 := semver(tag)
	v, vPre, ok2 := semver(version)
	if !ok1 || !ok2 {
		return false
	}
	if c := slices.Compare(t, v); c != 0 {
		return c > 0
	}
	return tPre == "" && vPre != ""
}

func semver(s string) (nums []int, pre string, ok bool) {
	s, _, _ = strings.Cut(strings.TrimPrefix(s, "v"), "+")
	s, pre, _ = strings.Cut(s, "-")
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return nil, "", false
	}
	for _, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return nil, "", false
		}
		nums = append(nums, n)
	}
	return nums, pre, true
}

// checksum finds name's hash in sha256sum output, which marks binary mode
// with a * before the name.
func checksum(sums, name string) string {
	for _, line := range strings.Split(sums, "\n") {
		if f := strings.Fields(line); len(f) == 2 && strings.TrimPrefix(f[1], "*") == name {
			return strings.ToLower(f[0])
		}
	}
	return ""
}

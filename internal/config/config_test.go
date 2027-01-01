package config

import (
	"flag"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestConfigFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "site.json")
	if err := os.WriteFile(path, []byte(`{
		"root":"site", "gzip":false, "spa":true, "rate":42,
		"proxy-strip":true, "watch":true, "https":true,
		"proxy":["/app/=http://localhost:3000", "/img/=http://localhost:3001"],
		"rewrite":["^/old$=/new", "^/blog$=/news"], "lb-health-interval":"7s"
	}`), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"defaults", []string{"-config", path}},
		{"overrides", []string{"dist", "-spa=false", "-watch=false", "--config", path, "-rate", "0", "-rewrite", "one", "-rewrite", "two"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var cfg Config
			var rewrites MultiFlag
			fs := flag.NewFlagSet("test", flag.ContinueOnError)
			configPath := fs.String("config", "", "")
			fs.BoolVar(&cfg.SPAMode, "spa", false, "")
			fs.BoolVar(&cfg.Watch, "watch", false, "")
			fs.Float64Var(&cfg.RatePerSec, "rate", 0, "")
			fs.Var(&rewrites, "rewrite", "")
			if err := fs.Parse(ReorderArgsForStdlibFlag(tc.args)); err != nil {
				t.Fatal(err)
			}
			cfg.EnableCompression = true
			cfg.LogFormat = "text"
			cfg.RewriteSpecs = rewrites
			if err := ApplyConfigFile(*configPath, fs, &cfg); err != nil {
				t.Fatal(err)
			}
			want := Config{
				RootDir:          "site",
				SPAMode:          true,
				ProxyStrip:       true,
				Watch:            true,
				HTTPS:            true,
				RatePerSec:       42,
				LogFormat:        "text",
				LBHealthInterval: 7 * time.Second,
				ProxyRules:       []string{"/app/=http://localhost:3000", "/img/=http://localhost:3001"},
				RewriteSpecs:     []string{"^/old$=/new", "^/blog$=/news"},
			}
			if tc.name == "overrides" {
				want.RootDir = "dist"
				want.SPAMode = false
				want.Watch = false
				want.RatePerSec = 0
				want.RewriteSpecs = []string{"one", "two"}
			}
			if !reflect.DeepEqual(cfg, want) {
				t.Fatalf("got %+v, want %+v", cfg, want)
			}
		})
	}
}

func TestInvalidConfigFile(t *testing.T) {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	path := filepath.Join(t.TempDir(), "config.json")
	if err := ApplyConfigFile(path, fs, &Config{}); !os.IsNotExist(err) {
		t.Fatalf("expected file error, got %v", err)
	}
	for _, input := range []string{
		`{"unknown-field":[]}`, `{"spa":"yes"}`, `{"lb-health-interval":"soon"}`,
		`{"proxy":"single"}`, `{"environ":[]}`, `null`, `[]`, `{} {}`, `{} trailing`, `{`,
	} {
		if err := os.WriteFile(path, []byte(input), 0600); err != nil {
			t.Fatal(err)
		}
		err := ApplyConfigFile(path, fs, &Config{})
		if err == nil || (strings.Contains(input, "unknown-field") && !strings.Contains(err.Error(), "unknown-field")) {
			t.Errorf("config %q: expected useful error, got %v", input, err)
		}
	}
}

func TestOptionRegistryReadmeAndFlagParity(t *testing.T) {
	readmeBytes, err := os.ReadFile(filepath.Join("..", "..", "README.md"))
	if err != nil {
		t.Fatalf("read README.md: %v", err)
	}
	readme := string(readmeBytes)

	var bound BoundServerFlags
	fs := flag.NewFlagSet("parity", flag.ContinueOnError)
	RegisterServerFlags(fs, &bound)

	for _, key := range KnownJSONKeys() {
		if !strings.Contains(readme, "`"+key+"`") {
			t.Errorf("option %q in ServerOptions is missing from README.md", key)
		}
		if key != "sites" && fs.Lookup(key) == nil {
			t.Errorf("option %q in ServerOptions was not registered as CLI flag -%s", key, key)
		}
	}
}

package server

import (
	"testing"

	"github.com/lwangapatrick/zerven/v2/internal/config"
)

func TestUnifiedCompileServerPlanParityBetweenInspectAndRuntime(t *testing.T) {
	validRoot := t.TempDir()
	writeTestFile(t, validRoot, "index.html", "<h1>ok</h1>")

	cases := []struct {
		name    string
		cfg     config.Config
		wantErr bool
	}{
		{
			name:    "valid single site",
			cfg:     config.Config{RootDir: validRoot, SPAMode: true, Quiet: true},
			wantErr: false,
		},
		{
			name: "rootless vhost without proxy or rewrite rejected identically",
			cfg: config.Config{
				Sites: map[string]config.Config{
					"empty.example.com": {},
				},
			},
			wantErr: true,
		},
		{
			name: "proxy-only vhost accepted identically",
			cfg: config.Config{
				Sites: map[string]config.Config{
					"api.example.com": {
						ProxyRules: []string{"/api/=http://127.0.0.1:8081"},
					},
				},
			},
			wantErr: false,
		},
		{
			name: "per-site listener-only https rejected identically",
			cfg: config.Config{
				Sites: map[string]config.Config{
					"app.example.com": {
						RootDir: validRoot,
						HTTPS:   true,
					},
				},
			},
			wantErr: true,
		},
		{
			name: "duplicate wildcard vhost rejected identically",
			cfg: config.Config{
				Sites: map[string]config.Config{
					"*.example.com":  {RootDir: validRoot},
					"*.EXAMPLE.com.": {RootDir: validRoot},
				},
			},
			wantErr: true,
		},
		{
			name: "unsafe env-prefix rejected identically",
			cfg: config.Config{
				RootDir:   validRoot,
				EnvPrefix: "AWS_",
			},
			wantErr: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, inspectErr := config.InspectConfig(tc.cfg)
			rt, runtimeErr := NewServerRuntime(tc.cfg)
			if rt != nil {
				defer rt.Close()
			}
			if (inspectErr != nil) != tc.wantErr {
				t.Fatalf("InspectConfig err=%v, wantErr=%v", inspectErr, tc.wantErr)
			}
			if (runtimeErr != nil) != tc.wantErr {
				t.Fatalf("NewServerRuntime err=%v, wantErr=%v", runtimeErr, tc.wantErr)
			}
		})
	}
}

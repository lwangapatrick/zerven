package scaffold

import (
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lwangapatrick/zerven/v2/internal/config"
	"github.com/lwangapatrick/zerven/v2/internal/version"
)

func writeTestFile(t *testing.T, root, rel, content string) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestInitFrameworkDetectionAndConfigCompatibility(t *testing.T) {
	cases := []struct {
		name          string
		pkgJSON       string
		extraDir      string
		wantFramework string
		wantOutDir    string
		wantSPA       bool
		wantEnvPrefix string
	}{
		{
			name:          "vite react spa",
			pkgJSON:       `{"devDependencies":{"vite":"^6.0.0"},"dependencies":{"react":"^19.0.0"}}`,
			wantFramework: "Vite SPA",
			wantOutDir:    "dist",
			wantSPA:       true,
			wantEnvPrefix: "VITE_",
		},
		{
			name:          "nextjs static export",
			pkgJSON:       `{"dependencies":{"next":"^15.0.0","react":"^19.0.0"}}`,
			wantFramework: "Next.js (Static Export)",
			wantOutDir:    "out",
			wantSPA:       true,
			wantEnvPrefix: "NEXT_PUBLIC_",
		},
		{
			name:          "astro site",
			pkgJSON:       `{"dependencies":{"astro":"^5.0.0"}}`,
			wantFramework: "Astro",
			wantOutDir:    "dist",
			wantSPA:       false,
			wantEnvPrefix: "PUBLIC_",
		},
		{
			name:          "pure static html with public folder",
			pkgJSON:       "",
			extraDir:      "public",
			wantFramework: "Static HTML",
			wantOutDir:    "public",
			wantSPA:       false,
			wantEnvPrefix: "PUBLIC_",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if tc.pkgJSON != "" {
				writeTestFile(t, dir, "package.json", tc.pkgJSON)
			}
			if tc.extraDir != "" {
				if err := os.MkdirAll(filepath.Join(dir, tc.extraDir), 0o755); err != nil {
					t.Fatal(err)
				}
			}

			res, err := RunInit(dir, false)
			if err != nil {
				t.Fatalf("RunInit: %v", err)
			}
			if res.Framework != tc.wantFramework || res.OutputDir != tc.wantOutDir || res.SPAMode != tc.wantSPA || res.EnvPrefix != tc.wantEnvPrefix {
				t.Fatalf("unexpected detection: %+v", res)
			}
			if len(res.Created) != 3 || len(res.Skipped) != 0 {
				t.Fatalf("expected 3 created files, got created=%v skipped=%v", res.Created, res.Skipped)
			}

			var parsed config.Config
			fs := flag.NewFlagSet("test", flag.ContinueOnError)
			if err := config.ApplyConfigFile(filepath.Join(dir, "zerven.json"), fs, &parsed); err != nil {
				t.Fatalf("generated zerven.json rejected by ApplyConfigFile: %v", err)
			}
			if parsed.RootDir != "/srv/www" || parsed.SPAMode != tc.wantSPA || parsed.EnvPrefix != tc.wantEnvPrefix || parsed.LogFormat != "json" {
				t.Fatalf("unexpected parsed zerven.json: %+v", parsed)
			}

			dockerfileBytes, err := os.ReadFile(filepath.Join(dir, "Dockerfile"))
			if err != nil {
				t.Fatal(err)
			}
			df := string(dockerfileBytes)
			if !strings.Contains(df, "FROM scratch") || !strings.Contains(df, "USER 65532:65532") || !strings.Contains(df, "chmod -R a+rX ") || !strings.Contains(df, "FROM ghcr.io/lwangapatrick/zerven:v"+version.Version+" AS zerven-bin") {
				t.Fatalf("Dockerfile missing FROM scratch, pinned tag, or world-read chmod hardening:\n%s", df)
			}
			if tc.pkgJSON != "" && !strings.Contains(df, "/app/"+tc.wantOutDir) {
				t.Fatalf("Node Dockerfile missing output dir %s:\n%s", tc.wantOutDir, df)
			}

			writeTestFile(t, dir, "Dockerfile", "# custom user Dockerfile\n")
			resSkip, err := RunInit(dir, false)
			if err != nil {
				t.Fatalf("second RunInit(force=false): %v", err)
			}
			if len(resSkip.Created) != 0 || len(resSkip.Skipped) != 3 {
				t.Fatalf("expected 3 skipped files on force=false, got created=%v skipped=%v", resSkip.Created, resSkip.Skipped)
			}
			customCheck, _ := os.ReadFile(filepath.Join(dir, "Dockerfile"))
			if string(customCheck) != "# custom user Dockerfile\n" {
				t.Fatal("RunInit(force=false) overwrote existing Dockerfile!")
			}

			resForce, err := RunInit(dir, true)
			if err != nil {
				t.Fatalf("RunInit(force=true): %v", err)
			}
			if len(resForce.Created) != 3 {
				t.Fatalf("expected 3 overwritten files on force=true, got %v", resForce.Created)
			}
		})
	}
}

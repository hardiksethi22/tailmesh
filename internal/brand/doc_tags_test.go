package brand

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var dockerSemverPatRe = regexp.MustCompile(`type=semver,pattern=\{\{version\}\}`)

func checkDocRefs(version string, dockerWorkflow string, docName string, doc string) []string {
	imageRefRe := regexp.MustCompile(regexp.QuoteMeta(ImageSlug) + `:([A-Za-z0-9._-]+)`)
	releaseTagURLRe := regexp.MustCompile(regexp.QuoteMeta(strings.TrimPrefix(ModulePath, "github.com/")) + `/releases/(?:tag|download)/([A-Za-z0-9._-]+)`)
	goInstallVerRe := regexp.MustCompile(regexp.QuoteMeta(ModulePath) + `/cmd/` + regexp.QuoteMeta(BinaryName) + `@([A-Za-z0-9._-]+)`)
	releaseArchiveRe := regexp.MustCompile(regexp.QuoteMeta(BinaryName) + `_([0-9]+\.[0-9]+\.[0-9]+)_`)

	var errs []string
	if !dockerSemverPatRe.MatchString(dockerWorkflow) {
		errs = append(errs, "docker.yml no longer publishes semver tag {{version}} (no v prefix); update checkDocRefs to match")
	}
	parts := strings.Split(version, ".")
	majorMinor := version
	if len(parts) >= 2 {
		majorMinor = parts[0] + "." + parts[1]
	}
	wantTag := "v" + version

	for _, m := range imageRefRe.FindAllStringSubmatch(doc, -1) {
		tag := m[1]
		if tag != version && tag != majorMinor && tag != "latest" {
			errs = append(errs, fmt.Sprintf("%s references image tag %q, want %q (no v prefix), %q, or \"latest\"", docName, tag, version, majorMinor))
		}
	}
	for _, m := range releaseTagURLRe.FindAllStringSubmatch(doc, -1) {
		if m[1] != wantTag {
			errs = append(errs, fmt.Sprintf("%s references release tag %q, want %q", docName, m[1], wantTag))
		}
	}
	for _, m := range goInstallVerRe.FindAllStringSubmatch(doc, -1) {
		if m[1] != wantTag {
			errs = append(errs, fmt.Sprintf("%s references go install version %q, want %q", docName, m[1], wantTag))
		}
	}
	for _, m := range releaseArchiveRe.FindAllStringSubmatch(doc, -1) {
		if m[1] != version {
			errs = append(errs, fmt.Sprintf("%s references archive version %q, want %q", docName, m[1], version))
		}
	}
	return errs
}

func TestDocRefsRejectMismatchedTags(t *testing.T) {
	dockerYAML := "tags: |\n  type=semver,pattern={{version}}\n"
	badDoc := strings.Join([]string{
		"docker run ghcr.io/hardiksethi22/tailmesh:v0.2.2",
		"docker run ghcr.io/hardiksethi22/tailmesh:0.2.1",
		"https://github.com/hardiksethi22/tailmesh/releases/tag/v0.2.1",
		"go install github.com/hardiksethi22/tailmesh/cmd/tailmesh@0.2.2",
		"tailmesh_0.2.1_linux_amd64.tar.gz",
	}, "\n")

	errs := checkDocRefs("0.2.2", dockerYAML, "bad.md", badDoc)
	if len(errs) != 5 {
		t.Fatalf("expected 5 errors for synthetic bad doc, got %d: %v", len(errs), errs)
	}
}

func TestPublishedImageAndReleaseTagsMatchDocs(t *testing.T) {
	root := filepath.Join("..", "..")
	dockerBytes, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "docker.yml"))
	if err != nil {
		t.Fatalf("read docker.yml: %v", err)
	}
	for _, rel := range []string{"README.md", filepath.Join("docs", "deploy-oci.md"), "docker-compose.yml"} {
		data, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		if errs := checkDocRefs(Version, string(dockerBytes), rel, string(data)); len(errs) > 0 {
			for _, msg := range errs {
				t.Error(msg)
			}
		}
	}
}

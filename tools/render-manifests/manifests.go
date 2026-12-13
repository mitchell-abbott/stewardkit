package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
)

const defaultRepo = "mitchell-abbott/stewardkit"

var (
	semverRe = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
	repoRe   = regexp.MustCompile(`^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$`)
	sha256Re = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// ArchiveSpec identifies one expected platform release archive.
type ArchiveSpec struct {
	OS   string
	Arch string
	Ext  string
}

var expectedArchiveSpecs = []ArchiveSpec{
	{OS: "darwin", Arch: "amd64", Ext: "tar.gz"},
	{OS: "darwin", Arch: "arm64", Ext: "tar.gz"},
	{OS: "linux", Arch: "amd64", Ext: "tar.gz"},
	{OS: "linux", Arch: "arm64", Ext: "tar.gz"},
	{OS: "windows", Arch: "amd64", Ext: "zip"},
	{OS: "windows", Arch: "arm64", Ext: "zip"},
}

// ValidateSemVer ensures raw is a strict MAJOR.MINOR.PATCH string.
func ValidateSemVer(raw string) error {
	if !semverRe.MatchString(raw) {
		return fmt.Errorf("invalid SemVer %q: expected strict MAJOR.MINOR.PATCH without leading zeros", raw)
	}
	return nil
}

// ValidateRepo ensures raw is a safe GitHub owner/name slug without traversal segments.
func ValidateRepo(raw string) (owner, name string, err error) {
	if !repoRe.MatchString(raw) {
		return "", "", fmt.Errorf("invalid --repo %q: expected owner/name matching ^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$", raw)
	}
	parts := strings.SplitN(raw, "/", 2)
	owner, name = parts[0], parts[1]
	if owner == "." || owner == ".." || name == "." || name == ".." {
		return "", "", fmt.Errorf("invalid --repo %q: path traversal segments are forbidden", raw)
	}
	return owner, name, nil
}

// ArchiveFilename returns the canonical Go release archive name for a target OS/arch.
func ArchiveFilename(version, goos, goarch, ext string) string {
	return fmt.Sprintf("stewardkit_%s_%s_%s.%s", version, goos, goarch, ext)
}

// ExpectedArchiveNames returns the 6 expected archive filenames in sorted order.
func ExpectedArchiveNames(version string) []string {
	names := make([]string, 0, len(expectedArchiveSpecs))
	for _, spec := range expectedArchiveSpecs {
		names = append(names, ArchiveFilename(version, spec.OS, spec.Arch, spec.Ext))
	}
	sort.Strings(names)
	return names
}

// HashDistArchives verifies distDir contains the exact 6 regular non-symlink,
// non-empty archives for version and returns a filename -> lowercase SHA-256 map.
func HashDistArchives(distDir, version string) (map[string]string, error) {
	if err := ValidateSemVer(version); err != nil {
		return nil, err
	}
	if strings.TrimSpace(distDir) == "" {
		return nil, errors.New("--dist-dir is required")
	}

	resolvedDist, err := fsutil.ResolveDirStrictCycles(distDir)
	if err != nil {
		return nil, fmt.Errorf("invalid --dist-dir %q: %w", distDir, err)
	}
	distInfo, err := os.Stat(resolvedDist)
	if err != nil || !distInfo.IsDir() {
		return nil, fmt.Errorf("--dist-dir is not a directory: %q", distDir)
	}

	entries, err := os.ReadDir(resolvedDist)
	if err != nil {
		return nil, fmt.Errorf("read --dist-dir %q: %w", distDir, err)
	}

	expectedNames := ExpectedArchiveNames(version)
	expectedSet := make(map[string]struct{}, len(expectedNames))
	for _, name := range expectedNames {
		expectedSet[name] = struct{}{}
	}

	actualSet := make(map[string]struct{}, len(entries))
	var unexpected []string
	for _, ent := range entries {
		name := ent.Name()
		actualSet[name] = struct{}{}
		if _, ok := expectedSet[name]; !ok {
			unexpected = append(unexpected, name)
		}
	}
	var missing []string
	for _, name := range expectedNames {
		if _, ok := actualSet[name]; !ok {
			missing = append(missing, name)
		}
	}
	sort.Strings(missing)
	sort.Strings(unexpected)
	if len(missing) > 0 || len(unexpected) > 0 {
		var parts []string
		if len(missing) > 0 {
			parts = append(parts, fmt.Sprintf("missing=%v", missing))
		}
		if len(unexpected) > 0 {
			parts = append(parts, fmt.Sprintf("unexpected=%v", unexpected))
		}
		return nil, fmt.Errorf("dist directory %q does not contain exact 6 archives for v%s (%s)", distDir, version, strings.Join(parts, "; "))
	}

	rootHandle, err := os.OpenRoot(resolvedDist)
	if err != nil {
		return nil, fmt.Errorf("open dist root %q: %w", distDir, err)
	}
	defer rootHandle.Close()

	digests := make(map[string]string, len(expectedNames))
	for _, name := range expectedNames {
		linfo, err := rootHandle.Lstat(name)
		if err != nil {
			return nil, fmt.Errorf("stat archive %s: %w", name, err)
		}
		if linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() {
			return nil, fmt.Errorf("archive %s must be a regular non-symlink file", name)
		}

		f, err := fsutil.OpenInRoot(resolvedDist, name)
		if err != nil {
			return nil, fmt.Errorf("open archive %s: %w", name, err)
		}
		finfo, statErr := f.Stat()
		if statErr != nil {
			_ = f.Close()
			return nil, fmt.Errorf("fstat archive %s: %w", name, statErr)
		}
		if finfo.Size() == 0 {
			_ = f.Close()
			return nil, fmt.Errorf("archive %s is empty (0 bytes)", name)
		}

		h := sha256.New()
		n, copyErr := io.Copy(h, f)
		closeErr := f.Close()
		if copyErr != nil {
			return nil, fmt.Errorf("hash archive %s: %w", name, copyErr)
		}
		if closeErr != nil {
			return nil, fmt.Errorf("close archive %s: %w", name, closeErr)
		}
		if n == 0 {
			return nil, fmt.Errorf("archive %s is empty (0 bytes)", name)
		}

		digest := hex.EncodeToString(h.Sum(nil))
		if !sha256Re.MatchString(digest) {
			return nil, fmt.Errorf("invalid SHA-256 digest computed for %s", name)
		}
		digests[name] = digest
	}

	return digests, nil
}

// RenderChecksums renders a standard sha256sum file sorted by filename.
func RenderChecksums(version string, digests map[string]string) (string, error) {
	if err := ValidateSemVer(version); err != nil {
		return "", err
	}
	names := ExpectedArchiveNames(version)
	var b strings.Builder
	for _, name := range names {
		sha, ok := digests[name]
		if !ok || !sha256Re.MatchString(sha) {
			return "", fmt.Errorf("missing or invalid SHA-256 digest for %s", name)
		}
		fmt.Fprintf(&b, "%s  %s\n", sha, name)
	}
	return b.String(), nil
}

// RenderHomebrewFormula renders a zero-Python binary Homebrew Formula for macOS & Linux (arm64 + amd64).
func RenderHomebrewFormula(version, repo string, digests map[string]string) (string, error) {
	if err := ValidateSemVer(version); err != nil {
		return "", err
	}
	if _, _, err := ValidateRepo(repo); err != nil {
		return "", err
	}

	darwinArmName := ArchiveFilename(version, "darwin", "arm64", "tar.gz")
	darwinAmdName := ArchiveFilename(version, "darwin", "amd64", "tar.gz")
	linuxArmName := ArchiveFilename(version, "linux", "arm64", "tar.gz")
	linuxAmdName := ArchiveFilename(version, "linux", "amd64", "tar.gz")

	reqArchives := []string{darwinArmName, darwinAmdName, linuxArmName, linuxAmdName}
	for _, name := range reqArchives {
		if !sha256Re.MatchString(digests[name]) {
			return "", fmt.Errorf("missing or invalid SHA-256 digest for %s", name)
		}
	}

	baseURL := fmt.Sprintf("https://github.com/%s/releases/download/v%s", repo, version)

	var b strings.Builder
	fmt.Fprintf(&b, "class Stewardkit < Formula\n")
	fmt.Fprintf(&b, "  desc \"Multi-harness specialist orchestration, quality bar, and review sweeps\"\n")
	fmt.Fprintf(&b, "  homepage \"https://github.com/%s\"\n", repo)
	fmt.Fprintf(&b, "  version \"%s\"\n", version)
	fmt.Fprintf(&b, "  license \"MIT\"\n")
	fmt.Fprintf(&b, "\n")
	fmt.Fprintf(&b, "  on_macos do\n")
	fmt.Fprintf(&b, "    on_arm do\n")
	fmt.Fprintf(&b, "      url \"%s/%s\"\n", baseURL, darwinArmName)
	fmt.Fprintf(&b, "      sha256 \"%s\"\n", digests[darwinArmName])
	fmt.Fprintf(&b, "    end\n")
	fmt.Fprintf(&b, "    on_intel do\n")
	fmt.Fprintf(&b, "      url \"%s/%s\"\n", baseURL, darwinAmdName)
	fmt.Fprintf(&b, "      sha256 \"%s\"\n", digests[darwinAmdName])
	fmt.Fprintf(&b, "    end\n")
	fmt.Fprintf(&b, "  end\n")
	fmt.Fprintf(&b, "\n")
	fmt.Fprintf(&b, "  on_linux do\n")
	fmt.Fprintf(&b, "    on_arm do\n")
	fmt.Fprintf(&b, "      url \"%s/%s\"\n", baseURL, linuxArmName)
	fmt.Fprintf(&b, "      sha256 \"%s\"\n", digests[linuxArmName])
	fmt.Fprintf(&b, "    end\n")
	fmt.Fprintf(&b, "    on_intel do\n")
	fmt.Fprintf(&b, "      url \"%s/%s\"\n", baseURL, linuxAmdName)
	fmt.Fprintf(&b, "      sha256 \"%s\"\n", digests[linuxAmdName])
	fmt.Fprintf(&b, "    end\n")
	fmt.Fprintf(&b, "  end\n")
	fmt.Fprintf(&b, "\n")
	fmt.Fprintf(&b, "  def install\n")
	fmt.Fprintf(&b, "    bin.install \"stewardkit\"\n")
	fmt.Fprintf(&b, "  end\n")
	fmt.Fprintf(&b, "\n")
	fmt.Fprintf(&b, "  test do\n")
	fmt.Fprintf(&b, "    assert_equal \"stewardkit #{version}\", shell_output(\"#{bin}/stewardkit --version\").strip\n")
	fmt.Fprintf(&b, "    home_dir = testpath/\"home\"\n")
	fmt.Fprintf(&b, "    home_dir.mkpath\n")
	fmt.Fprintf(&b, "    output = shell_output(\"#{bin}/stewardkit config --home #{home_dir} --json\")\n")
	fmt.Fprintf(&b, "    assert_match '\"mode\": \"global\"', output\n")
	fmt.Fprintf(&b, "    assert_match '\"profile\": \"standard\"', output\n")
	fmt.Fprintf(&b, "  end\n")
	fmt.Fprintf(&b, "end\n")
	return b.String(), nil
}

// WingetManifests holds the 3 rendered Winget 1.6.0 manifest files.
type WingetManifests struct {
	VersionYAML   string
	InstallerYAML string
	LocaleYAML    string
}

const (
	wingetVersionFilename   = "mitchell-abbott.stewardkit.yaml"
	wingetInstallerFilename = "mitchell-abbott.stewardkit.installer.yaml"
	wingetLocaleFilename    = "mitchell-abbott.stewardkit.locale.en-US.yaml"
)

// RenderWingetManifests renders the complete Winget 1.6.0 multi-arch (x64 + arm64) portable manifest set.
func RenderWingetManifests(version, repo string, digests map[string]string) (WingetManifests, error) {
	if err := ValidateSemVer(version); err != nil {
		return WingetManifests{}, err
	}
	owner, _, err := ValidateRepo(repo)
	if err != nil {
		return WingetManifests{}, err
	}

	winAmdName := ArchiveFilename(version, "windows", "amd64", "zip")
	winArmName := ArchiveFilename(version, "windows", "arm64", "zip")
	winAmdSHA := digests[winAmdName]
	winArmSHA := digests[winArmName]
	if !sha256Re.MatchString(winAmdSHA) {
		return WingetManifests{}, fmt.Errorf("missing or invalid SHA-256 digest for %s", winAmdName)
	}
	if !sha256Re.MatchString(winArmSHA) {
		return WingetManifests{}, fmt.Errorf("missing or invalid SHA-256 digest for %s", winArmName)
	}

	baseURL := fmt.Sprintf("https://github.com/%s/releases/download/v%s", repo, version)

	versionYAML := fmt.Sprintf(`# yaml-language-server: $schema=https://aka.ms/winget-manifest.version.1.6.0.schema.json
PackageIdentifier: mitchell-abbott.stewardkit
PackageVersion: %s
DefaultLocale: en-US
ManifestType: version
ManifestVersion: 1.6.0
`, version)

	installerYAML := fmt.Sprintf(`# yaml-language-server: $schema=https://aka.ms/winget-manifest.installer.1.6.0.schema.json
PackageIdentifier: mitchell-abbott.stewardkit
PackageVersion: %s
InstallerType: zip
NestedInstallerType: portable
NestedInstallerFiles:
  - RelativeFilePath: stewardkit.exe
    PortableCommandAlias: stewardkit
Installers:
  - Architecture: x64
    InstallerUrl: %s/%s
    InstallerSha256: %s
  - Architecture: arm64
    InstallerUrl: %s/%s
    InstallerSha256: %s
ManifestType: installer
ManifestVersion: 1.6.0
`,
		version,
		baseURL, winAmdName, strings.ToUpper(winAmdSHA),
		baseURL, winArmName, strings.ToUpper(winArmSHA),
	)

	localeYAML := fmt.Sprintf(`# yaml-language-server: $schema=https://aka.ms/winget-manifest.defaultLocale.1.6.0.schema.json
PackageIdentifier: mitchell-abbott.stewardkit
PackageVersion: %s
PackageLocale: en-US
Publisher: Mitchell Abbott
PublisherUrl: https://github.com/%s
PublisherSupportUrl: https://github.com/%s/issues
PackageName: StewardKit
PackageUrl: https://github.com/%s
License: MIT
LicenseUrl: https://github.com/%s/blob/v%s/LICENSE
ShortDescription: Multi-harness specialist orchestration, quality bar, and review sweeps
Moniker: stewardkit
Tags:
  - cli
  - code-review
  - developer-tools
  - orchestration
  - workflow
ReleaseNotesUrl: https://github.com/%s/releases/tag/v%s
ManifestType: defaultLocale
ManifestVersion: 1.6.0
`, version, owner, repo, repo, repo, version, repo, version)

	return WingetManifests{
		VersionYAML:   versionYAML,
		InstallerYAML: installerYAML,
		LocaleYAML:    localeYAML,
	}, nil
}

// RenderOptions configures RenderAll.
type RenderOptions struct {
	Version      string
	Repo         string
	DistDir      string
	ChecksumsOut string
	HomebrewOut  string
	WingetDir    string
}

// RenderOutputs lists paths generated by RenderAll.
type RenderOutputs struct {
	Checksums   string   `json:"checksums,omitempty"`
	Homebrew    string   `json:"homebrew,omitempty"`
	WingetFiles []string `json:"winget_files,omitempty"`
}

// RenderResult is the structured summary returned by RenderAll.
type RenderResult struct {
	OK       bool              `json:"ok"`
	Version  string            `json:"version"`
	Repo     string            `json:"repo"`
	Archives map[string]string `json:"archives"`
	Outputs  RenderOutputs     `json:"outputs"`
}

func isPathSep(b byte) bool {
	return b == '/' || b == '\\'
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z')
}

// trimTrailingSeparators strips trailing '/' and '\' path separators from raw
// while preserving bare roots ("/", "C:\", "//server/share/", "\\server\share\").
func trimTrailingSeparators(raw string) string {
	if raw == "" {
		return ""
	}

	// Preserve Windows drive root (e.g. "C:\", "C:/", "C:\\\").
	if len(raw) >= 3 && isASCIIAlpha(raw[0]) && raw[1] == ':' && isPathSep(raw[2]) {
		end := len(raw)
		for end > 3 && isPathSep(raw[end-1]) {
			end--
		}
		return raw[:end]
	}

	// Preserve UNC share root (e.g. "\\server\share\", "\\server\share\\").
	// Only match leading backslashes so POSIX paths like "//tmp/link/" still
	// have their trailing slash stripped before Lstat.
	if strings.HasPrefix(raw, `\\`) {
		i := 2
		for i < len(raw) && isPathSep(raw[i]) {
			i++
		}
		hostStart := i
		for i < len(raw) && !isPathSep(raw[i]) {
			i++
		}
		hostEnd := i
		for i < len(raw) && isPathSep(raw[i]) {
			i++
		}
		shareStart := i
		for i < len(raw) && !isPathSep(raw[i]) {
			i++
		}
		shareEnd := i
		if hostEnd > hostStart && shareEnd > shareStart && shareEnd < len(raw) && isPathSep(raw[shareEnd]) {
			minLen := shareEnd + 1
			end := len(raw)
			for end > minLen && isPathSep(raw[end-1]) {
				end--
			}
			return raw[:end]
		}
	}

	// Preserve bare root ("/" or "\").
	end := len(raw)
	for end > 1 && isPathSep(raw[end-1]) {
		end--
	}
	return raw[:end]
}

// RenderAll validates all 6 archives, computes digests, and atomically writes all requested manifests.
func RenderAll(opts RenderOptions) (RenderResult, error) {
	if opts.Repo == "" {
		opts.Repo = defaultRepo
	}
	if err := ValidateSemVer(opts.Version); err != nil {
		return RenderResult{}, err
	}
	if _, _, err := ValidateRepo(opts.Repo); err != nil {
		return RenderResult{}, err
	}

	digests, err := HashDistArchives(opts.DistDir, opts.Version)
	if err != nil {
		return RenderResult{}, err
	}

	var checksumsText string
	if opts.ChecksumsOut != "" {
		checksumsText, err = RenderChecksums(opts.Version, digests)
		if err != nil {
			return RenderResult{}, err
		}
	}

	var homebrewText string
	if opts.HomebrewOut != "" {
		homebrewText, err = RenderHomebrewFormula(opts.Version, opts.Repo, digests)
		if err != nil {
			return RenderResult{}, err
		}
	}

	var winget WingetManifests
	if opts.WingetDir != "" {
		winget, err = RenderWingetManifests(opts.Version, opts.Repo, digests)
		if err != nil {
			return RenderResult{}, err
		}
	}

	outputs := RenderOutputs{}

	if opts.ChecksumsOut != "" {
		if err := fsutil.WriteFileAtomic(opts.ChecksumsOut, []byte(checksumsText), 0o644); err != nil {
			return RenderResult{}, fmt.Errorf("write checksums %q: %w", opts.ChecksumsOut, err)
		}
		outputs.Checksums = opts.ChecksumsOut
	}

	if opts.HomebrewOut != "" {
		if err := fsutil.WriteFileAtomic(opts.HomebrewOut, []byte(homebrewText), 0o644); err != nil {
			return RenderResult{}, fmt.Errorf("write homebrew formula %q: %w", opts.HomebrewOut, err)
		}
		outputs.Homebrew = opts.HomebrewOut
	}

	if opts.WingetDir != "" {
		if strings.ContainsRune(opts.WingetDir, 0) {
			return RenderResult{}, fmt.Errorf("invalid --winget-dir: %q", opts.WingetDir)
		}
		wingetDir := trimTrailingSeparators(opts.WingetDir)
		if info, lstatErr := os.Lstat(wingetDir); lstatErr == nil {
			isLink, linkErr := fsutil.IsSymlinkOrJunction(wingetDir)
			if linkErr != nil {
				return RenderResult{}, fmt.Errorf("inspect --winget-dir %q: %w", wingetDir, linkErr)
			}
			if isLink {
				return RenderResult{}, fmt.Errorf("refusing symlinked --winget-dir: %q", wingetDir)
			}
			if !info.IsDir() {
				return RenderResult{}, fmt.Errorf("--winget-dir is not a directory: %q", wingetDir)
			}
		} else if errors.Is(lstatErr, os.ErrNotExist) {
			parent := fsutil.RawParentDir(wingetDir)
			if _, err := fsutil.ResolveDirStrictCycles(parent); err != nil {
				return RenderResult{}, fmt.Errorf("invalid --winget-dir parent %q: %w", parent, err)
			}
			if err := os.MkdirAll(wingetDir, 0o755); err != nil {
				return RenderResult{}, fmt.Errorf("create --winget-dir %q: %w", wingetDir, err)
			}
		} else {
			return RenderResult{}, fmt.Errorf("inspect --winget-dir %q: %w", wingetDir, lstatErr)
		}

		wingetFiles := []struct {
			name    string
			content string
		}{
			{wingetVersionFilename, winget.VersionYAML},
			{wingetInstallerFilename, winget.InstallerYAML},
			{wingetLocaleFilename, winget.LocaleYAML},
		}
		writtenPaths := make([]string, 0, len(wingetFiles))
		for _, wf := range wingetFiles {
			if err := fsutil.WriteFileAtomicInRoot(wingetDir, wf.name, []byte(wf.content), 0o644); err != nil {
				return RenderResult{}, fmt.Errorf("write winget manifest %s: %w", wf.name, err)
			}
			writtenPaths = append(writtenPaths, filepath.Join(wingetDir, wf.name))
		}
		outputs.WingetFiles = writtenPaths
	}

	return RenderResult{
		OK:       true,
		Version:  opts.Version,
		Repo:     opts.Repo,
		Archives: digests,
		Outputs:  outputs,
	}, nil
}

func writeIndentedJSON(w io.Writer, v any) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return err
	}
	_, err := w.Write(buf.Bytes())
	return err
}

func emitError(stdout, stderr io.Writer, asJSON bool, err error) int {
	if asJSON {
		_ = writeIndentedJSON(stdout, map[string]any{
			"ok":    false,
			"error": err.Error(),
		})
	} else {
		fmt.Fprintf(stderr, "error: %s\n", err.Error())
	}
	return 1
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("render-manifests", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		version      string
		repo         string
		distDir      string
		checksumsOut string
		homebrewOut  string
		wingetDir    string
		asJSON       bool
	)

	fs.StringVar(&version, "version", "", "Release SemVer X.Y.Z (required).")
	fs.StringVar(&repo, "repo", defaultRepo, "GitHub repository owner/name (default: mitchell-abbott/stewardkit).")
	fs.StringVar(&distDir, "dist-dir", "", "Directory containing the 6 built Go release archives (required).")
	fs.StringVar(&checksumsOut, "checksums-out", "", "Optional output path for sorted checksums.txt.")
	fs.StringVar(&homebrewOut, "homebrew-out", "", "Optional output path for Homebrew Formula/stewardkit.rb.")
	fs.StringVar(&wingetDir, "winget-dir", "", "Optional output directory for Winget 1.6.0 multi-arch manifests.")
	fs.BoolVar(&asJSON, "json", false, "Emit structured JSON summary on stdout.")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	if fs.NArg() > 0 {
		return emitError(stdout, stderr, asJSON, fmt.Errorf("unexpected positional argument(s): %s", strings.Join(fs.Args(), " ")))
	}

	if version == "" {
		return emitError(stdout, stderr, asJSON, errors.New("missing required flag: --version"))
	}
	if distDir == "" {
		return emitError(stdout, stderr, asJSON, errors.New("missing required flag: --dist-dir"))
	}

	res, err := RenderAll(RenderOptions{
		Version:      version,
		Repo:         repo,
		DistDir:      distDir,
		ChecksumsOut: checksumsOut,
		HomebrewOut:  homebrewOut,
		WingetDir:    wingetDir,
	})
	if err != nil {
		return emitError(stdout, stderr, asJSON, err)
	}

	if asJSON {
		if err := writeIndentedJSON(stdout, res); err != nil {
			fmt.Fprintf(stderr, "error: failed to serialize JSON output: %v\n", err)
			return 1
		}
	} else {
		fmt.Fprintf(stdout, "Verified 6 archives for v%s (%s)\n", res.Version, res.Repo)
		if res.Outputs.Checksums != "" {
			fmt.Fprintf(stdout, "  checksums: %s\n", res.Outputs.Checksums)
		}
		if res.Outputs.Homebrew != "" {
			fmt.Fprintf(stdout, "  homebrew:  %s\n", res.Outputs.Homebrew)
		}
		for _, wf := range res.Outputs.WingetFiles {
			fmt.Fprintf(stdout, "  winget:    %s\n", wf)
		}
	}
	return 0
}

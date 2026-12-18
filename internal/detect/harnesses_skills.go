package detect

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/harnesses"
	"github.com/mitchell-abbott/stewardkit/internal/installer"
	"github.com/mitchell-abbott/stewardkit/internal/skills"
)

var managedSkillNames = func() map[string]bool {
	m := make(map[string]bool, len(installer.ManagedSkillNames))
	for _, n := range installer.ManagedSkillNames {
		m[strings.ToLower(strings.TrimSpace(n))] = true
	}
	return m
}()

func splitLinesNoEOL(s string) []string {
	if s == "" {
		return nil
	}
	var lines []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '\r' {
			lines = append(lines, s[start:i])
			if i+1 < len(s) && s[i+1] == '\n' {
				i++
			}
			start = i + 1
		} else if s[i] == '\n' {
			lines = append(lines, s[start:i])
			start = i + 1
		}
	}
	if start < len(s) {
		lines = append(lines, s[start:])
	}
	return lines
}

func dirExistsSafe(p string) bool {
	info, err := os.Stat(p)
	return err == nil && info.IsDir()
}

// defaultCountSpecialistSkills mirrors `skills.discover_skills(include_managed=False)`.
// When `.stewardkit.toml` does not exist in repoRoot, it skips `config.Load` completely
// (avoiding redundant git subprocess probes on uninitialized repos) and scans all canonical
// harnesses. When `.stewardkit.toml` exists, it loads project config only (DisableLocal &
// DisableUser, bounded by GitDetectTimeout) and falls back to all harnesses on config error.
func defaultCountSpecialistSkills(ctx context.Context, repoRoot string, opts config.ResolveOptions) (int, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	allSpecs := harnesses.AllSpecs()
	var harnessesToScan []string

	cfgPath := filepath.Join(repoRoot, config.ConfigFilename)
	if _, lstatErr := os.Lstat(cfgPath); lstatErr == nil {
		loadCtx, cancel := context.WithTimeout(ctx, GitDetectTimeout)
		cfg, err := config.Load(loadCtx, repoRoot, config.LoadOptions{
			DisableLocal: true,
			DisableUser:  true,
			HomeDir:      opts.HomeDir,
			Env:          opts.Env,
			Platform:     opts.Platform,
		})
		cancel()
		if err == nil && cfg != nil && len(cfg.Harnesses) > 0 {
			allowed := make(map[string]bool, len(cfg.Harnesses))
			for _, h := range cfg.Harnesses {
				allowed[h] = true
			}
			for _, spec := range allSpecs {
				if allowed[spec.ID] {
					harnessesToScan = append(harnessesToScan, spec.ID)
				}
			}
		}
	}
	if len(harnessesToScan) == 0 {
		harnessesToScan = make([]string, len(allSpecs))
		for i, spec := range allSpecs {
			harnessesToScan[i] = spec.ID
		}
	}

	seenCanonical := make(map[string]bool)

	validateDirEntry := func(entry string) bool {
		isLink, err := fsutil.IsSymlinkOrJunction(entry)
		if err != nil {
			return false
		}
		if isLink {
			if _, err := fsutil.ResolvePathStrictCycles(entry); err != nil {
				return false
			}
			if _, err := os.Stat(entry); err != nil {
				return false
			}
		}
		return dirExistsSafe(entry)
	}

	inspectSkillMD := func(skillMD, dirName string) {
		canonical, err := fsutil.ResolvePathStrictCycles(skillMD)
		if err != nil {
			return
		}
		info, err := os.Stat(canonical)
		if err != nil || !info.Mode().IsRegular() {
			return
		}
		key := canonical
		if runtime.GOOS == "windows" {
			key = strings.ToLower(canonical)
		}
		if seenCanonical[key] {
			return
		}
		text, readWarn := skills.ReadSkillTextBounded(canonical)
		if readWarn != "" {
			return
		}
		name := dirName
		if fm := skills.ParseFrontmatter(text); fm != nil {
			if rawName := strings.TrimSpace(fm["name"]); rawName != "" {
				name = rawName
			}
		}
		if managedSkillNames[dirName] || managedSkillNames[name] {
			return
		}
		seenCanonical[key] = true
	}

	probeSkillMD := func(parent string) string {
		cand := filepath.Join(parent, "SKILL.md")
		if _, err := os.Lstat(cand); err != nil {
			return ""
		}
		return cand
	}

	var scanSkillDir func(dir string, descend bool)
	scanSkillDir = func(dir string, descend bool) {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
		for _, entry := range entries {
			name := entry.Name()
			if strings.HasPrefix(name, ".") || managedSkillNames[name] {
				continue
			}
			entryPath := filepath.Join(dir, name)
			if !validateDirEntry(entryPath) {
				continue
			}
			if skillMD := probeSkillMD(entryPath); skillMD != "" {
				inspectSkillMD(skillMD, name)
				continue
			}
			if descend {
				scanSkillDir(entryPath, false)
			}
		}
	}

	for _, hid := range harnessesToScan {
		spec, ok := harnesses.Lookup(hid)
		if !ok {
			continue
		}
		dirs, err := harnesses.ResolveSpecPaths(spec, opts)
		if err != nil {
			return 0, err
		}
		for _, sdir := range dirs.SpecialistSkillDirs {
			if !validateDirEntry(sdir) {
				continue
			}
			resolvedSdir, err := fsutil.ResolveDirStrictCycles(sdir)
			if err != nil {
				continue
			}
			scanSkillDir(resolvedSdir, true)
		}
	}

	return len(seenCanonical), nil
}

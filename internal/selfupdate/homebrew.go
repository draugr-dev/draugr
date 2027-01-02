package selfupdate

import (
	"os"
	"path/filepath"
)

// UpdateCommand is the command that updates the running binary: `brew upgrade` where Homebrew
// installed it, and `draugr self-update` everywhere else.
//
// Homebrew records the version it installed. A binary replaced under it leaves that record naming the
// old one, and the next `brew upgrade` installs over the replacement.
func UpdateCommand() (command string, homebrew bool) {
	exe, err := resolveExe()
	if err != nil {
		return "draugr self-update", false
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	// Homebrew installs to <prefix>/Cellar/<formula>/<version>/bin and writes a receipt beside bin. Both
	// have to be there, so a folder somebody named Cellar is not taken for one of its own.
	keg := filepath.Dir(filepath.Dir(exe))
	rack := filepath.Dir(keg)
	if filepath.Base(filepath.Dir(rack)) != "Cellar" {
		return "draugr self-update", false
	}
	if _, err := os.Stat(filepath.Join(keg, "INSTALL_RECEIPT.json")); err != nil {
		return "draugr self-update", false
	}
	return "brew upgrade " + filepath.Base(rack), true
}

// Package web embeds Storeboard's static assets (CSS, JS, vendored
// libraries, fonts) into the binary.
package web

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"io/fs"
)

//go:embed static
var embedded embed.FS

// Static is the static asset tree rooted at web/static.
var Static, _ = fs.Sub(embedded, "static")

// Version returns a short content hash of all static files, used to bust
// browser caches when assets change.
func Version() string {
	h := sha256.New()
	_ = fs.WalkDir(Static, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := fs.ReadFile(Static, path)
		if err != nil {
			return err
		}
		h.Write([]byte(path))
		h.Write(b)
		return nil
	})
	return hex.EncodeToString(h.Sum(nil))[:10]
}

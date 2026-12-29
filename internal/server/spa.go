package server

import (
	"bytes"
	"html"
	"io/fs"
	"net/http"
	"strings"

	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/fiber/v2/middleware/filesystem"
)

// spaRoutes serves the embedded operator console as a single-page application.
// Static assets (JS, CSS, fonts) are served directly; all other non-API GET
// requests receive index.html for client-side routing.
//
// If assets is nil (no frontend embedded), this is a no-op.
func (s *Server) spaRoutes(app *fiber.App, assets fs.FS) {
	if assets == nil {
		return
	}
	assets = localized(assets, s.DefaultLocale)
	// The organization admin portal handles end-user tokens in the
	// browser: a strict CSP (bundled scripts only, API calls same-origin)
	// and no referrer, since its callback URL carries an authorization code.
	app.Use(PortalPath, portalHeaders)
	app.Use(func(c *fiber.Ctx) error {
		if !strings.HasPrefix(c.Path(), PortalPath) && !apiPath(c.Path()) {
			consoleHeaders(c)
		}
		return c.Next()
	})

	app.Use(filesystem.New(filesystem.Config{
		Root: http.FS(assets),
		// SPA fallback: unknown paths serve index.html so React Router
		// resolves the client-side route.
		NotFoundFile: "index.html",
		Next: func(c *fiber.Ctx) bool {
			// Skip non-GET/HEAD (API mutations should 404, not get HTML).
			if c.Method() != fiber.MethodGet && c.Method() != fiber.MethodHead {
				return true
			}
			return apiPath(c.Path())
		},
	}))
}

// localized tells the console the deployment's default language in a meta
// tag of index.html (the CSP allows no inline script).
func localized(assets fs.FS, locale string) fs.FS {
	page, err := fs.ReadFile(assets, "index.html")
	if locale == "" || err != nil {
		return assets
	}
	tag := `<head><meta name="iamkit-default-locale" content="` + html.EscapeString(locale) + `" />`
	return indexFS{FS: assets, page: bytes.Replace(page, []byte("<head>"), []byte(tag), 1)}
}

// indexFS is a filesystem with its index.html replaced.
type indexFS struct {
	fs.FS
	page []byte
}

func (f indexFS) Open(name string) (fs.File, error) {
	file, err := f.FS.Open(name)
	if err != nil || name != "index.html" {
		return file, err
	}
	return &indexFile{File: file, Reader: bytes.NewReader(f.page)}, nil
}

// indexFile is the replaced index.html: the original's metadata with the
// page's own content and size.
type indexFile struct {
	fs.File
	*bytes.Reader
}

func (f *indexFile) Read(p []byte) (int, error) { return f.Reader.Read(p) }

func (f *indexFile) Stat() (fs.FileInfo, error) {
	info, err := f.File.Stat()
	return indexInfo{FileInfo: info, size: f.Reader.Size()}, err
}

type indexInfo struct {
	fs.FileInfo
	size int64
}

func (i indexInfo) Size() int64 { return i.size }

// apiPath reports paths the console never serves: API paths 404 normally
// (/saml/ too: with the saml_idp feature off its routes are absent and must
// not answer with the console).
func apiPath(path string) bool {
	for _, prefix := range []string{"/management/", "/identity/", "/api/", "/scim/", "/hosted/", "/oauth/", "/saml/", "/health", "/.well-known/"} {
		if strings.HasPrefix(path, prefix) {
			return true
		}
	}
	return false
}

// consoleCSP is the operator console's policy, the portal's (one bundle):
// inline styles are React style attributes, and the sandboxed srcdoc
// previews of hosted pages inherit it. Only the referrer policy differs.
const consoleCSP = portalCSP

func consoleHeaders(c *fiber.Ctx) {
	c.Set("Content-Security-Policy", consoleCSP)
	c.Set("X-Frame-Options", "DENY")
	c.Set("X-Content-Type-Options", "nosniff")
	c.Set("Referrer-Policy", "same-origin")
}

// PortalPath is where the hosted organization admin portal is served
// (orgadmin.PortalPath; the console bundle routes it client-side).
const PortalPath = "/org-admin"

// portalCSP allows the bundle's own scripts, styles and fonts, inline
// style attributes (React), https images (logos, avatars) and same-origin
// requests only.
const portalCSP = "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' https: data:; connect-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"

func portalHeaders(c *fiber.Ctx) error {
	c.Set("Content-Security-Policy", portalCSP)
	c.Set("Referrer-Policy", "no-referrer")
	c.Set("X-Frame-Options", "DENY")
	c.Set("X-Content-Type-Options", "nosniff")
	c.Set("Cache-Control", "no-store")
	return c.Next()
}

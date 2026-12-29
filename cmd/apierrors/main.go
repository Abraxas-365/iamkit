// Command apierrors writes frontend/src/locales/errors.json, the messages the
// API's errors can carry, read from the errx calls of the source (make
// api-errors). Values only known at runtime are placeholders ({{0}}, {{1}}).
// The console translates messages with errors.<language>.json, keyed by them;
// the API itself always answers in English.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/tools/go/packages"
)

const module = "github.com/Abraxas-365/iamkit/internal/"

// Output is the generated file, relative to the repository root.
const Output = "frontend/src/locales/errors.json"

func main() {
	root := flag.String("root", ".", "repository root")
	flag.Parse()
	out, opaque, err := Generate(*root)
	if err != nil {
		log.Fatal(err)
	}
	for _, o := range opaque {
		fmt.Fprintln(os.Stderr, "not translatable (only known at runtime):", o)
	}
	if err := os.WriteFile(filepath.Join(*root, Output), out, 0o644); err != nil {
		log.Fatal(err)
	}
}

// constructors are the errx functions whose message reaches clients, with
// the position of the message. Internal and External are 5xx: the error
// middleware replaces their message.
var constructors = map[string]int{
	"Validation": 0, "NotFound": 0, "Unauthorized": 0, "Forbidden": 0, "Conflict": 0,
	"TooManyRequests": 0, "Business": 0, "New": 0, "Wrap": 1,
}

// statuses are answered with their standard text: errors of the HTTP
// framework (4xx) and every 5xx.
var statuses = []int{400, 404, 405, 408, 413, 415, 429, 431, 500, 502, 503}

// startup are packages whose errors stop the server or never leave it.
var startup = []string{"bootstrap", "errx", "openapigen", "telemetry"}

// hole marks a runtime value while a message is assembled.
const hole = "\x00"

type extractor struct {
	pkgs     []*packages.Package
	messages map[string]bool
	opaque   map[string]bool
	// forwards are functions passing a parameter on as the message, with
	// that parameter's position: their callers' arguments are messages.
	forwards map[types.Object]map[int]bool
}

// Generate lists the messages as a sorted JSON array, and the calls whose
// message no source text describes.
func Generate(root string) ([]byte, []string, error) {
	cfg := &packages.Config{Dir: root, Mode: packages.NeedName | packages.NeedFiles | packages.NeedSyntax | packages.NeedTypes | packages.NeedTypesInfo | packages.NeedImports | packages.NeedDeps}
	pkgs, err := packages.Load(cfg, "./internal/...")
	if err != nil {
		return nil, nil, err
	}
	x := &extractor{messages: map[string]bool{}, forwards: map[types.Object]map[int]bool{}}
	for _, status := range statuses {
		x.messages[http.StatusText(status)] = true
	}
	for _, p := range pkgs {
		if len(p.Errors) > 0 {
			return nil, nil, p.Errors[0]
		}
		if !skipped(p.PkgPath) {
			x.pkgs = append(x.pkgs, p)
		}
	}
	// Forwarding functions may call each other: repeat until none is new.
	for known := -1; known != x.known(); {
		known = x.known()
		x.opaque = map[string]bool{}
		x.walk()
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(keys(x.messages)); err != nil {
		return nil, nil, err
	}
	return buf.Bytes(), keys(x.opaque), nil
}

func skipped(path string) bool {
	for _, s := range startup {
		if path == module+s || strings.HasPrefix(path, module+s+"/") {
			return true
		}
	}
	return false
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func (x *extractor) known() int {
	n := 0
	for _, params := range x.forwards {
		n += len(params)
	}
	return n
}

func (x *extractor) walk() {
	for _, p := range x.pkgs {
		for _, file := range p.Syntax {
			for _, decl := range file.Decls {
				fn, _ := decl.(*ast.FuncDecl)
				ast.Inspect(decl, func(n ast.Node) bool {
					if call, ok := n.(*ast.CallExpr); ok {
						for _, i := range x.positions(p, call) {
							if i < len(call.Args) {
								x.add(p, fn, call.Args[i], wraps(call))
							}
						}
					}
					return true
				})
			}
		}
	}
}

// positions are the arguments of call that become an error message.
func (x *extractor) positions(p *packages.Package, call *ast.CallExpr) []int {
	var id *ast.Ident
	switch f := call.Fun.(type) {
	case *ast.Ident:
		id = f
	case *ast.SelectorExpr:
		id = f.Sel
	default:
		return nil
	}
	fn, ok := p.TypesInfo.Uses[id].(*types.Func)
	if !ok || fn.Pkg() == nil {
		return nil
	}
	if fn.Pkg().Path() == module+"errx" {
		i, ok := constructors[fn.Name()]
		if !ok || fn.Type().(*types.Signature).Recv() != nil || internal(p, call) {
			return nil
		}
		return []int{i}
	}
	var out []int
	for i := range x.forwards[fn] {
		out = append(out, i)
	}
	return out
}

// wraps reports a call to errx.Wrap.
func wraps(call *ast.CallExpr) bool {
	f, ok := call.Fun.(*ast.SelectorExpr)
	return ok && f.Sel.Name == "Wrap"
}

// internal reports errx.New/Wrap of a type answered with a 5xx.
func internal(p *packages.Package, call *ast.CallExpr) bool {
	last := p.TypesInfo.Types[call.Args[len(call.Args)-1]].Value
	return last != nil && last.Kind() == constant.String && (constant.StringVal(last) == "INTERNAL" || constant.StringVal(last) == "EXTERNAL")
}

func (x *extractor) add(p *packages.Package, fn *ast.FuncDecl, arg ast.Expr, wrap bool) {
	if i, ok := parameter(p, fn, arg); ok {
		if wrap {
			// failure(err, "commit key"): the operation's name for the
			// log of a 5xx, not a message for people.
			return
		}
		object := p.TypesInfo.Defs[fn.Name]
		if x.forwards[object] == nil {
			x.forwards[object] = map[int]bool{}
		}
		x.forwards[object][i] = true
		return
	}
	for _, text := range x.texts(p, fn, arg, 0) {
		if strings.Trim(text, hole+" .:()") == "" {
			x.opaque[p.Fset.Position(arg.Pos()).String()[len(root(p)):]+" "+types.ExprString(arg)] = true
			continue
		}
		n := -1
		x.messages[regexp.MustCompile(hole+"+").ReplaceAllStringFunc(text, func(string) string { n++; return "{{" + strconv.Itoa(n) + "}}" })] = true
	}
}

// root is the directory above internal/, with its separator.
func root(p *packages.Package) string {
	file := filepath.ToSlash(p.GoFiles[0])
	return file[:strings.LastIndex(file, "/internal/")+1]
}

// parameter is the position of the parameter of fn that e names.
func parameter(p *packages.Package, fn *ast.FuncDecl, e ast.Expr) (int, bool) {
	id, ok := e.(*ast.Ident)
	if !ok || fn == nil {
		return 0, false
	}
	i := 0
	for _, field := range fn.Type.Params.List {
		for _, name := range field.Names {
			if p.TypesInfo.Defs[name] == p.TypesInfo.Uses[id] {
				return i, true
			}
			i++
		}
	}
	return 0, false
}

// verbs are the fmt verbs of a format.
var verbs = regexp.MustCompile(`%[-+# 0]*(\[\d+\])?\d*(\.\d+)?[a-zA-Z]`)

// texts are the messages e can be, with a hole for each runtime value.
func (x *extractor) texts(p *packages.Package, fn *ast.FuncDecl, e ast.Expr, depth int) []string {
	if v := p.TypesInfo.Types[e].Value; v != nil && v.Kind() == constant.String {
		return []string{constant.StringVal(v)}
	}
	switch e := e.(type) {
	case *ast.ParenExpr:
		return x.texts(p, fn, e.X, depth)
	case *ast.BinaryExpr:
		if e.Op != token.ADD {
			break
		}
		var out []string
		for _, left := range x.texts(p, fn, e.X, depth) {
			for _, right := range x.texts(p, fn, e.Y, depth) {
				out = append(out, left+right)
			}
		}
		return out
	case *ast.CallExpr:
		if s, ok := e.Fun.(*ast.SelectorExpr); ok && s.Sel.Name == "Sprintf" {
			if v := p.TypesInfo.Types[e.Args[0]].Value; v != nil {
				format := strings.ReplaceAll(constant.StringVal(v), "%%", "\x01")
				quoted := strings.ReplaceAll(format, "%q", `"%s"`)
				return []string{strings.ReplaceAll(verbs.ReplaceAllString(quoted, hole), "\x01", "%")}
			}
		}
	case *ast.IndexExpr:
		// messages[rule]: every value of the map.
		if literal, ok := e.X.(*ast.CompositeLit); ok {
			return x.values(p, fn, literal, depth)
		}
		return x.assigned(p, fn, e.X, depth)
	case *ast.Ident:
		return x.assigned(p, fn, e, depth)
	}
	return []string{hole}
}

// values are the texts of a map literal's values.
func (x *extractor) values(p *packages.Package, fn *ast.FuncDecl, literal *ast.CompositeLit, depth int) []string {
	var out []string
	for _, element := range literal.Elts {
		if pair, ok := element.(*ast.KeyValueExpr); ok {
			out = append(out, x.texts(p, fn, pair.Value, depth+1)...)
		}
	}
	return out
}

// assigned are the texts a local variable is given in fn (a map's values
// for a map literal).
func (x *extractor) assigned(p *packages.Package, fn *ast.FuncDecl, e ast.Expr, depth int) []string {
	id, ok := e.(*ast.Ident)
	if !ok || fn == nil || depth > 2 {
		return []string{hole}
	}
	object := p.TypesInfo.Uses[id]
	var out []string
	ast.Inspect(fn, func(n ast.Node) bool {
		assign, ok := n.(*ast.AssignStmt)
		if !ok || len(assign.Lhs) != len(assign.Rhs) {
			return true
		}
		for i, left := range assign.Lhs {
			name, ok := left.(*ast.Ident)
			if !ok || object == nil || (p.TypesInfo.Defs[name] != object && p.TypesInfo.Uses[name] != object) {
				continue
			}
			if literal, ok := assign.Rhs[i].(*ast.CompositeLit); ok {
				out = append(out, x.values(p, fn, literal, depth)...)
				continue
			}
			for _, text := range x.texts(p, fn, assign.Rhs[i], depth+1) {
				if text != "" {
					out = append(out, text)
				}
			}
		}
		return true
	})
	if len(out) == 0 {
		return []string{hole}
	}
	return out
}

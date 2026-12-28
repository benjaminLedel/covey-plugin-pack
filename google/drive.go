package google

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/benjaminLedel/covey-plugin-pack/internal/localfile"
	"github.com/benjaminLedel/covey-plugin-sdk/target"
)

const (
	fileFields = "id,name,mimeType,size,modifiedTime,webViewLink,parents"
	folderType = "application/vnd.google-apps.folder"
	maxRead    = 1 << 20
	maxFile    = 100 << 20
)

// export is what a Google document leaves Drive as: text to read, and the
// Office file to work on.
var export = map[string]struct{ read, file, ext string }{
	"application/vnd.google-apps.document":     {"text/plain", "application/vnd.openxmlformats-officedocument.wordprocessingml.document", ".docx"},
	"application/vnd.google-apps.spreadsheet":  {"text/csv", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", ".xlsx"},
	"application/vnd.google-apps.presentation": {"text/plain", "application/vnd.openxmlformats-officedocument.presentationml.presentation", ".pptx"},
	"application/vnd.google-apps.drawing":      {"", "application/pdf", ".pdf"},
}

type file struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Type     string   `json:"mimeType"`
	Size     int64    `json:"size,string,omitempty"`
	Modified string   `json:"modifiedTime,omitempty"`
	Link     string   `json:"webViewLink,omitempty"`
	Parents  []string `json:"parents,omitempty"`
}

func (f file) row() map[string]any {
	row := map[string]any{"id": f.ID, "name": f.Name, "type": f.Type, "size": f.Size, "modified": f.Modified, "web_url": f.Link}
	if f.Type == folderType {
		row["folder"] = true
	}
	return row
}

func (c *Client) fileURL(id string, q url.Values) string {
	q.Set("supportsAllDrives", "true")
	u := c.api + "/drive/v3/files"
	if id != "" {
		u += "/" + url.PathEscape(id)
	}
	return u + "?" + q.Encode()
}

func (c *Client) file(ctx context.Context, id string) (file, error) {
	var f file
	if strings.TrimSpace(id) == "" {
		return f, fmt.Errorf("id missing — list_files and search_files name the files")
	}
	return f, c.do(ctx, http.MethodGet, c.fileURL(id, url.Values{"fields": {fileFields}}), nil, &f)
}

func quote(s string) string {
	return "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(s) + "'"
}

func (c *Client) find(ctx context.Context, query, order string, limit int) (any, error) {
	if limit <= 0 {
		limit = 50
	}
	q := url.Values{"q": {query + " and trashed = false"}, "pageSize": {fmt.Sprint(min(limit, 200))}, "includeItemsFromAllDrives": {"true"},
		"fields": {"nextPageToken,files(" + fileFields + ")"}}
	if order != "" {
		q.Set("orderBy", order)
	}
	var out struct {
		Files []file `json:"files"`
		Next  string `json:"nextPageToken"`
	}
	if err := c.do(ctx, http.MethodGet, c.fileURL("", q), nil, &out); err != nil {
		return nil, err
	}
	rows := make([]map[string]any, 0, len(out.Files))
	for _, f := range out.Files {
		rows = append(rows, f.row())
	}
	res := map[string]any{"items": rows}
	if out.Next != "" {
		res["truncated"] = true
	}
	return res, nil
}

func (c *Client) listFiles(ctx context.Context, in params) (any, error) {
	return c.find(ctx, quote(orDefault(in.FolderID, "root"))+" in parents", "folder,name", orInt(in.Limit, 200))
}

func (c *Client) searchFiles(ctx context.Context, in params) (any, error) {
	s := strings.TrimSpace(in.Query)
	if s == "" {
		return nil, fmt.Errorf("query missing")
	}
	return c.find(ctx, "(name contains "+quote(s)+" or fullText contains "+quote(s)+")", "", in.Limit)
}

var linkRe = regexp.MustCompile(`/(?:d|folders)/([A-Za-z0-9_-]{10,})`)

func (c *Client) openLink(ctx context.Context, in params) (any, error) {
	u, err := url.Parse(strings.TrimSpace(in.URL))
	if err != nil || (u.Hostname() != "drive.google.com" && u.Hostname() != "docs.google.com") {
		return nil, fmt.Errorf("url must be a link to a file or folder in Google Drive")
	}
	id := u.Query().Get("id")
	if m := linkRe.FindStringSubmatch(u.Path); m != nil {
		id = m[1]
	}
	if id == "" {
		return nil, fmt.Errorf("this link names no file")
	}
	f, err := c.file(ctx, id)
	if err != nil {
		return nil, err
	}
	return f.row(), nil
}

// content opens a file, a Google document in the form asked for.
func (c *Client) content(ctx context.Context, id string, toRead bool) (file, io.ReadCloser, error) {
	f, err := c.file(ctx, id)
	if err != nil {
		return f, nil, err
	}
	u := c.fileURL(f.ID, url.Values{"alt": {"media"}})
	if strings.HasPrefix(f.Type, "application/vnd.google-apps.") {
		x, ok := export[f.Type]
		as := x.file
		if toRead {
			as = x.read
		}
		if !ok || as == "" {
			return f, nil, fmt.Errorf("%q is a %s, which has no such content", f.Name, strings.TrimPrefix(f.Type, "application/vnd.google-apps."))
		}
		u = c.api + "/drive/v3/files/" + url.PathEscape(f.ID) + "/export?" + url.Values{"mimeType": {as}}.Encode()
		if !toRead && !strings.HasSuffix(strings.ToLower(f.Name), x.ext) {
			f.Name += x.ext
		}
	}
	resp, err := c.send(ctx, http.MethodGet, u, "", nil)
	if err != nil {
		return f, nil, err
	}
	return f, resp.Body, nil
}

func (c *Client) readFile(ctx context.Context, in params) (any, error) {
	f, body, err := c.content(ctx, in.ID, true)
	if err != nil {
		return nil, err
	}
	defer body.Close()
	data, err := io.ReadAll(io.LimitReader(body, maxRead+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxRead || !utf8.Valid(data) {
		return nil, fmt.Errorf("%q is no text or over 1 MB — fetch it with download_file and open it in the sandbox", f.Name)
	}
	return map[string]any{"id": f.ID, "name": f.Name, "content": string(data)}, nil
}

func (c *Client) downloadFile(ctx context.Context, in params) (any, error) {
	workdir := target.Workdir(ctx)
	if workdir == "" {
		return nil, fmt.Errorf("no sandbox working directory")
	}
	f, body, err := c.content(ctx, in.ID, false)
	if err != nil {
		return nil, err
	}
	defer body.Close()
	saved, err := target.StoreStream(workdir, "google", f.Name, body, maxFile, f.Type)
	if err != nil {
		return nil, err
	}
	return map[string]any{"path": saved.Path, "bytes": saved.Bytes, "hint": target.Hint(saved.Path, saved.ContentType)}, nil
}

// store creates a file, or replaces the content of the one with this id. The
// resumable form is the one Drive takes at any size.
func (c *Client) store(ctx context.Context, id, folder, name, kind string, data []byte) (any, error) {
	meta, method, u := map[string]any{}, http.MethodPost, c.api+"/upload/drive/v3/files"
	if id != "" {
		method, u = http.MethodPatch, u+"/"+url.PathEscape(id)
	} else {
		if strings.TrimSpace(name) == "" {
			return nil, fmt.Errorf("name missing")
		}
		meta["parents"] = []string{orDefault(folder, "root")}
	}
	if name != "" {
		meta["name"] = name
	}
	head, _ := json.Marshal(meta)
	resp, err := c.send(ctx, method, u+"?uploadType=resumable&supportsAllDrives=true&fields="+url.QueryEscape(fileFields),
		"application/json", bytes.NewReader(head), "X-Upload-Content-Type", kind, "X-Upload-Content-Length", fmt.Sprint(len(data)))
	if err != nil {
		return nil, err
	}
	resp.Body.Close()
	at, err := url.Parse(resp.Header.Get("Location"))
	if own, _ := url.Parse(c.api); err != nil || at.Host != own.Host || at.Scheme != own.Scheme {
		return nil, fmt.Errorf("google: no place to upload to was named")
	}
	if resp, err = c.send(ctx, http.MethodPut, at.String(), kind, bytes.NewReader(data)); err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var f file
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&f); err != nil {
		return nil, err
	}
	return f.row(), nil
}

func (c *Client) uploadFile(ctx context.Context, in params) (any, error) {
	local, err := localfile.Path(ctx, in.From)
	if err != nil {
		return nil, err
	}
	st, err := os.Stat(local)
	if err != nil {
		return nil, fmt.Errorf("local file: %w", err)
	}
	if !st.Mode().IsRegular() || st.Size() > maxFile {
		return nil, fmt.Errorf("%q is no single file, or over 100 MB", in.From)
	}
	data, err := os.ReadFile(local)
	if err != nil {
		return nil, err
	}
	name := in.Name
	if name == "" && in.ID == "" {
		name = filepath.Base(local)
	}
	kind := orDefault(mime.TypeByExtension(strings.ToLower(filepath.Ext(local))), "application/octet-stream")
	return c.store(ctx, in.ID, in.FolderID, name, kind, data)
}

func (c *Client) writeFile(ctx context.Context, in params) (any, error) {
	return c.store(ctx, in.ID, in.FolderID, in.Name, "text/plain; charset=utf-8", []byte(in.Content))
}

func (c *Client) createFolder(ctx context.Context, in params) (any, error) {
	if strings.TrimSpace(in.Name) == "" {
		return nil, fmt.Errorf("name missing")
	}
	var f file
	err := c.do(ctx, http.MethodPost, c.fileURL("", url.Values{"fields": {fileFields}}),
		map[string]any{"name": in.Name, "mimeType": folderType, "parents": []string{orDefault(in.FolderID, "root")}}, &f)
	return f.row(), err
}

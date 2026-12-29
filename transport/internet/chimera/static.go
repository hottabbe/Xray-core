package chimera

import (
	"io"
	"mime"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
)

func contentTypeFor(name string) string {
	value := mime.TypeByExtension(filepath.Ext(name))
	if i := strings.IndexByte(value, ';'); i >= 0 {
		value = strings.TrimSpace(value[:i])
	}
	if value != "" {
		return value
	}
	return "application/octet-stream"
}

func staticETag(info os.FileInfo) string {
	return "\"" + strconv.FormatInt(info.ModTime().Unix(), 16) + "-" + strconv.FormatInt(info.Size(), 16) + "\""
}

func (h *requestHandler) safeStaticPath(relative string) (string, error) {
	root, err := filepath.Abs(h.config.GetWebRoot())
	if err != nil {
		return "", err
	}
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return "", err
	}
	full := filepath.Join(realRoot, filepath.FromSlash(relative))
	realFull, err := filepath.EvalSymlinks(full)
	if err != nil {
		return "", err
	}
	if realFull != realRoot && !strings.HasPrefix(realFull, realRoot+string(os.PathSeparator)) {
		return "", os.ErrNotExist
	}
	return realFull, nil
}

func (h *requestHandler) serveStaticFile(writer http.ResponseWriter, request *http.Request, relative string, status int) bool {
	full, err := h.safeStaticPath(relative)
	if err != nil {
		return false
	}
	file, err := os.Open(full)
	if err != nil {
		return false
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || info.IsDir() {
		return false
	}
	writer.Header().Set("Content-Type", contentTypeFor(full))
	if status != http.StatusOK {
		writer.Header().Set("Content-Length", strconv.FormatInt(info.Size(), 10))
		writer.WriteHeader(status)
		if request.Method != http.MethodHead {
			_, _ = io.Copy(writer, file)
		}
		return true
	}
	writer.Header().Set("ETag", staticETag(info))
	http.ServeContent(writer, request, info.Name(), info.ModTime(), file)
	return true
}

func (h *requestHandler) serveStaticNotFound(writer http.ResponseWriter, request *http.Request) bool {
	if h.config.GetWebRoot() != "" {
		if name := h.config.GetNormalizedNotFoundFile(); name != "" {
			if h.serveStaticFile(writer, request, name, http.StatusNotFound) {
				return true
			}
		}
	}
	http.NotFound(writer, request)
	return true
}

func (h *requestHandler) serveStaticSite(writer http.ResponseWriter, request *http.Request) bool {
	if h.config.GetWebRoot() == "" {
		return false
	}
	clean := path.Clean("/" + request.URL.Path)
	relative := strings.TrimPrefix(clean, "/")
	if relative == "" || strings.HasSuffix(request.URL.Path, "/") {
		index := h.config.GetNormalizedIndexFile()
		if relative == "" {
			relative = index
		} else {
			relative = path.Join(relative, index)
		}
	}
	if request.Method == http.MethodTrace {
		h.serveNginxError(writer, request, http.StatusMethodNotAllowed, "405 Not Allowed")
		return true
	}
	if request.Method != http.MethodGet && request.Method != http.MethodHead {
		if _, err := h.staticInfo(relative); err == nil {
			h.serveNginxError(writer, request, http.StatusMethodNotAllowed, "405 Not Allowed")
			return true
		}
		return h.serveStaticNotFound(writer, request)
	}
	if h.serveStaticFile(writer, request, relative, http.StatusOK) {
		return true
	}
	if info, err := h.staticInfo(relative); err == nil && info.IsDir() {
		if h.serveStaticFile(writer, request, path.Join(relative, h.config.GetNormalizedIndexFile()), http.StatusOK) {
			return true
		}
	}
	return h.serveStaticNotFound(writer, request)
}

func (h *requestHandler) staticInfo(relative string) (os.FileInfo, error) {
	full, err := h.safeStaticPath(relative)
	if err != nil {
		return nil, err
	}
	return os.Stat(full)
}

func nginxErrorPage(title string) string {
	return "<html>\r\n<head><title>" + title + "</title></head>\r\n<body>\r\n<center><h1>" + title +
		"</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n"
}

func (h *requestHandler) serveNginxError(writer http.ResponseWriter, request *http.Request, status int, title string) {
	body := nginxErrorPage(title)
	writer.Header().Set("Content-Type", "text/html")
	writer.Header().Set("Content-Length", strconv.Itoa(len(body)))
	writer.WriteHeader(status)
	if request.Method != http.MethodHead {
		_, _ = io.WriteString(writer, body)
	}
}

func invalidRequestPath(path string) bool {
	if strings.ContainsRune(path, 0) {
		return true
	}
	depth := 0
	for _, part := range strings.Split(path, "/") {
		switch part {
		case "", ".":
		case "..":
			if depth == 0 {
				return true
			}
			depth--
		default:
			depth++
		}
	}
	return false
}

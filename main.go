package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"log"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/adrg/frontmatter"
	"github.com/yuin/goldmark"
)

// ==========================================
// 1. GLOBAL CONFIGURATION & DATA STRUCTURES
// ==========================================

// The Ring of Trust: Only guides signed by these keys get the "Verified" badge.
var TrustedMaintainers = map[string]string{
	"Standard Codebase": "211e63cd491bf63e115318d62e215de8a9d5bfe67811a430dcc5236a71d71668",
}

type ManifestEntry struct {
	FileHash  string `json:"file_hash"`
	PublicKey string `json:"public_key"`
	Signature string `json:"signature"`
}

type PostMetadata struct {
	Title         string   `yaml:"title"`
	Authors       []string `yaml:"authors"`
	Contributors  []string `yaml:"contributors"`
	CreatedAt     string   `yaml:"created_at"`
	UpdatedAt     string   `yaml:"updated_at"`
	LastEditor    string   `yaml:"last_editor"`
	DiscussionHub string   `yaml:"discussion_hub"`
}

type PageData struct {
	PostMetadata
	NodeName    string
	ContentHash string
	ContentPath string
	HTMLContent template.HTML
}

var (
	NodeName      string
	DataDir       string
	Port          string
	indexTemplate *template.Template
)

func init() {
	NodeName = os.Getenv("RED_NODE_NAME")
	if NodeName == "" {
		NodeName = "Alpha-Centauri-01"
	}
	DataDir = os.Getenv("RED_DATA_DIR")
	if DataDir == "" {
		DataDir = "./data"
	}
	Port = os.Getenv("RED_PORT")
	if Port == "" {
		Port = "8080"
	}
}

// ==========================================
// 2. SOVEREIGN ENGINE PIPELINES
// ==========================================

func SyncRemoteGuides() error {
	// TODO: Replace with your actual GitHub zip link!
	repoURL := "https://github.com/YourOrg/KnowledgeBase/archive/refs/heads/main.zip"
	destDir := filepath.Join(DataDir, "remote")

	fmt.Println("[SYS] Initiating remote Tarball sync...")

	resp, err := http.Get(repoURL)
	if err != nil || resp.StatusCode != 200 {
		return fmt.Errorf("failed to fetch remote repository: %v", err)
	}
	defer resp.Body.Close()

	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}

	zipReader, err := zip.NewReader(bytes.NewReader(bodyBytes), int64(len(bodyBytes)))
	if err != nil {
		return err
	}

	for _, file := range zipReader.File {
		cleanPath := filepath.Clean(file.Name)
		pathParts := strings.SplitN(cleanPath, string(os.PathSeparator), 2)
		if len(pathParts) < 2 {
			continue
		}
		targetPath := filepath.Join(destDir, pathParts[1])

		if file.FileInfo().IsDir() {
			os.MkdirAll(targetPath, os.ModePerm)
			continue
		}
		os.MkdirAll(filepath.Dir(targetPath), os.ModePerm)

		srcFile, err := file.Open()
		if err != nil {
			continue
		}
		destFile, err := os.Create(targetPath)
		if err != nil {
			srcFile.Close()
			continue
		}
		io.Copy(destFile, srcFile)
		destFile.Close()
		srcFile.Close()
	}

	fmt.Println("[SYS] Remote sync complete. Files loaded into /data/remote.")
	return nil
}

func VerifyIntegrity(filePath string, entry ManifestEntry) (bool, error) {
	rawBytes, err := os.ReadFile(filePath)
	if err != nil {
		return false, fmt.Errorf("file missing: %v", err)
	}

	hash := sha256.Sum256(rawBytes)
	currentHashHex := hex.EncodeToString(hash[:])

	if currentHashHex != entry.FileHash {
		return false, fmt.Errorf("TAMPER DETECTED: File hash mismatch")
	}

	pubKeyBytes, _ := hex.DecodeString(entry.PublicKey)
	sigBytes, _ := hex.DecodeString(entry.Signature)

	isValid := ed25519.Verify(pubKeyBytes, hash[:], sigBytes)
	if !isValid {
		return false, fmt.Errorf("UNAUTHORIZED: Cryptographic signature is invalid")
	}

	return true, nil
}

// ==========================================
// 3. THE BOOT SEQUENCE
// ==========================================

func main() {
	fmt.Println("[SYS] Booting Project R.E.D. Engine...")

	// 1. Sync remote state
	err := SyncRemoteGuides()
	if err != nil {
		fmt.Printf("[WARN] Could not sync remote network: %v. Booting with local cache.\n", err)
	}

	// 2. Parse templates
	indexTemplate, err = template.ParseFiles("templates/layout.html")
	if err != nil {
		log.Fatalf("Failed to parse template: %v", err)
	}

	// 3. Setup Routes
	mux := http.NewServeMux()

	fs := http.FileServer(http.Dir("./static"))
	mux.Handle("/static/", http.StripPrefix("/static/", fs))

	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"status":"ok","node":"` + NodeName + `"}`))
	})

	mux.HandleFunc("/guides/", handleRenderGuide)
	mux.HandleFunc("/download/", handleDownloadGuide)
	mux.HandleFunc("/import", handleImportURL)
	mux.HandleFunc("/manifest", handleManifest)
	mux.HandleFunc("/remote/", verifiedRemoteHandler) // The new sovereign route!

	srv := &http.Server{
		Addr:         ":" + Port,
		ReadTimeout:  5 * time.Second,
		WriteTimeout: 10 * time.Second,
		IdleTimeout:  120 * time.Second,
		Handler:      mux, // Wire the Mux to the advanced server
	}

	log.Printf("Project R.E.D. Engine [%s] initiating on port :%s...\n", NodeName, Port)
	if err := srv.ListenAndServe(); err != nil {
		log.Fatalf("Engine panic: %v", err)
	}
}

// ==========================================
// 4. ROUTE HANDLERS & HELPER FUNCTIONS
// ==========================================

func verifiedRemoteHandler(w http.ResponseWriter, r *http.Request) {
	httpError := func(status int, msg string) {
		http.Error(w, msg, status)
	}

	requestedPath := strings.TrimPrefix(r.URL.Path, "/remote/")
	if requestedPath == "" {
		httpError(http.StatusNotFound, "404 Not Found")
		return
	}

	physicalFilePath := filepath.Join(DataDir, "remote", requestedPath)
	manifestPath := filepath.Join(DataDir, "remote", "manifest.json")

	manifestBytes, err := os.ReadFile(manifestPath)
	if err != nil {
		httpError(http.StatusInternalServerError, "Network Manifest Offline")
		return
	}

	var manifest map[string]ManifestEntry
	json.Unmarshal(manifestBytes, &manifest)

	entry, exists := manifest[requestedPath]
	if !exists {
		httpError(http.StatusNotFound, "404: Guide not found in cryptographic manifest")
		return
	}

	isValid, err := VerifyIntegrity(physicalFilePath, entry)
	if !isValid {
		fmt.Printf("[SECURITY] Tamper detected on %s: %v\n", requestedPath, err)
		httpError(http.StatusForbidden, "403 Forbidden: Cryptographic Signature Invalid")
		return
	}

	isVerifiedMaintainer := false
	for _, key := range TrustedMaintainers {
		if key == entry.PublicKey {
			isVerifiedMaintainer = true
			break
		}
	}

	fileBytes, err := os.ReadFile(physicalFilePath)
	if err != nil {
		httpError(http.StatusInternalServerError, "Failed to read file")
		return
	}

	var meta PostMetadata
	markdownRaw, err := frontmatter.Parse(strings.NewReader(string(fileBytes)), &meta)
	if err != nil {
		httpError(http.StatusInternalServerError, "Frontmatter Parse Error")
		return
	}

	var buf strings.Builder
	if err := goldmark.Convert(markdownRaw, &buf); err != nil {
		httpError(http.StatusInternalServerError, "Markdown Convert Error")
		return
	}

	if isVerifiedMaintainer {
		meta.Title = "✅ " + meta.Title
	}

	w.Header().Set("X-RED-Content-Hash", entry.FileHash)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")

	data := PageData{
		PostMetadata: meta,
		NodeName:     NodeName,
		ContentHash:  entry.FileHash,
		ContentPath:  requestedPath,
		HTMLContent:  template.HTML(buf.String()),
	}

	if err := indexTemplate.Execute(w, data); err != nil {
		log.Printf("Template execution error: %v", err)
	}
}

func handleImportURL(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	targetURL := r.FormValue("url")
	if targetURL == "" {
		http.Error(w, "Missing url parameter", http.StatusBadRequest)
		return
	}
	parsed, err := url.Parse(targetURL)
	if err != nil {
		http.Error(w, "Invalid URL", http.StatusBadRequest)
		return
	}
	dirPath := filepath.Join(DataDir, parsed.Host, filepath.Dir(parsed.Path))
	fileName := filepath.Base(parsed.Path)
	if !strings.HasSuffix(fileName, ".md") {
		fileName += ".md"
	}
	if err := os.MkdirAll(dirPath, 0755); err != nil {
		http.Error(w, "Failed to create directories", http.StatusInternalServerError)
		return
	}
	resp, err := http.Get(targetURL)
	if err != nil || resp.StatusCode != http.StatusOK {
		http.Error(w, "Failed to fetch content from URL", http.StatusInternalServerError)
		return
	}
	defer resp.Body.Close()
	outPath := filepath.Join(dirPath, fileName)
	outFile, err := os.Create(outPath)
	if err != nil {
		http.Error(w, "Failed to write file", http.StatusInternalServerError)
		return
	}
	defer outFile.Close()
	io.Copy(outFile, resp.Body)
	w.Write([]byte("Successfully imported guide to: " + filepath.Join(parsed.Host, parsed.Path)))
}

func handleManifest(w http.ResponseWriter, r *http.Request) {
	guides := make(map[string]map[string]string)
	filepath.Walk(DataDir, func(path string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() && strings.HasSuffix(info.Name(), ".md") {
			relPath, _ := filepath.Rel(DataDir, path)
			relPath = strings.TrimSuffix(relPath, ".md")
			guides[relPath] = map[string]string{"title": filepath.Base(relPath)}
		}
		return nil
	})
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(guides)
}

func secureJoin(baseDir, requestedPath string) (string, error) {
	baseAbs, err := filepath.Abs(baseDir)
	if err != nil {
		return "", err
	}
	targetAbs, err := filepath.Abs(filepath.Join(baseDir, requestedPath))
	if err != nil {
		return "", err
	}
	if !strings.HasPrefix(targetAbs, baseAbs+string(os.PathSeparator)) && targetAbs != baseAbs {
		return "", os.ErrPermission
	}
	return targetAbs, nil
}

func readFileWithContext(ctx context.Context, path string) ([]byte, error) {
	type result struct {
		data []byte
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		data, err := os.ReadFile(path)
		ch <- result{data, err}
	}()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case r := <-ch:
		return r.data, r.err
	}
}

func handleRenderGuide(w http.ResponseWriter, r *http.Request) {
	httpError := func(status int) {
		http.Error(w, http.StatusText(status), status)
	}
	requestedPath := strings.TrimPrefix(r.URL.Path, "/guides/")
	if requestedPath == "" {
		httpError(http.StatusNotFound)
		return
	}
	cleanedPath := filepath.Clean(requestedPath)
	if cleanedPath == "." || strings.HasPrefix(cleanedPath, "..") || strings.Contains(cleanedPath, string(os.PathSeparator)+"..") {
		httpError(http.StatusForbidden)
		return
	}
	targetFile, err := secureJoin(DataDir, cleanedPath+".md")
	if err != nil {
		httpError(http.StatusForbidden)
		return
	}
	fileBytes, err := readFileWithContext(r.Context(), targetFile)
	if err != nil {
		if os.IsNotExist(err) {
			httpError(http.StatusNotFound)
		} else {
			httpError(http.StatusInternalServerError)
		}
		return
	}
	hasher := sha256.New()
	hasher.Write(fileBytes)
	hashString := hex.EncodeToString(hasher.Sum(nil))
	var meta PostMetadata
	markdownRaw, err := frontmatter.Parse(strings.NewReader(string(fileBytes)), &meta)
	if err != nil {
		httpError(http.StatusInternalServerError)
		return
	}
	var buf strings.Builder
	if err := goldmark.Convert(markdownRaw, &buf); err != nil {
		httpError(http.StatusInternalServerError)
		return
	}
	w.Header().Set("X-RED-Content-Hash", hashString)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	data := PageData{
		PostMetadata: meta,
		NodeName:     NodeName,
		ContentHash:  hashString,
		ContentPath:  cleanedPath,
		HTMLContent:  template.HTML(buf.String()),
	}
	if err := indexTemplate.Execute(w, data); err != nil {
		log.Printf("Template execution error: %v", err)
	}
}

func handleDownloadGuide(w http.ResponseWriter, r *http.Request) {
	httpError := func(status int) {
		http.Error(w, http.StatusText(status), status)
	}
	requestedPath := strings.TrimPrefix(r.URL.Path, "/download/")
	if requestedPath == "" {
		httpError(http.StatusNotFound)
		return
	}
	cleanedPath := filepath.Clean(requestedPath)
	if cleanedPath == "." || strings.HasPrefix(cleanedPath, "..") || strings.Contains(cleanedPath, string(os.PathSeparator)+"..") {
		httpError(http.StatusForbidden)
		return
	}
	targetFile, err := secureJoin(DataDir, cleanedPath+".md")
	if err != nil {
		httpError(http.StatusForbidden)
		return
	}
	fileBytes, err := readFileWithContext(r.Context(), targetFile)
	if err != nil {
		if os.IsNotExist(err) {
			httpError(http.StatusNotFound)
		} else {
			httpError(http.StatusInternalServerError)
		}
		return
	}
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": filepath.Base(targetFile)}))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Write(fileBytes)
}

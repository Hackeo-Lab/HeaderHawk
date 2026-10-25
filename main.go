package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"mime"
	"net/http"
	"os"
	"strconv"
	"time"
)

type Result struct {
	Domain      string   `json:"domain"`
	IPs         []string `json:"ips,omitempty"`
	HTTPSStatus int      `json:"https_status,omitempty"`
	HTTPStatus  int      `json:"http_status,omitempty"`
	Server      string   `json:"server,omitempty"`
	Title       string   `json:"title,omitempty"`
	CheckedAt   string   `json:"checked_at"`
	Notes       []string `json:"notes"`
}

var scanner = newSecureScanner(nil, nil)

func main() {
	redirectLimit, err := parseRedirectLimit(os.Getenv("ASM_MAX_REDIRECTS"))
	if err != nil {
		log.Print("invalid ASM_MAX_REDIRECTS; expected an integer from 0 through 10")
		os.Exit(1)
	}
	scanner.maxHops = redirectLimit
	mux := http.NewServeMux()
	mux.HandleFunc("/", home)
	mux.HandleFunc("/scan", scanHandler)

	addr := "127.0.0.1:8080"
	fmt.Printf("ShaifSec ASM Go MVP running at http://%s\n", addr)
	fmt.Println("Only scan domains you own or are explicitly authorized to assess.")
	server := &http.Server{
		Addr: addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 10 * time.Second, WriteTimeout: 15 * time.Second,
		IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 * 1024,
	}
	if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		fmt.Fprintln(os.Stderr, "server error:", err)
		os.Exit(1)
	}
}

func home(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write([]byte(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>ShaifSec ASM — Go MVP</title>
<style>
:root{color-scheme:dark;--bg:#0b0d12;--panel:#141923;--line:#29313e;--red:#ff4055;--muted:#9aa5b4}
*{box-sizing:border-box}body{margin:0;background:radial-gradient(ellipse at 80% 0,#29131b,transparent 38%),var(--bg);color:#f1f3f7;font:15px system-ui,sans-serif}
main{max-width:850px;margin:auto;padding:32px 18px}.brand{font-size:13px;color:var(--muted);letter-spacing:2px}.brand b{color:var(--red)}
h1{font-size:clamp(32px,6vw,52px);letter-spacing:-2px;margin:28px 0 10px}h1 span{color:var(--red)}p{color:var(--muted);line-height:1.7}
.panel{background:var(--panel);border:1px solid var(--line);padding:22px;border-radius:10px;margin-top:22px}
label{display:block;font-size:12px;color:#c6ced9;margin:16px 0 7px}input[type=text]{width:100%;background:#090c11;color:white;border:1px solid #343d4b;padding:13px;border-radius:5px;font:14px ui-monospace,monospace}
.check{display:flex;gap:9px;align-items:flex-start;font-size:12px;line-height:1.5;color:#b8c1ce}button{margin-top:18px;width:100%;padding:13px;background:var(--red);color:#19070a;border:0;border-radius:4px;font-weight:750;cursor:pointer}button:disabled{opacity:.5}
.note{font-size:12px;border-left:3px solid var(--red);padding-left:12px}.result{display:none;white-space:pre-wrap;overflow-wrap:anywhere;font:12px/1.7 ui-monospace,monospace;background:#090c11;border:1px solid var(--line);padding:16px;border-radius:5px}
footer{margin-top:25px;color:#667181;font-size:10px;letter-spacing:1px}
</style></head><body><main>
<div class="brand"><b>◆</b> SHAIFSEC / ASM — GO MVP</div>
<h1>Know what’s <span>exposed.</span></h1>
<p>A tiny external attack-surface inventory tool. It resolves DNS and checks basic HTTP metadata for one authorized root domain. It does not exploit vulnerabilities or enumerate subdomains.</p>
<section class="panel">
<h2>New authorized check</h2>
<form id="scanForm">
<label for="domain">Root domain (no scheme or path)</label>
<input id="domain" name="domain" type="text" placeholder="example.com" required autocomplete="off">
<label class="check"><input id="authorized" type="checkbox" required><span>I own this domain or have explicit permission to assess it. This acknowledgment is not proof of authorization.</span></label>
<button id="submit" type="submit">Run safe metadata check ↗</button>
</form>
</section>
<section class="panel"><h2>Scan result</h2><p id="status">No scan performed yet.</p><pre id="result" class="result"></pre></section>
<p class="note">Safety: the server binds to localhost, accepts only a bare domain, pins validated public DNS answers, rejects out-of-scope redirects and unsafe IPs, and uses fixed HTTP/HTTPS ports. Use only on systems you are authorized to test.</p>
<footer>SHAIFSEC ASM · PORTFOLIO BUILD 0.1.0 · GO MVP</footer>
</main>
<script>
const form=document.querySelector("#scanForm"),button=document.querySelector("#submit"),statusEl=document.querySelector("#status"),resultEl=document.querySelector("#result");
form.addEventListener("submit",async e=>{
 e.preventDefault();
 if(!document.querySelector("#authorized").checked)return;
 button.disabled=true;statusEl.textContent="Checking DNS and HTTP metadata…";resultEl.style.display="none";
 try{
  const response=await fetch("/scan",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({domain:document.querySelector("#domain").value,authorized:document.querySelector("#authorized").checked})});
  const data=await response.json();
  if(!response.ok)throw new Error(data.error||"Scan failed");
  resultEl.textContent=JSON.stringify(data,null,2);resultEl.style.display="block";statusEl.textContent="Check completed.";
 }catch(err){statusEl.textContent=err.message;}
 finally{button.disabled=false;}
});
</script></body></html>`))
}

func scanHandler(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/scan" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeAPIError(w, http.StatusMethodNotAllowed, "method_not_allowed", "POST required.")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	contentType, _, contentTypeErr := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if contentTypeErr != nil || contentType != "application/json" {
		writeAPIError(w, http.StatusUnsupportedMediaType, "invalid_content_type", "Use an application/json request.")
		return
	}
	var input struct {
		Domain     string `json:"domain"`
		Authorized bool   `json:"authorized"`
	}
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_input", "Invalid JSON request.")
		return
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		writeAPIError(w, http.StatusBadRequest, "invalid_input", "Provide exactly one JSON object.")
		return
	}
	if !input.Authorized {
		writeAPIError(w, http.StatusForbidden, "authorization_acknowledgment_required", "Confirm that you are authorized to assess this target.")
		return
	}
	scope, err := newScope(input.Domain)
	if err != nil {
		status, message := publicError(err)
		writeAPIError(w, status, errorCategory(err), message)
		return
	}
	domain := scope.rootDomains[0]
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	status, server, ips, scheme, err := scanner.check(ctx, scope, domain)
	if err != nil {
		log.Printf("scan failed category=%s", errorCategory(err))
		statusCode, message := publicError(err)
		writeAPIError(w, statusCode, errorCategory(err), message)
		return
	}
	addresses := make([]string, len(ips))
	for index, ip := range ips {
		addresses[index] = ip.String()
	}
	result := Result{
		Domain: domain, IPs: addresses, CheckedAt: time.Now().UTC().Format(time.RFC3339),
		Notes: []string{"DNS and HTTP metadata only; not a vulnerability scan.", "Missing headers are informational signals, not proof of a vulnerability."},
	}
	if scheme == "https" {
		result.HTTPSStatus = status
	} else {
		result.HTTPStatus = status
	}
	result.Server = server
	writeJSON(w, http.StatusOK, result)
}

func parseRedirectLimit(value string) (int, error) {
	if value == "" {
		return 5, nil
	}
	limit, err := strconv.Atoi(value)
	if err != nil || limit < 0 || limit > 10 {
		return 0, fmt.Errorf("redirect limit must be between 0 and 10")
	}
	return limit, nil
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeAPIError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]string{"code": code, "error": message})
}

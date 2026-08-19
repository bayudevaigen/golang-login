// gologin — login + dashboard. Go + PostgreSQL.
// Stack: net/http + html/template + lib/pq + bcrypt.
package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	_ "github.com/lib/pq"
	"golang.org/x/crypto/bcrypt"
)

type config struct {
	dbHost, dbPort, dbName, dbUser, dbPassword string
	appSecret                                  string
	adminUser, adminPass                       string
	port                                       string
}

type User struct {
	ID        int
	Username  string
	IsAdmin   bool
	CreatedAt string
}

var (
	db       *sql.DB
	cfg      config
	started  = time.Now()
	loginTpl = template.Must(template.ParseFiles("cmd/templates/layout.html", "cmd/templates/login.html"))
	pageTpl  = map[string]*template.Template{
		"dashboard": template.Must(template.ParseFiles("cmd/templates/app.html", "cmd/templates/dashboard.html")),
		"users":     template.Must(template.ParseFiles("cmd/templates/app.html", "cmd/templates/users.html")),
		"settings":  template.Must(template.ParseFiles("cmd/templates/app.html", "cmd/templates/settings.html")),
	}
)

// ---------- config (.env) ----------

func loadEnv(path string) (config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return config{}, err
	}
	m := map[string]string{}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		kv := strings.SplitN(line, "=", 2)
		if len(kv) == 2 {
			m[strings.TrimSpace(kv[0])] = strings.TrimSpace(kv[1])
		}
	}
	get := func(k string) string { return m[k] }
	return config{
		dbHost:     get("DB_HOST"), dbPort: get("DB_PORT"),
		dbName: get("DB_NAME"), dbUser: get("DB_USER"), dbPassword: get("DB_PASSWORD"),
		appSecret: get("APP_SECRET"), adminUser: get("ADMIN_USER"), adminPass: get("ADMIN_PASS"),
		port: get("APP_PORT"),
	}, nil
}

// ---------- session (HMAC-signed cookie, stateless) ----------

func signToken(username string) string {
	mac := hmac.New(sha256.New, []byte(cfg.appSecret))
	mac.Write([]byte(username + "|" + time.Now().Add(24*time.Hour).Format("2006-01-02")))
	return username + "." + hex.EncodeToString(mac.Sum(nil))
}

func verifyToken(token string) (string, bool) {
	parts := strings.SplitN(token, ".", 2)
	if len(parts) != 2 {
		return "", false
	}
	expected := signToken(parts[0])
	return parts[0], hmac.Equal([]byte(expected), []byte(token))
}

func currentUser(r *http.Request) string {
	c, err := r.Cookie("session")
	if err != nil {
		return ""
	}
	u, ok := verifyToken(c.Value)
	if !ok {
		return ""
	}
	return u
}

func setSession(w http.ResponseWriter, username string) {
	http.SetCookie(w, &http.Cookie{
		Name:     "session",
		Value:    signToken(username),
		Path:     "/",
		HttpOnly: true,
		// ponytail: Secure=true saat HTTPS aktif (belum ada TLS). Wajib saat produksi.
		Expires: time.Now().Add(24 * time.Hour),
	})
}

// ---------- auth middleware ----------

func requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if currentUser(r) == "" {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		next(w, r)
	}
}

// ---------- handlers ----------

func loginPage(w http.ResponseWriter, r *http.Request) {
	if u := currentUser(r); u != "" {
		http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
		return
	}
	loginTpl.ExecuteTemplate(w, "layout", nil)
}

func loginPost(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	username := r.FormValue("username")
	password := r.FormValue("password")

	var hash string
	err := db.QueryRow("SELECT password_hash FROM users WHERE username=$1", username).Scan(&hash)
	if err != nil || bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) != nil {
		loginTpl.ExecuteTemplate(w, "layout", map[string]string{"Error": "Username atau password salah"})
		return
	}
	setSession(w, username)
	http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
}

func dashboard(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	var total, admins int
	db.QueryRow("SELECT COUNT(*) FROM users").Scan(&total)
	db.QueryRow("SELECT COUNT(*) FROM users WHERE username=$1", cfg.adminUser).Scan(&admins)
	pageTpl["dashboard"].ExecuteTemplate(w, "app", map[string]any{
		"Username":    u,
		"Initial":     strings.ToUpper(u[:1]),
		"Active":      "dashboard",
		"Now":         time.Now().Format("Monday, 02 January 2006 · 15:04"),
		"UserCount":   total,
		"AdminCount":  admins,
		"DBStatus":    "Online",
		"Uptime":      time.Since(started).Round(time.Second).String(),
	})
}

func usersPage(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	rows, err := db.Query("SELECT id, username, created_at FROM users ORDER BY id")
	if err != nil {
		http.Error(w, "db error", http.StatusInternalServerError)
		return
	}
	defer rows.Close()
	var list []User
	for rows.Next() {
		var usr User
		var created time.Time
		rows.Scan(&usr.ID, &usr.Username, &created)
		usr.CreatedAt = created.Format("2006-01-02 15:04")
		usr.IsAdmin = usr.Username == cfg.adminUser
		list = append(list, usr)
	}
	pageTpl["users"].ExecuteTemplate(w, "app", map[string]any{
		"Username": u,
		"Initial":  strings.ToUpper(u[:1]),
		"Active":   "users",
		"Users":    list,
	})
}

func settingsPage(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	pageTpl["settings"].ExecuteTemplate(w, "app", map[string]any{
		"Username": u,
		"Initial":  strings.ToUpper(u[:1]),
		"Active":   "settings",
	})
}

func settingsPost(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	oldPass := r.FormValue("old_password")
	newPass := r.FormValue("new_password")
	confirm := r.FormValue("confirm_password")

	data := map[string]any{"Username": u, "Initial": strings.ToUpper(u[:1]), "Active": "settings"}

	if newPass != confirm {
		data["Msg"] = "Password baru dan konfirmasi tidak sama"
		data["MsgType"] = "error"
		pageTpl["settings"].ExecuteTemplate(w, "app", data)
		return
	}
	if len(newPass) < 8 {
		data["Msg"] = "Password minimal 8 karakter"
		data["MsgType"] = "error"
		pageTpl["settings"].ExecuteTemplate(w, "app", data)
		return
	}

	var hash string
	err := db.QueryRow("SELECT password_hash FROM users WHERE username=$1", u).Scan(&hash)
	if err != nil || bcrypt.CompareHashAndPassword([]byte(hash), []byte(oldPass)) != nil {
		data["Msg"] = "Password lama salah"
		data["MsgType"] = "error"
		pageTpl["settings"].ExecuteTemplate(w, "app", data)
		return
	}

	if _, err := db.Exec("UPDATE users SET password_hash=$1 WHERE username=$2", mustHash(newPass), u); err != nil {
		data["Msg"] = "Gagal menyimpan password"
		data["MsgType"] = "error"
		pageTpl["settings"].ExecuteTemplate(w, "app", data)
		return
	}

	data["Msg"] = "Password berhasil diganti"
	data["MsgType"] = "success"
	pageTpl["settings"].ExecuteTemplate(w, "app", data)
}

func logout(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{Name: "session", Value: "", Path: "/", MaxAge: -1, HttpOnly: true})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// ---------- helpers ----------

func mustHash(pw string) string {
	h, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.DefaultCost)
	if err != nil {
		log.Fatal(err)
	}
	return string(h)
}

// ---------- main ----------

func main() {
	var err error
	cfg, err = loadEnv(".env")
	if err != nil {
		log.Fatalf("gagal baca .env: %v", err)
	}

	dsn := fmt.Sprintf("host=%s port=%s user=%s password=%s dbname=%s sslmode=disable",
		cfg.dbHost, cfg.dbPort, cfg.dbUser, cfg.dbPassword, cfg.dbName)
	db, err = sql.Open("postgres", dsn)
	if err != nil {
		log.Fatalf("gagal konek DB: %v", err)
	}
	defer db.Close()
	if err := db.Ping(); err != nil {
		log.Fatalf("DB ping gagal: %v", err)
	}

	// migrasi + seed admin (idempotent; .env = sumber kebenaran password)
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS users (
		id SERIAL PRIMARY KEY,
		username TEXT UNIQUE NOT NULL,
		password_hash TEXT NOT NULL,
		created_at TIMESTAMPTZ DEFAULT now()
	)`); err != nil {
		log.Fatalf("migrasi gagal: %v", err)
	}
	if _, err := db.Exec(
		`INSERT INTO users (username, password_hash) VALUES ($1,$2)
		 ON CONFLICT (username) DO UPDATE SET password_hash = EXCLUDED.password_hash`,
		cfg.adminUser, mustHash(cfg.adminPass),
	); err != nil {
		log.Fatalf("seed admin gagal: %v", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
	})
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			loginPage(w, r)
		case http.MethodPost:
			loginPost(w, r)
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})
	mux.HandleFunc("/dashboard", requireAuth(dashboard))
	mux.HandleFunc("/users", requireAuth(usersPage))
	mux.HandleFunc("/settings", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			settingsPage(w, r)
		case http.MethodPost:
			settingsPost(w, r)
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	}))
	mux.HandleFunc("/logout", logout)

	addr := "0.0.0.0:" + cfg.port
	log.Printf("gologin jalan di http://0.0.0.0:%s (login: /login)", cfg.port)
	log.Fatal(http.ListenAndServe(addr, mux))
}

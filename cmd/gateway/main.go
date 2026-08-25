package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
)

const rateLimitScript = `
local current = redis.call("INCR", KEYS[1])
if current == 1 then
  redis.call("EXPIRE", KEYS[1], ARGV[1])
end
local ttl = redis.call("TTL", KEYS[1])
return {current, ttl}
`

type gateway struct {
	db       *pgxpool.Pool
	redis    *redis.Client
	proxy    *httputil.ReverseProxy
	limit    int64
	window   time.Duration
	cacheTTL time.Duration
}

func main() {
	ctx := context.Background()
	databaseURL := env("DATABASE_URL", "postgres://gateway:gateway@localhost:5432/gateway?sslmode=disable")
	redisAddr := env("REDIS_ADDR", "localhost:6379")
	upstream, err := url.Parse(env("UPSTREAM_URL", "https://api.openai.com"))
	if err != nil {
		log.Fatalf("invalid UPSTREAM_URL: %v", err)
	}

	db, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		log.Fatalf("connect postgres: %v", err)
	}
	defer db.Close()

	rdb := redis.NewClient(&redis.Options{Addr: redisAddr, Password: os.Getenv("REDIS_PASSWORD")})
	defer rdb.Close()

	if err := waitForDependencies(ctx, db, rdb); err != nil {
		log.Fatal(err)
	}

	proxy := httputil.NewSingleHostReverseProxy(upstream)
	originalDirector := proxy.Director
	proxy.Director = func(r *http.Request) {
		originalDirector(r)
		r.Header.Del("X-API-Key")
		if token := os.Getenv("UPSTREAM_API_KEY"); token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
	}
	proxy.ErrorHandler = func(w http.ResponseWriter, _ *http.Request, err error) {
		log.Printf("upstream error: %v", err)
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "upstream service unavailable"})
	}

	g := &gateway{db: db, redis: rdb, proxy: proxy, limit: 5, window: time.Minute, cacheTTL: 5 * time.Minute}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", g.health)
	mux.Handle("/", g.authenticateAndLimit(http.HandlerFunc(g.proxy.ServeHTTP)))

	server := &http.Server{Addr: ":" + env("PORT", "8080"), Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	log.Printf("gateway listening on %s, proxying to %s", server.Addr, upstream.Redacted())
	log.Fatal(server.ListenAndServe())
}

func (g *gateway) authenticateAndLimit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		apiKey := strings.TrimSpace(r.Header.Get("X-API-Key"))
		if apiKey == "" {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "missing X-API-Key header"})
			return
		}

		userID, err := g.userForKey(r.Context(), hashKey(apiKey))
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid API key"})
				return
			}
			log.Printf("authentication error: %v", err)
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "authentication service unavailable"})
			return
		}

		allowed, remaining, retryAfter, err := g.allow(r.Context(), userID)
		if err != nil {
			log.Printf("rate limiter error: %v", err)
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "rate limiter unavailable"})
			return
		}
		w.Header().Set("X-RateLimit-Limit", strconv.FormatInt(g.limit, 10))
		w.Header().Set("X-RateLimit-Remaining", strconv.FormatInt(remaining, 10))
		if !allowed {
			w.Header().Set("Retry-After", strconv.FormatInt(retryAfter, 10))
			writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "rate limit exceeded"})
			return
		}

		next.ServeHTTP(w, r)
	})
}

func (g *gateway) userForKey(ctx context.Context, keyHash string) (string, error) {
	cacheKey := "api_key:" + keyHash
	if userID, err := g.redis.Get(ctx, cacheKey).Result(); err == nil {
		return userID, nil
	} else if err != redis.Nil {
		return "", err
	}

	var userID string
	err := g.db.QueryRow(ctx, `SELECT user_id::text FROM api_keys WHERE key_hash = $1 AND active = true`, keyHash).Scan(&userID)
	if err != nil {
		return "", err
	}
	if err := g.redis.Set(ctx, cacheKey, userID, g.cacheTTL).Err(); err != nil {
		return "", err
	}
	return userID, nil
}

func (g *gateway) allow(ctx context.Context, userID string) (bool, int64, int64, error) {
	key := "rate_limit:" + userID
	result, err := g.redis.Eval(ctx, rateLimitScript, []string{key}, int64(g.window.Seconds())).Int64Slice()
	if err != nil {
		return false, 0, 0, err
	}
	count, ttl := result[0], result[1]
	remaining := max(g.limit-count, 0)
	return count <= g.limit, remaining, max(ttl, 1), nil
}

func (g *gateway) health(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if err := g.db.Ping(ctx); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "postgres unavailable"})
		return
	}
	if err := g.redis.Ping(ctx).Err(); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "redis unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func waitForDependencies(ctx context.Context, db *pgxpool.Pool, rdb *redis.Client) error {
	for i := 0; i < 30; i++ {
		if db.Ping(ctx) == nil && rdb.Ping(ctx).Err() == nil {
			return nil
		}
		time.Sleep(time.Second)
	}
	return errors.New("postgres or redis did not become ready")
}

func hashKey(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func env(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

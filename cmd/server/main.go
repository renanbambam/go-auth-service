package main

import (
	"database/sql"
	"log"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	_ "github.com/lib/pq"
	"github.com/redis/go-redis/v9"

	"dev/renanbambam/goauth/internal/adapter/handler"
	"dev/renanbambam/goauth/internal/adapter/handler/middleware"
	"dev/renanbambam/goauth/internal/adapter/postgres"
	adapterredis "dev/renanbambam/goauth/internal/adapter/redis"
	"dev/renanbambam/goauth/internal/adapter/security"
	"dev/renanbambam/goauth/internal/config"
	"dev/renanbambam/goauth/internal/service"
)

const (
	loginRateLimit  = 10
	loginRateWindow = time.Minute
)

func main() {
	cfg := config.Load()

	db, err := sql.Open("postgres", cfg.DatabaseURL)
	if err != nil {
		log.Fatalf("falha ao conectar no postgres: %v", err)
	}
	defer db.Close()

	if err := db.Ping(); err != nil {
		log.Fatalf("postgres não respondeu ao ping: %v", err)
	}

	redisClient := redis.NewClient(&redis.Options{Addr: cfg.RedisURL})
	defer redisClient.Close()

	userRepo := postgres.NewUserRepository(db)
	tokenStore := adapterredis.NewTokenStore(redisClient)
	hasher := security.NewBcryptHasher()
	authService := service.NewAuthService(userRepo, tokenStore, hasher, cfg.JWTSecret)
	authHandler := handler.NewAuthHandler(authService)

	r := chi.NewRouter()
	r.Use(middleware.Logging)

	r.Route("/auth", func(r chi.Router) {
		r.Use(middleware.RateLimit(redisClient, loginRateLimit, loginRateWindow))
		r.Post("/register", authHandler.Register)
		r.Post("/login", authHandler.Login)
		r.Post("/refresh", authHandler.Refresh)
		r.Post("/revoke", authHandler.Revoke)
	})

	r.Route("/api", func(r chi.Router) {
		r.Use(middleware.Auth(authService))
		r.Get("/me", authHandler.Me)
	})

	log.Printf("servidor escutando na porta %s", cfg.Port)
	if err := http.ListenAndServe(":"+cfg.Port, r); err != nil {
		log.Fatalf("servidor encerrado com erro: %v", err)
	}
}

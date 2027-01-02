package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/docsift/gateway/internal/config"
	gatewayhttp "github.com/docsift/gateway/internal/http"
	"github.com/docsift/gateway/internal/http/handlers"
	"github.com/docsift/gateway/internal/queue"
	"github.com/docsift/gateway/internal/ratelimit"
	"github.com/docsift/gateway/internal/repo"
	"github.com/docsift/gateway/internal/security"
	"github.com/docsift/gateway/internal/storage"
	"github.com/redis/go-redis/v9"
)

type redisPinger struct {
	client *redis.Client
}

func (p redisPinger) Ping(ctx context.Context) error {
	return p.client.Ping(ctx).Err()
}

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, logger); err != nil {
		logger.Error("gateway.fatal", "error", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, logger *slog.Logger) error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	if cfg.JWTEphemeral {
		logger.Warn("jwt.secret_ephemeral", "message", "JWT_SECRET is not set; generated an ephemeral secret, sessions will not survive restarts")
	}
	if !cfg.OAuthConfigured() {
		logger.Warn("auth.google_oauth_unconfigured", "message", "GOOGLE_CLIENT_ID/GOOGLE_CLIENT_SECRET are not set; OAuth login returns 503")
	}

	store, err := repo.Connect(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer store.Close()

	redisOpts, err := redis.ParseURL(cfg.RedisURL)
	if err != nil {
		return errors.New("invalid REDIS_URL")
	}
	rdb := redis.NewClient(redisOpts)
	defer func() { _ = rdb.Close() }()

	pingCtx, cancelPing := context.WithTimeout(ctx, 5*time.Second)
	err = rdb.Ping(pingCtx).Err()
	cancelPing()
	if err != nil {
		return fmt.Errorf("redis ping failed: %w", err)
	}

	objectStore, err := storage.New(ctx, storage.Options{
		LocalPath: cfg.LocalStoragePath,
		R2: storage.R2Options{
			AccountID:       cfg.R2AccountID,
			AccessKeyID:     cfg.R2AccessKeyID,
			SecretAccessKey: cfg.R2SecretAccessKey,
			Bucket:          cfg.R2BucketName,
		},
	}, logger)
	if err != nil {
		return err
	}
	if err := handlers.SeedDemoSamples(ctx, objectStore); err != nil {
		return fmt.Errorf("seed demo samples: %w", err)
	}
	logger.Info("demo.samples_seeded")

	sweeper := storage.NewSweeper(objectStore, store, cfg.TTLSweepInterval, logger)
	go sweeper.Run(ctx)

	limiter := ratelimit.New(rdb)
	tokens := security.NewTokenManager(cfg.JWTSecret, cfg.AccessTokenTTL)
	provider := handlers.NewGoogleOAuth(cfg.GoogleClientID, cfg.GoogleClientSecret, cfg.GoogleRedirectURL)
	producer := queue.NewProducer(rdb)

	router := gatewayhttp.NewRouter(gatewayhttp.RouterDeps{
		Config:       &cfg,
		Logger:       logger,
		Limiter:      limiter,
		Tokens:       tokens,
		APIKeyAuth:   store,
		Auth:         handlers.NewAuth(cfg, store, tokens, provider, logger),
		APIKeys:      handlers.NewAPIKeys(store, logger),
		Sanitize:     handlers.NewSanitize(store, objectStore, producer, cfg.DefaultTTLHours, logger),
		DemoSanitize: handlers.NewDemoSanitize(store, objectStore, producer, cfg.DefaultTTLHours, logger),
		Jobs:         handlers.NewJobs(store, objectStore, rdb, logger),
		Health: &handlers.Health{
			DB:      store,
			Redis:   redisPinger{client: rdb},
			Storage: objectStore,
			Timeout: 2 * time.Second,
		},
	})

	srv := &http.Server{
		Addr:              ":" + cfg.Port,
		Handler:           router,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	serverErr := make(chan error, 1)
	go func() {
		logger.Info("gateway.listening", "addr", srv.Addr, "storage_mode", objectStore.Backend())
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			serverErr <- err
		}
	}()

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			return fmt.Errorf("http shutdown: %w", err)
		}
		logger.Info("gateway.shutdown")
		return nil
	case err := <-serverErr:
		return err
	}
}

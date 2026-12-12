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

	"github.com/notfawkes/kanima-cloud/internal/api"
	"github.com/notfawkes/kanima-cloud/internal/api/handlers"
	"github.com/notfawkes/kanima-cloud/internal/auth"
	"github.com/notfawkes/kanima-cloud/internal/config"
	"github.com/notfawkes/kanima-cloud/internal/credentials"
	"github.com/notfawkes/kanima-cloud/internal/database"
	"github.com/notfawkes/kanima-cloud/internal/devices"
	"github.com/notfawkes/kanima-cloud/internal/discovery"
	"github.com/notfawkes/kanima-cloud/internal/invitations"
	"github.com/notfawkes/kanima-cloud/internal/logger"
	"github.com/notfawkes/kanima-cloud/internal/pools"
)

func main() {
	if err := run(); err != nil {
		slog.Error("server exited with error", "error", err.Error())
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}

	log := logger.New(cfg.LogLevel)
	slog.SetDefault(log)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	db, err := database.NewPool(ctx, cfg.DatabaseURL)
	if err != nil {
		return fmt.Errorf("connect database: %w", err)
	}
	defer db.Close()

	jwksClient := auth.NewJWKSClient(cfg.SupabaseJWKSURL, nil)
	verifier := auth.NewVerifier(jwksClient, cfg.SupabaseJWTIssuer, cfg.SupabaseJWTAudience)

	deviceRepo := devices.NewPostgresRepository(db)
	deviceSvc := devices.NewService(deviceRepo)

	poolRepo := pools.NewPostgresRepository(db)
	poolSvc := pools.NewService(poolRepo, deviceSvc)

	invRepo := invitations.NewPostgresRepository(db)
	invSvc := invitations.NewService(invRepo, poolSvc, deviceSvc, cfg.JoinCodeTTL)

	credStore := credentials.NewPostgresStore(db)
	credSigner, err := credentials.NewSigner(
		cfg.SigningPrivateKey,
		cfg.AdditionalPublicKeys,
		cfg.DeviceTokenTTL,
		poolSvc,
		credStore,
	)
	if err != nil {
		return fmt.Errorf("init credential signer: %w", err)
	}

	discoveryRepo := discovery.NewPostgresRepository(db)
	discoverySvc := discovery.NewService(discoveryRepo, poolSvc, cfg.DiscoveryDefaultTTL, discovery.RelayConfig{
		Enabled:    cfg.RelayEnabled,
		PublicAddr: cfg.RelayPublicAddr,
	})
	go discoverySvc.StartCleanupLoop(ctx, 30*time.Second, log)

	rateLimiter := api.NewRateLimiter(ctx, cfg.RateLimitRequests, cfg.RateLimitWindow)
	inviteRateLimiter := api.NewRateLimiter(ctx, cfg.InviteRateLimitRequests, cfg.InviteRateLimitWindow)

	healthHandler := handlers.NewHealthHandler(db)
	deviceHandler := handlers.NewDeviceHandler(deviceSvc)
	poolHandler := handlers.NewPoolHandler(poolSvc)
	invitationHandler := handlers.NewInvitationHandler(invSvc)
	credentialHandler := handlers.NewCredentialHandler(credSigner)
	discoveryHandler := handlers.NewDiscoveryHandler(discoverySvc)

	router := api.NewRouter(api.RouterDeps{
		Config:            cfg,
		Logger:            log,
		Verifier:          verifier,
		Health:            healthHandler,
		Devices:           deviceHandler,
		Pools:             poolHandler,
		Invitations:       invitationHandler,
		Credentials:       credentialHandler,
		Discovery:         discoveryHandler,
		RateLimiter:       rateLimiter,
		InviteRateLimiter: inviteRateLimiter,
	})

	srv := &http.Server{
		Addr:              fmt.Sprintf(":%d", cfg.AppPort),
		Handler:           router,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		log.Info("kanima cloud server starting",
			"env", cfg.AppEnv,
			"port", cfg.AppPort,
		)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		log.Info("shutdown signal received")
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := srv.Shutdown(shutdownCtx); err != nil {
		return fmt.Errorf("graceful shutdown: %w", err)
	}

	log.Info("kanima cloud server stopped cleanly")
	return nil
}

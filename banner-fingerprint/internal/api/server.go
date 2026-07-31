package api

import (
	"context"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/banner-fingerprint/internal/engine"
)

// ServerOption is a functional option for configuring the Server.
type ServerOption func(*Server)

// WithReadTimeout sets the http.Server read timeout.
func WithReadTimeout(d time.Duration) ServerOption {
	return func(s *Server) {
		s.httpServer.ReadTimeout = d
	}
}

// WithWriteTimeout sets the http.Server write timeout.
func WithWriteTimeout(d time.Duration) ServerOption {
	return func(s *Server) {
		s.httpServer.WriteTimeout = d
	}
}

// Server wraps an http.Server with a fingerprint engine.
type Server struct {
	httpServer *http.Server
	engine     *engine.Engine
}

// New creates a Server listening on addr, backed by the provided engine.
func New(addr string, eng *engine.Engine, opts ...ServerOption) *Server {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /fingerprint", handleFingerprint(eng))
	mux.HandleFunc("GET /health", handleHealth(eng))

	srv := &Server{
		httpServer: &http.Server{
			Addr:         addr,
			Handler:      mux,
			ReadTimeout:  10 * time.Second,
			WriteTimeout: 30 * time.Second,
			IdleTimeout:  60 * time.Second,
		},
		engine: eng,
	}

	for _, opt := range opts {
		opt(srv)
	}

	return srv
}

// Start begins listening and blocks until a shutdown signal is received.
func (s *Server) Start() error {
	// Channel to capture server errors
	errCh := make(chan error, 1)

	go func() {
		log.Printf("server listening on %s", s.httpServer.Addr)
		if err := s.httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			errCh <- err
		}
	}()

	// Wait for shutdown signal
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGTERM, syscall.SIGINT)

	select {
	case sig := <-quit:
		log.Printf("received signal %s, shutting down gracefully", sig)
	case err := <-errCh:
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	return s.Shutdown(ctx)
}

// Shutdown gracefully shuts down the HTTP server.
func (s *Server) Shutdown(ctx context.Context) error {
	log.Println("shutting down server...")
	return s.httpServer.Shutdown(ctx)
}

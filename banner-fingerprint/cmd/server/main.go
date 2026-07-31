package main

import (
	"fmt"
	"log"
	"net/http"
	"os"

	"github.com/banner-fingerprint/internal/api"
	"github.com/banner-fingerprint/internal/engine"
)

func main() {
	rulesPath := os.Getenv("FINGERPRINT_RULES_PATH")
	if rulesPath == "" {
		rulesPath = "/app/rules/rules.yaml"
	}

	listenAddr := os.Getenv("FINGERPRINT_LISTEN")
	if listenAddr == "" {
		listenAddr = ":8080"
	}

	// Open rules file
	f, err := os.Open(rulesPath)
	if err != nil {
		log.Fatalf("failed to open rules file %q: %v", rulesPath, err)
	}

	// Create engine
	eng, err := engine.New(f)
	f.Close()
	if err != nil {
		log.Fatalf("failed to create engine: %v", err)
	}

	// Create and start server
	srv := api.New(listenAddr, eng)
	fmt.Printf("server starting on %s, rules loaded: %d\n", listenAddr, eng.RulesCount())

	if err := srv.Start(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("server error: %v", err)
	}
}

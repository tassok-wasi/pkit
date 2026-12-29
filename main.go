package main

import (
	"context"
	"embed"
	"log"
	"os"
	"path/filepath"
	"time"

	"github.com/tassok-wasi/pkit/internal/logger"
	"github.com/tassok-wasi/pkit/internal/service"
	"github.com/tassok-wasi/pkit/internal/store"
	"github.com/tassok-wasi/pkit/internal/store/sqlc"
	"github.com/wailsapp/wails/v3/pkg/application"
)

// Wails uses Go's `embed` package to embed the frontend files into the binary.
// Any files in the frontend/dist folder will be embedded into the binary and
// made available to the frontend.
//
//go:embed all:frontend/dist
var assets embed.FS

func main() {
	logger.SetLevel(logger.LevelInfo)

	home, err := os.UserHomeDir()
	if err != nil {
		log.Fatalf("failed to resolve home directory: %v", err)
	}
	dbDir := filepath.Join(home, ".pkit")
	dbPath := filepath.Join(dbDir, "pkit.db")

	if _, err := os.Stat(dbPath); os.IsNotExist(err) {
		if err := store.InitializeDB(dbDir); err != nil {
			log.Fatalf("failed to initialize database: %v", err)
		}
	} else if err != nil {
		log.Fatalf("failed to inspect database: %v", err)
	}

	conn, err := store.GetConnection(dbPath)
	if err != nil {
		log.Fatalf("database connection error: %v", err)
	}
	if err := conn.Ping(); err != nil {
		_ = conn.Close()
		log.Fatalf("cannot connect to database: %v", err)
	}

	svc := service.New(conn, sqlc.New(conn))
	svc.SetAuditContext(service.AuditSourceGUI, "")
	gui := service.NewGUIService(svc)

	lifecycleCtx, stopLifecycle := context.WithCancel(context.Background())
	defer stopLifecycle()
	go runCRLRefreshLoop(lifecycleCtx, svc)
	go service.RunAutoLockLoop(lifecycleCtx, gui, 10*time.Second)

	app := application.New(application.Options{
		Name:        "pkit",
		Description: "Local PKI management toolkit",
		Services: []application.Service{
			application.NewService(gui),
		},
		Assets: application.AssetOptions{
			Handler: application.AssetFileServerFS(assets),
		},
		Mac: application.MacOptions{
			ApplicationShouldTerminateAfterLastWindowClosed: true,
		},
	})

	app.Window.NewWithOptions(application.WebviewWindowOptions{
		Title:     "pkit",
		Width:     1280,
		Height:    800,
		MinWidth:  720,
		MinHeight: 520,
		Mac: application.MacWindow{
			InvisibleTitleBarHeight: 50,
			Backdrop:                application.MacBackdropTranslucent,
			TitleBar:                application.MacTitleBarHiddenInset,
		},
		BackgroundColour: application.NewRGB(6, 7, 15),
		URL:              "/",
	})

	if err := app.Run(); err != nil {
		_ = conn.Close()
		log.Fatal(err)
	}

	svc.LockKeystore()
	_ = conn.Close()
}

// runCRLRefreshLoop periodically regenerates expired CRLs per issuer. It only
// acts when the keystore is unlocked; errors while locked are expected and ignored.
func runCRLRefreshLoop(ctx context.Context, svc *service.Service) {
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			result, err := svc.RegenerateExpiredCRLs(ctx)
			if err != nil {
				logger.Debug("periodic CRL refresh skipped", "error", err)
				continue
			}
			if result.Succeeded > 0 || result.Failed > 0 {
				logger.Info("periodic CRL refresh completed", "regenerated", result.Succeeded, "failed", result.Failed)
			}
		}
	}
}

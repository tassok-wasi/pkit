package main

import (
	"embed"
	"log"
	"os"
	"path/filepath"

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
	svc.SetAuditContext("gui", "")
	gui := service.NewGUIService(svc)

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
		MinWidth:  960,
		MinHeight: 600,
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

	svc.LockVault()
	_ = conn.Close()
}

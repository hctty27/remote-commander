package main

import (
	"context"
	"errors"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/hctty27/remote-commander/internal/agent"
)

func main() {
	serverURL := os.Getenv("SERVER_URL")
	deviceID := os.Getenv("DEVICE_ID")
	deviceName := os.Getenv("DEVICE_NAME")
	if deviceName == "" {
		deviceName = hostname()
	}

	var token string
	if pairingToken := os.Getenv("PAIRING_TOKEN"); pairingToken != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		var err error
		token, err = agent.Pair(ctx, agent.PairConfig{
			ServerURL: serverURL, DeviceID: deviceID,
			DeviceName: deviceName, PairingToken: pairingToken,
		})
		cancel()
		if err != nil {
			log.Fatalf("device pairing failed: %v", err)
		}
		path, err := agent.SaveCredentials(agent.SavedCredentials{
			ServerURL: serverURL, DeviceID: deviceID, Token: token,
		})
		if err != nil {
			log.Fatalf("device paired but credential could not be saved: %v", err)
		}
		log.Printf("device %q paired; credentials saved to %s", deviceID, path)
	} else {
		token = os.Getenv("AGENT_TOKEN")
		if token == "" {
			saved, err := agent.LoadCredentials()
			if err != nil {
				if errors.Is(err, os.ErrNotExist) {
					log.Fatal("no saved credentials; set PAIRING_TOKEN to pair this device")
				}
				log.Fatalf("load saved credentials: %v", err)
			}
			if serverURL != "" && serverURL != saved.ServerURL {
                log.Fatal("SERVER_URL differs from saved credentials; explicitly pair the new server")
            }
            if deviceID != "" && deviceID != saved.DeviceID {
                log.Fatal("DEVICE_ID differs from saved credentials; explicitly pair the new device")
            }
            serverURL, deviceID = saved.ServerURL, saved.DeviceID
			token = saved.Token
		}
	}

	interval := 15 * time.Second
	if raw := os.Getenv("AGENT_HEARTBEAT_INTERVAL"); raw != "" {
		parsed, err := time.ParseDuration(raw)
		if err != nil {
			log.Fatalf("invalid AGENT_HEARTBEAT_INTERVAL: %v", err)
		}
		interval = parsed
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := agent.Run(ctx, agent.Config{
		ServerURL: serverURL, DeviceID: deviceID, Token: token, HeartbeatInterval: interval,
	}, log.Printf); err != nil {
		log.Fatal(err)
	}
}

func hostname() string {
	value, err := os.Hostname()
	if err != nil {
		return "unknown-device"
	}
	return value
}

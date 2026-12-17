package control

import (
	"encoding/json"
	"errors"

	"github.com/brstic/stit/internal/dsse"
)

type revocationEnvelope = dsse.Envelope

func parseDSSE(raw json.RawMessage) (*dsse.Envelope, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, errors.New("empty")
	}
	return dsse.Parse(raw)
}

package enforce

import "github.com/brstic/stit/internal/jose"

func joseUnB64(s string) ([]byte, error) { return jose.UnB64(s) }

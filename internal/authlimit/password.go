package authlimit

// NewPasswordLimiter creates the limiter shared by Console and OAuth.
func NewPasswordLimiter() *Limiter {
	return New(
		Dimension{Name: "global", Limit: 60, Burst: 30},
		Dimension{Name: "ip", Limit: 5},
		Dimension{Name: "account", Limit: 5, MaxKeyLen: 64, FoldASCII: true},
	)
}

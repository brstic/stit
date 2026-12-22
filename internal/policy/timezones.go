package policy

// A policy with a time window must mean the same wherever it is read. The
// host's time zone database may be missing (small container images, Windows),
// and then a valid policy would be refused there.
import _ "time/tzdata"

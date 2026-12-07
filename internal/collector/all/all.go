// Package all registers every collector. Import it for its side effect
// wherever collectors are looked up by name or target kind.
package all

import (
	_ "github.com/Parag08/cryptomap/internal/collector/aws"                // aws
	_ "github.com/Parag08/cryptomap/internal/collector/code"               // code.semgrep
	_ "github.com/Parag08/cryptomap/internal/collector/external/smtpprobe" // external.smtp
	_ "github.com/Parag08/cryptomap/internal/collector/external/sshprobe"  // external.ssh
	_ "github.com/Parag08/cryptomap/internal/collector/external/tlsprobe"  // external.tls
)

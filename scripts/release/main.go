// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Command release builds, packages and signs Kestiro CLI releases without
// make, so it works the same on Windows, macOS and Linux.
//
//	go run ./scripts/release all    -version 0.2.0 -key-file <path> [-out dist]
//	go run ./scripts/release finish -dir dist -key-file <path>
//	go run ./scripts/release build  -version 0.2.0 [-out dist] [-targets linux/amd64,...]
//	go run ./scripts/release keygen -out release-key.b64
//	go run ./scripts/release sign   -key-env KESTIRO_RELEASE_SIGNING_KEY -in dist/checksums.txt -out dist/checksums.txt.sig
//	go run ./scripts/release verify -pub <base64> -in dist/checksums.txt -sig dist/checksums.txt.sig
//	go run ./scripts/release stamp  -pub <base64> -in install/install.sh -out dist/install.sh
//
// "all" is what a real release uses; docs/release.md says how it is checked. Asset names:
// kestiro_<version>_<os>_<arch>.tar.gz|zip, checksums.txt, checksums.txt.sig.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
)

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "release:", err)
		var ue usageError
		if errors.As(err, &ue) {
			os.Exit(2)
		}
		os.Exit(1)
	}
}

type usageError struct{ msg string }

func (u usageError) Error() string { return u.msg }

const usage = `usage: release <command> [flags]

commands:
  all      build, package and sign a complete release (publishes nothing)
  finish   sign a release that was built with "all -unsigned"
  build    cross-compile, package and checksum every target
  keygen   create an Ed25519 release-signing key
  sign     sign checksums.txt
  verify   check a checksums.txt signature
  stamp    put the release public key into an install script`

func run(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return usageError{usage}
	}
	cmd, rest := args[0], args[1:]
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	switch cmd {
	case "all":
		return cmdAll(fs, rest, stdout)
	case "finish":
		return cmdFinish(fs, rest, stdout)
	case "build":
		return cmdBuild(fs, rest, stdout)
	case "keygen":
		return cmdKeygen(fs, rest, stdout)
	case "sign":
		return cmdSign(fs, rest, stdout)
	case "verify":
		return cmdVerify(fs, rest, stdout)
	case "stamp":
		return cmdStamp(fs, rest, stdout)
	case "-h", "--help", "help":
		fmt.Fprintln(stdout, usage)
		return nil
	}
	return usageError{"unknown command " + cmd + "\n" + usage}
}

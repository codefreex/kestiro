// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package wire

import (
	"path"
	"strings"
)

// ImageOff in the staff settings means that jobs of a kind do not run.
const ImageOff = "off"

// KestiroImage is the released Kestiro CLI as a container image. Scans, the
// benchmark and the scan of a thread run in it. A release changes it: see
// docs/reference in the main project ("Container image" workflow).
const KestiroImage = "ghcr.io/codefreex/kestiro:0.1.0@sha256:fe279957331808aaec02fb36989204765c2de4c20a0ed7c63c42f20d9618d64f"

// Images with the tools of one language, for proof tests: the official images,
// pinned, so a proof runs in the same image on every server.
const (
	imagePython = "docker.io/library/python:3.12@sha256:6a5147c10864953ec4f0bfb231392018cf6eef451f6226a1355f8009864d4a31"
	imageNode   = "docker.io/library/node:22@sha256:9e8b1147e80ab337b0f2f41bfac690fea276ca07260da6131096cee403152d63"
	imageGo     = "docker.io/library/golang:1.25@sha256:699337d620559a59b4a2bb298ad59611e535d2ee755a34cf2d2a98f37578dc80"
	imageRuby   = "docker.io/library/ruby:3.4@sha256:91a3d72825fc895c2dc4a3216a5c354e67a6989ae1d009229bb6904d25ac9bf0"
	imagePHP    = "docker.io/library/php:8.4-cli@sha256:d651ca5519da2540f5c7c90488f6e6296a8a768abe6d379a6f53b73d5c413b89"
	imageRust   = "docker.io/library/rust:1@sha256:6b610a3d7898d4531aee71ec90b7ac072f128c323e5719af8ff8a97fd1fbe663"
	imageMaven  = "docker.io/library/maven:3-eclipse-temurin-21@sha256:f730a52ec8fe6a7d1de467e7e06f5dc002691ef6c631ef6b7fb166f56b6e1ba2"
	imageGradle = "docker.io/library/gradle:8-jdk21@sha256:443da3d1fae2b4da2f4ca1e2de1d232bed1efa8180a4d6788a32ce966d38f4b9"
	imageDotnet = "mcr.microsoft.com/dotnet/sdk:8.0@sha256:1b955f179b02df4f0eb5fadedaa898cbe44d620a64aab52eec72c8e91d1355b5"
)

var programImages = map[string]string{
	"python": imagePython, "python3": imagePython, "pytest": imagePython,
	"node": imageNode, "npm": imageNode, "npx": imageNode, "yarn": imageNode, "corepack": imageNode, "pnpm": imageNode,
	"go": imageGo, "ruby": imageRuby, "bundle": imageRuby, "rake": imageRuby, "rspec": imageRuby,
	"php": imagePHP, "phpunit": imagePHP, "cargo": imageRust, "rustc": imageRust,
	"mvn": imageMaven, "mvnw": imageMaven, "java": imageMaven, "javac": imageMaven, "gradle": imageGradle, "gradlew": imageGradle,
	"dotnet": imageDotnet,
}

// DefaultImage is the image for a job when staff named none. The command of a
// proof test says which language it needs; Python is the choice for a shell
// script, because that image also has the usual command-line tools.
func DefaultImage(kind string, command []string) string {
	switch kind {
	case KindScan, KindBenchmark, KindThread:
		return KestiroImage
	case KindVerify:
		for i, a := range command {
			if i > 0 && i > 3 {
				break
			}
			// "sh -c 'npm test'" and "env X=1 pytest" name it a little later.
			for _, w := range strings.Fields(a) {
				if img := programImages[path.Base(w)]; img != "" {
					return img
				}
			}
		}
		return imagePython
	}
	return ""
}

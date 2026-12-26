// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package harden

import "strings"

// Numbers of the matching items in the CIS benchmarks, so that people who
// follow one can find an item there. Only the numbers are used: titles,
// explanations and steps in this package are Kestiro's own.
//
// Sources of the numbers: the public control lists of the ComplianceAsCode
// project (Ubuntu, Debian, AlmaLinux), of NIST's macOS Security Compliance
// Project and of the ansible-lockdown project (Windows).

const (
	benchUbuntu = "CIS Ubuntu Linux 24.04 LTS v1.0.0"
	benchDebian = "CIS Debian Linux 12 v1.1.0"
	benchRHEL   = "CIS AlmaLinux OS 9 v2.0.0"
	benchWin11  = "CIS Microsoft Windows 11 Enterprise v3.0.0"
	benchWinSrv = "CIS Microsoft Windows Server 2022 v4.0.0"
	benchMac    = "CIS Apple macOS 15 Sequoia"
)

// cisItems maps an item id to its numbers. Linux: Debian and Ubuntu first
// (both benchmarks use the same numbers), then the Red Hat family. Windows:
// Windows 11 first, then Server 2022. An empty text means no matching item.
var cisItems = map[string][2]string{
	IDSSHRootLogin:           {"5.1.20", "5.1.20"},
	IDAutoUpdates:            {"1.2.2.1", "1.2.2.1"},
	IDFirewall:               {"4.2.3", "4.2.1"},
	idSSHEmptyPasswords:      {"5.1.19", "5.1.19"},
	idSSHHostBased:           {"5.1.10 5.1.11", "5.1.12 5.1.13"},
	idSSHMaxTries:            {"5.1.16", "5.1.16"},
	idSSHGrace:               {"5.1.13", "5.1.14"},
	idSSHIdle:                {"5.1.7", "5.1.9"},
	idSSHForwarding:          {"5.1.8", "5.1.10"},
	idSSHUserEnv:             {"5.1.21", "5.1.21"},
	idSSHCrypto:              {"5.1.6 5.1.12 5.1.15", "5.1.4 5.1.5 5.1.6"},
	idSSHFiles:               {"5.1.1 5.1.2", "5.1.1 5.1.2"},
	idExtraRoot:              {"5.4.2.1", "5.4.2.1"},
	idEmptyPasswords:         {"7.2.2", "7.2.2"},
	idPasswordHashing:        {"5.4.1.4", "5.4.1.4"},
	idSudoNoPassword:         {"5.2.4", ""},
	idSudoPty:                {"5.2.2", "5.2.2"},
	idAccountFiles:           {"7.1.1 7.1.3 7.1.5 7.1.7", "7.1.1 7.1.3 7.1.5 7.1.7"},
	idCronFiles:              {"2.4.1.2 2.4.1.3 2.4.1.4 2.4.1.5 2.4.1.6 2.4.1.7", "2.4.1.2 2.4.1.3 2.4.1.4 2.4.1.5 2.4.1.6 2.4.1.7"},
	idWorldWritable:          {"7.1.11", "7.1.11"},
	idTmpSticky:              {"7.1.11", "7.1.11"},
	idOldServices:            {"2.1.6 2.1.10 2.1.16", "2.1.7 2.1.10 2.1.15 2.1.16"},
	idOpenPorts:              {"4.2.6", "4.2.1"},
	idPendingUpdates:         {"1.2.2.1", "1.2.2.1"},
	idMandatoryAccess:        {"1.3.1.1 1.3.1.3", "1.3.1.4 1.3.1.5"},
	idCryptoPolicy:           {"", "1.6.1"},
	idTimeSync:               {"2.3.2.2 2.3.3.3", "2.3.2"},
	idAuditLog:               {"6.2.1.2", "6.3.1.4"},
	"linux.kernel_memory":    {"1.5.1", "1.5.1"},
	"linux.kernel_trace":     {"1.5.2", "1.5.2"},
	"linux.kernel_dumps":     {"1.5.3", ""},
	"linux.net_syncookies":   {"3.3.10", "3.3.10"},
	"linux.net_redirects":    {"3.3.2 3.3.5", "3.3.2 3.3.5"},
	"linux.net_source_route": {"3.3.8", "3.3.8"},
	"linux.net_spoofing":     {"3.3.7", "3.3.7"},
	"linux.net_broadcast":    {"3.3.3 3.3.4", "3.3.3 3.3.4"},

	"windows.firewall":          {"9.1.1 9.2.1 9.3.1", "9.1.1 9.2.1 9.3.1"},
	"windows.defender_realtime": {"18.10.42.10.2", "18.10.43.10.3"},
	"windows.smb1":              {"18.4.3 18.4.4", "18.4.2 18.4.3"},
	"windows.rdp_nla":           {"18.10.56.3.9.4", "18.10.57.3.9.4"},
	idWinSMBSigning:             {"2.3.8.1 2.3.9.2", "2.3.8.1 2.3.9.2"},
	idWinSMBGuest:               {"18.6.8.1", "18.6.8.1"},
	idWinLSA:                    {"18.9.26.2", "18.9.26.2"},
	idWinWDigest:                {"18.4.8", "18.4.7"},
	idWinLLMNR:                  {"18.6.4.3", "18.6.4.4"},
	idWinNTLM:                   {"2.3.11.7", "2.3.11.7"},
	idWinAnonymous:              {"2.3.10.2 2.3.10.3", "2.3.10.2 2.3.10.3"},
	idWinUAC:                    {"2.3.17.2 2.3.17.6", "2.3.17.2 2.3.17.6"},
	idWinGuest:                  {"2.3.1.2", "2.3.1.1"},
	idWinBlankPasswords:         {"2.3.1.3", "2.3.1.2"},
	idWinLockout:                {"1.2.2", "1.2.2"},
	idWinAutorun:                {"18.10.7.2 18.10.7.3", "18.10.8.2 18.10.8.3"},
	idWinScriptLog:              {"18.10.86.1", "18.10.87.1"},
	idWinUpdates:                {"18.10.92.2.1", "18.10.93.2.1"},
	idWinRM:                     {"18.10.88.2.1 18.10.88.2.3", "18.10.89.2.1 18.10.89.2.3"},
	idWinRemoteRegistry:         {"5.24", ""},
	idWinSpooler:                {"18.7.1", "18.7.1"},

	"macos.filevault":  {"2.6.6"},
	"macos.firewall":   {"2.2.1"},
	"macos.gatekeeper": {"2.6.5"},
	idMacStealth:       {"2.2.2"},
	idMacSIP:           {"5.1.2"},
	idMacUpdates:       {"1.2 1.3 1.4 1.6"},
	idMacGuest:         {"2.13.1"},
	idMacAutoLogin:     {"2.13.3"},
	idMacScreenLock:    {"2.11.1 2.11.2"},
	idMacRemoteLogin:   {"2.3.3.4"},
	idMacSharing:       {"2.3.3.1 2.3.3.2"},
	idMacRemoteEvents:  {"2.3.3.6"},
}

// linuxBenchmark picks the benchmark of a distribution family, or "" when
// none matches.
func linuxBenchmark(sys System) (bench string, col int) {
	switch distroFamily(sys) {
	case "debian":
		if osRelease(sys)["id"] == "ubuntu" {
			return benchUbuntu, 0
		}
		return benchDebian, 0
	case "rhel":
		return benchRHEL, 1
	}
	return "", 0
}

func refer(cs []Check, bench string, col int) {
	if bench == "" {
		return
	}
	for i := range cs {
		for _, n := range strings.Fields(cisItems[cs[i].ID][col]) {
			cs[i].References = append(cs[i].References, Reference{Benchmark: bench, Item: n})
		}
	}
}

// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package wire is the JSON contract between the Kestiro worker (kestiro
// worker) and Kestiro Cloud's worker API (/api/v1/workers/...). Both sides
// import it, so the two cannot drift apart.
//
// Credentials:
//   - The enroll token (one time) is exchanged for a worker token.
//   - The worker token (header Kestiro-Worker-Token) can enroll, send
//     heartbeats and claim jobs. It can never read an organization's data.
//   - Each claimed job comes with a job token (header Kestiro-Job-Token)
//     that works only for that one job of one organization, only until the
//     job's deadline, and only on /api/v1/workers/jobs/{jobID}/... .
package wire

import (
	"encoding/json"
	"time"
)

// Headers.
const (
	HeaderWorkerToken = "Kestiro-Worker-Token"
	HeaderJobToken    = "Kestiro-Job-Token"
)

// Token prefixes (secret scanners can recognise leaked values).
const (
	PrefixEnroll = "kwe_"
	PrefixWorker = "kwt_"
	PrefixJob    = "khj_"
)

// Job kinds.
const (
	KindVerify    = "verify"
	KindScan      = "scan"
	KindBenchmark = "benchmark"
	// KindThread is one answer in a thread that runs on Kestiro's servers.
	KindThread = "thread"
)

// Isolation levels (same numbers as sandbox.Level).
const (
	IsolationContainer  = 1
	IsolationUserKernel = 2
	IsolationMicroVM    = 3
)

// MarkerPlaceholder is replaced in a proof test with a fresh one-time marker
// for each run, so the project's own code cannot fake a reproduction.
const MarkerPlaceholder = "{{KESTIRO_MARKER}}"

// Runner is one sandbox backend on the worker.
type Runner struct {
	Name      string `json:"name"`
	Isolation int    `json:"isolation"`
	Available bool   `json:"available"`
	Reason    string `json:"reason,omitempty"`
}

// BestIsolation is the strongest available runner's level (0 if none).
func BestIsolation(rs []Runner) int {
	best := 0
	for _, r := range rs {
		if r.Available && r.Isolation > best {
			best = r.Isolation
		}
	}
	return best
}

// EnrollRequest exchanges the enroll token for a worker token.
type EnrollRequest struct {
	Token   string   `json:"token"`
	Name    string   `json:"name"`
	Version string   `json:"version"`
	OS      string   `json:"os"`
	Arch    string   `json:"arch"`
	Runners []Runner `json:"runners"`
}

// EnrollResponse carries the worker token (shown once).
type EnrollResponse struct {
	WorkerToken      string `json:"worker_token"`
	HostID           string `json:"host_id"`
	HostName         string `json:"host_name"`
	HeartbeatSeconds int    `json:"heartbeat_seconds"`
}

// HeartbeatRequest reports the worker's state.
type HeartbeatRequest struct {
	Version string   `json:"version"`
	Running []string `json:"running"`
	Runners []Runner `json:"runners"`
}

// HeartbeatResponse says how the host stands.
type HeartbeatResponse struct {
	HeartbeatSeconds int `json:"heartbeat_seconds"`
	// Status is "pending" (connected, waiting for staff approval) or "active".
	Status string `json:"status"`
	// MaxJobs is the host's capacity set by staff.
	MaxJobs int `json:"max_jobs"`
}

// ClaimRequest asks for one job.
type ClaimRequest struct {
	Runners []Runner `json:"runners"`
}

// ClaimResponse has a job, or none (HTTP 204).
type ClaimResponse struct {
	Job            Job       `json:"job"`
	JobToken       string    `json:"job_token"`
	TokenExpiresAt time.Time `json:"token_expires_at"`
}

// Repo is the repository a job clones (outside the sandbox, over HTTPS).
type Repo struct {
	URL string `json:"url"`
	Ref string `json:"ref,omitempty"`
	// NeedsToken: fetch the customer's one-job token with Start.
	NeedsToken bool `json:"needs_token"`
	// ProofPath and ProofSHA256: the ownership file the clone must contain
	// (SHA-256 of its trimmed content). The job stops if it does not match.
	ProofPath   string `json:"proof_path"`
	ProofSHA256 string `json:"proof_sha256"`
}

// ProofTest is what a verify job runs to reproduce a finding.
type ProofTest struct {
	// Path of the test file inside the repository.
	Path string `json:"path"`
	// Content contains MarkerPlaceholder where the test prints the marker.
	Content string `json:"content"`
	// Command runs the test (no shell).
	Command []string `json:"command"`
}

// FindingRef describes the finding a verify job checks.
type FindingRef struct {
	ID     string `json:"id"`
	Title  string `json:"title"`
	RuleID string `json:"rule_id,omitempty"`
	File   string `json:"file,omitempty"`
	Line   int    `json:"line,omitempty"`
}

// Job is one unit of work. Everything the sandbox gets is in here; nothing
// from the worker host (no credentials, no caches) is added.
type Job struct {
	ID      string `json:"id"`
	Kind    string `json:"kind"`
	Attempt int    `json:"attempt"`
	// Purpose is the sandbox purpose ("verify"): always untrusted.
	Purpose           string      `json:"purpose"`
	RequiredIsolation int         `json:"required_isolation"`
	Image             string      `json:"image"`
	Command           []string    `json:"command,omitempty"`
	Repo              *Repo       `json:"repo,omitempty"`
	Proof             *ProofTest  `json:"proof,omitempty"`
	Finding           *FindingRef `json:"finding,omitempty"`
	CloneHosts        []string    `json:"clone_hosts,omitempty"`
	// Thread is what a thread job answers.
	Thread *ThreadTask `json:"thread,omitempty"`
	// Egress is empty: the sandbox has no network.
	Egress []string `json:"egress,omitempty"`
	// InstallPackages asks for the project's packages to be installed in a
	// container of their own first, from public package registries only. The
	// proof itself still has no network, and nothing is kept for other jobs.
	InstallPackages  bool      `json:"install_packages,omitempty"`
	TimeoutSeconds   int       `json:"timeout_seconds"`
	OutputLimitBytes int       `json:"output_limit_bytes"`
	DeadlineAt       time.Time `json:"deadline_at"`
}

// StartRequest moves a claimed job to running and registers the job's
// one-time evidence signing key (base64 Ed25519 public key).
type StartRequest struct {
	PublicKey string `json:"public_key"`
}

// StartResponse may carry the customer's repository token (only here,
// only once per attempt). It is used for the clone and never enters the
// sandbox.
type StartResponse struct {
	CloneToken string `json:"clone_token,omitempty"`
}

// StatusResponse tells a worker whether to keep going.
type StatusResponse struct {
	State      string    `json:"state"`
	Cancel     bool      `json:"cancel"`
	Reason     string    `json:"reason,omitempty"`
	DeadlineAt time.Time `json:"deadline_at"`
}

// LogLine is one line of output.
type LogLine struct {
	Stream string `json:"stream"` // stdout, stderr, worker
	Text   string `json:"text"`
}

// LogsRequest appends output to the job's log.
type LogsRequest struct {
	Lines []LogLine `json:"lines"`
}

// SandboxInfo records where the job ran.
type SandboxInfo struct {
	Runner     string `json:"runner"`
	Isolation  int    `json:"isolation"`
	Image      string `json:"image,omitempty"`
	ExitCode   int    `json:"exit_code"`
	TimedOut   bool   `json:"timed_out"`
	Truncated  bool   `json:"truncated"`
	Network    string `json:"network"`
	DurationMS int64  `json:"duration_ms"`
	// Packages says how the project's packages were installed, if they were.
	Packages *PackagesInfo `json:"packages,omitempty"`
}

// PackagesInfo is the package step of a verify job.
type PackagesInfo struct {
	BaseImage  string   `json:"base_image"`
	Registries []string `json:"registries,omitempty"`
	Bytes      int64    `json:"downloaded_bytes,omitempty"`
	Seconds    float64  `json:"seconds,omitempty"`
	// Isolation is what the packages were installed in. For a job in a
	// virtual machine that is still a container.
	Isolation string `json:"isolation,omitempty"`
}

// Finding is one result of a scan job. A scan never claims a proof: Cloud
// stores these as Likely at most.
type Finding struct {
	Title       string `json:"title"`
	Severity    string `json:"severity"`
	Kind        string `json:"kind,omitempty"`
	RuleID      string `json:"rule_id,omitempty"`
	CWE         string `json:"cwe,omitempty"`
	Fingerprint string `json:"fingerprint"`
	Description string `json:"description,omitempty"`
	File        string `json:"file,omitempty"`
	StartLine   int    `json:"start_line,omitempty"`
	EndLine     int    `json:"end_line,omitempty"`
	Label       string `json:"label,omitempty"`
}

// Outcomes.
const (
	OutcomeReproduced    = "reproduced"
	OutcomeNotReproduced = "not_reproduced"
	OutcomeFindings      = "findings"
	OutcomeCompleted     = "completed"
	OutcomeAnswered      = "answered"
	OutcomeCancelled     = "cancelled"
	OutcomeTimedOut      = "timed_out"
	OutcomeNotVerified   = "repository_not_verified"
	OutcomeError         = "error"
)

// ResultRequest ends a job.
type ResultRequest struct {
	// Status is "done" or "failed".
	Status   string          `json:"status"`
	Outcome  string          `json:"outcome"`
	Error    string          `json:"error,omitempty"`
	Commit   string          `json:"commit,omitempty"`
	Sandbox  *SandboxInfo    `json:"sandbox,omitempty"`
	Findings []Finding       `json:"findings,omitempty"`
	Summary  json.RawMessage `json:"summary,omitempty"`
	// Thread is the answer of a thread job.
	Thread *ThreadResult `json:"thread,omitempty"`
	// Evidence is the signed bundle of a reproduction: file name -> bytes.
	Evidence map[string][]byte `json:"evidence,omitempty"`
	// Misuse is what the worker saw when a job used the server for
	// something else (Misuse...). A person looks at it.
	Misuse string `json:"misuse,omitempty"`
}

// What a worker reports as misuse of a hosted server.
const (
	MisuseMining  = "mining"   // a mining program ran; the job was stopped
	MisuseHighCPU = "high_cpu" // ten minutes at the processor limit; the job went on
)

// Evidence file names written by the worker for a verify job.
const (
	EvidenceResult  = "result.json"
	EvidenceSandbox = "sandbox.json"
	EvidenceStdout  = "stdout.txt"
	EvidenceStderr  = "stderr.txt"
	EvidenceTest    = "proof-test.txt"
	// EvidenceSecondRun is what the second run printed (SecondRun).
	EvidenceSecondRun = "second-run.txt"
)

// VerifyResult is result.json in a verify job's evidence.
type VerifyResult struct {
	JobID     string `json:"job_id"`
	FindingID string `json:"finding_id"`
	Outcome   string `json:"outcome"`
	Marker    string `json:"marker"`
	ExitCode  int    `json:"exit_code"`
	Commit    string `json:"commit,omitempty"`
	// Control is the second run, in which the program ends just before the
	// reported line. It is left out when the finding names no line of code.
	Control *SecondRun `json:"control,omitempty"`
}

// SecondRun says whether the proof goes through the reported line. A proof is
// only sent as reproduced when Reached is true and StillShown is not.
type SecondRun struct {
	File       string `json:"file"`
	Line       int    `json:"line"`
	StopLine   int    `json:"stop_line,omitempty"`
	StillShown bool   `json:"still_shown"`
	Reached    bool   `json:"reached"`
	ExitCode   int    `json:"exit_code"`
}

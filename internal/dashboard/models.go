package dashboard

import (
	"html/template"
	"time"

	"luminate/internal/store"
)

type Snapshot struct {
	Users            []userRow
	UsersWithTraffic int
	GeneratedAt      string
	Stats            Stats
	Findings         []FindingRow
	Requests         []RequestRow
	Sessions         []SessionRow
	RuleRows         []RuleRow
	RecentFindings   []FindingRow
	RecentRequests   []RequestRow
	RecentSessions   []SessionRow
	Providers        []string
	Rules            []string
	Errors           []string
	SeverityBars     []Bar
	ActionBars       []Bar
	ProviderBars     []Bar
	TopRules         []Bar
	ConfidenceBars   []Bar
	CategoryBars     []Bar
	NoisyRules       []NoiseRow
	Timeline         []Bar
}

type Stats struct {
	TotalFindings     int    `json:"total_findings"`
	Critical          int    `json:"critical"`
	High              int    `json:"high"`
	Medium            int    `json:"medium"`
	Low               int    `json:"low"`
	Warn              int    `json:"warn"`
	Info              int    `json:"info"`
	HighConfidence    int    `json:"high_confidence"`
	MediumConfidence  int    `json:"medium_confidence"`
	LowConfidence     int    `json:"low_confidence"`
	BlockFindings     int    `json:"block_findings"`
	TotalRequests     int    `json:"total_requests"`
	TotalSessions     int    `json:"total_sessions"`
	BlockedRequests   int    `json:"blocked_requests"`
	RequestsWithHit   int    `json:"requests_with_findings"`
	TotalBytes        int    `json:"total_bytes"`
	TotalBytesText    string `json:"total_bytes_text"`
	FindingRate       int    `json:"finding_rate"`
	BlockRate         int    `json:"block_rate"`
	UniqueSignals     int    `json:"unique_signals"`
	RepeatedFindings  int    `json:"repeated_findings"`
	RepeatRate        int    `json:"repeat_rate"`
	ReviewCandidates  int    `json:"review_candidates"`
	CandidateRate     int    `json:"candidate_rate"`
	ReviewedFindings  int    `json:"reviewed_findings"`
	ConfirmedFindings int    `json:"confirmed_findings"`
	FalsePositives    int    `json:"false_positives"`
	FalsePositiveRate int    `json:"false_positive_rate"`
	ReviewCoverage    int    `json:"review_coverage"`
	LearnedSignals    int    `json:"learned_signals"`
}

type FindingRow struct {
	store.Attribution
	Provider               string
	ID                     string
	RuleID                 string
	RuleName               string
	Severity               string
	EffectiveSeverity      string
	Action                 string
	Snippet                string
	EvidenceBefore         string
	EvidenceMatch          string
	EvidenceAfter          string
	EvidenceStart          int
	EvidenceEnd            int
	EvidenceTruncated      bool
	Source                 string
	Flow                   string
	Endpoint               string
	RequestID              string
	RequestURL             string
	RequestLinked          bool
	CreatedAt              string
	DisplayTime            string
	ShortSnippet           string
	ShortSource            string
	SeverityClass          string
	EffectiveSeverityClass string
	ActionClass            string
	Confidence             string
	ConfidenceClass        string
	Category               string
	Reason                 string
	Fingerprint            string
	ActivityPath           string
	ActivityRole           string
	ActivityKind           string
	ActivityTool           string
	HasEvidence            bool
	ReviewStatus           string
	ReviewedAt             string
	ReviewedBy             string
	SortTime               time.Time
}

type RequestRow struct {
	store.Attribution
	Sequence              uint64
	Provider              string
	ID                    string
	Source                string
	TransactionID         string
	SessionID             string
	SessionURL            string
	ParentResponseID      string
	ResponseID            string
	Direction             string
	Endpoint              string
	Model                 string
	ContentType           string
	Format                string
	Streamed              bool
	InspectionTruncated   bool
	DataSize              int
	DataSizeText          string
	DataPreview           string
	Truncated             bool
	FindingCount          int
	StoredFindingCount    int
	DuplicateFindingCount int
	Blocked               bool
	CreatedAt             string
	DisplayTime           string
	ShortPreview          string
	ShortSource           string
	StatusClass           string
	SortTime              time.Time
	Findings              []FindingRow
}

type TransactionRow struct {
	ID           string
	Model        string
	DisplayTime  string
	FindingCount int
	Blocked      bool
	StatusClass  string
	DataSizeText string
	Inspections  []RequestRow
	Findings     []FindingRow
	SortTime     time.Time
}

type SessionRow struct {
	store.Attribution
	Provider          string
	ID                string
	URL               string
	TraceURL          string
	Model             string
	DisplayTime       string
	TransactionCount  int
	InspectionCount   int
	FindingCount      int
	Blocked           bool
	StatusClass       string
	DataSize          int
	DataSizeText      string
	ShortPreview      string
	HasRequestPreview bool
	Inspections       []RequestRow
	Transactions      []TransactionRow
	Findings          []FindingRow
	SortTime          time.Time
}

type RuleRow struct {
	Provider         string
	ID               string
	Name             string
	Pattern          string
	Severity         string
	Action           string
	Description      string
	Enabled          bool
	Builtin          bool
	CreatedAt        string
	DisplayTime      string
	ShortPattern     string
	ShortDescription string
	SeverityClass    string
	ActionClass      string
	Kind             string
	EnabledMixed     bool
	SeverityMixed    bool
	ActionMixed      bool
	ProviderCount    int
	ApplyAll         bool
}

type Bar struct {
	Label         string
	Count         int
	Percent       int
	Class         string
	URL           string
	Share         float64
	ShareText     string
	DashRemainder float64
	Offset        float64
	ChartClass    string
}

type NoiseRow struct {
	RuleName         string
	Total            int
	UniqueSignals    int
	Repeated         int
	RepeatRate       int
	ReviewCandidates int
	CandidateRate    int
	URL              string
}

type Filters struct {
	Severity   string
	Action     string
	Provider   string
	Rule       string
	Confidence string
	Category   string
	Review     string
	Query      string
	Blocked    string
}

type pageData struct {
	Users           []userRow
	TokenCounts     map[string]int
	TokenFilter     string
	Admin           bool
	Tokens          []store.GatewayToken
	NewToken        string
	TokenOwner      string
	Username        string
	Title           string
	Active          string
	Snap            Snapshot
	Filters         Filters
	Findings        []FindingRow
	Finding         *FindingRow
	Requests        []RequestRow
	Request         *RequestRow
	Sessions        []SessionRow
	Session         *SessionRow
	Trace           TraceRow
	RelatedFindings []FindingRow
	RuleRows        []RuleRow
	RuleRow         *RuleRow
	ActiveFindingID string
	ActiveFinding   *FindingRow
	EvidenceHTML    template.HTML
	PreviewHTML     template.HTML
	Providers       []string
	Rules           []string
	CSRFToken       string
	FormError       string
	TestResult      *RuleTestResult
	RuleDraft       RuleDraft
	ReturnTo        string
}

type RuleTestResult struct {
	Input      string
	Count      int
	Error      string
	Matches    []string
	ResultHTML template.HTML
}

type RuleDraft struct {
	Provider    string
	Name        string
	Pattern     string
	Severity    string
	Action      string
	Description string
	Enabled     string
	TestInput   string
}

type RuleAuditEntry struct {
	ID        string     `json:"id"`
	Action    string     `json:"action"`
	Actor     string     `json:"actor"`
	Provider  string     `json:"provider"`
	RuleID    string     `json:"rule_id"`
	RuleName  string     `json:"rule_name"`
	Before    store.Rule `json:"before,omitempty"`
	After     store.Rule `json:"after,omitempty"`
	CreatedAt string     `json:"created_at"`
}

type FindingReview = store.FindingReview

package dashboard

import (
	"crypto/sha256"
	_ "embed"
	"fmt"
)

//go:embed assets/dashboard.js
var dashboardScript string

//go:embed templates/dashboard.html
var pageTemplates string

//go:embed templates/login.html
var loginTemplate string

// dashboardScriptVersion busts the browser cache set by handleDashboardScript
// whenever dashboardScript's content changes, so a deployed fix to the script
// takes effect immediately instead of waiting out every open browser's
// existing max-age=3600 cache of the old file.
var dashboardScriptVersion = fmt.Sprintf("%x", sha256.Sum256([]byte(dashboardScript)))[:12]

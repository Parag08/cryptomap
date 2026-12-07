package web

import "time"

// NavItem is one entry of the sidebar.
type NavItem struct {
	Path  string
	Label string
}

// Page is one dashboard page. Until its feature is built, a page shows only
// its empty state.
type Page struct {
	NavItem
	Empty      string // one sentence shown while there is nothing to list
	ActionPath string // where the empty state sends the user; "" for none
	Action     string
}

// Pages lists the dashboard pages in sidebar order (DESIGN.md, Layout).
func Pages() []Page {
	const sources = "/sources"
	return []Page{
		{NavItem{"/", "Overview"}, "No scans yet. Your readiness score and top priorities appear here after the first scan.", sources, "Add a domain to start"},
		{NavItem{"/findings", "Findings"}, "No findings yet. They are listed here, highest risk first, after the first scan.", sources, "Add a domain to start"},
		{NavItem{"/assets", "Assets"}, "No assets yet. Endpoints, certificates and keys appear here once a scan finds them.", sources, "Add a domain to start"},
		{NavItem{"/roadmap", "Roadmap"}, "Nothing to plan yet. Findings are grouped here into Now, Next and Blocked.", sources, "Add a domain to start"},
		{NavItem{sources, "Sources"}, "No sources yet. Domains, AWS accounts and GitHub organizations you connect are listed here.", "", ""},
		{NavItem{"/exports", "Exports"}, "Nothing to export yet. CBOM, JSON and CSV downloads appear here after the first scan.", sources, "Add a domain to start"},
		{NavItem{"/settings", "Settings"}, "No settings yet. API tokens for the command line and CI are managed here.", "", ""},
	}
}

// LoginView is the data of the sign-in page.
type LoginView struct {
	CSRFField string
	CSRFToken string
	Email     string // typed email, shown again after a failure
	Error     string // "" on first view
}

// ShellView is the data of the frame around every dashboard page.
type ShellView struct {
	CSRFField string
	CSRFToken string
	OrgName   string
	UserEmail string
	Pages     []Page
	Current   Page
	Title     string     // heading of a detail page; "" uses the page's label
	LastScan  *time.Time // when the latest scan was queued; nil before the first
}

// Heading is the page's h1 and document title.
func (v ShellView) Heading() string {
	if v.Title != "" {
		return v.Title
	}
	return v.Current.Label
}

// PageAt returns the dashboard page served at path.
func PageAt(path string) Page {
	for _, p := range Pages() {
		if p.Path == path {
			return p
		}
	}
	return Page{}
}

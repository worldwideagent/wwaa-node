package wwap

import "sync"

func regEntries(name string) []map[string]any {
	var out []map[string]any
	for _, e := range mustData("registries/" + name + ".json")["entries"].([]any) {
		out = append(out, e.(map[string]any))
	}
	return out
}

type recordType struct {
	version int64
	purpose string // "" means that only the identity keys may sign
}

type frameOp struct {
	name    string
	maxBody int64
	status  string
}

type suiteInfo struct{ pk, sig int }

type registries struct {
	records                   map[string]recordType
	assets                    map[string]int64
	frames                    map[byte]frameOp
	suites                    map[string]suiteInfo
	refunds, uses, roles      map[string]bool
	kinds, outcomes, bindings map[string]bool
	events, relations         map[string]bool
	rails                     map[string]string // rail -> record_keeper column
	errors                    map[string]int64
}

func nameSet(file, member string) map[string]bool {
	m := map[string]bool{}
	for _, e := range regEntries(file) {
		m[e[member].(string)] = true
	}
	return m
}

var reg = sync.OnceValue(func() *registries {
	r := &registries{records: map[string]recordType{}, assets: map[string]int64{}, frames: map[byte]frameOp{}, suites: map[string]suiteInfo{},
		rails: map[string]string{}, errors: map[string]int64{}}
	for _, e := range regEntries("record-types") {
		p, _ := e["purpose"].(string)
		r.records[e["name"].(string)] = recordType{e["version"].(int64), p}
	}
	for _, e := range regEntries("assets") {
		r.assets[e["asset_id"].(string)] = e["exponent"].(int64)
	}
	for _, e := range regEntries("frame-operations") {
		r.frames[byte(e["code"].(int64))] = frameOp{e["name"].(string), e["max_body"].(int64), e["status"].(string)}
	}
	for _, e := range regEntries("suites") {
		r.suites[e["name"].(string)] = suiteInfo{int(e["public_key"].(int64)), int(e["signature"].(int64))}
	}
	for _, e := range regEntries("rails") {
		r.rails[e["name"].(string)] = e["record_keeper"].(string)
	}
	for _, e := range regEntries("errors") {
		r.errors[e["code"].(string)] = e["http"].(int64)
	}
	r.refunds, r.uses, r.roles = nameSet("refund-rules", "name"), nameSet("uses", "name"), nameSet("payee-roles", "name")
	r.kinds, r.outcomes, r.bindings = nameSet("service-kinds", "name"), nameSet("outcomes", "code"), nameSet("bindings", "name")
	r.events, r.relations = nameSet("events", "name"), nameSet("relations", "name")
	return r
})

// RegistryAssets is the pinned copy of the asset registry, for a check that has
// no manifest beside it.
func RegistryAssets() map[string]int64 { return reg().assets }

// RegistryDigest identifies a copy of a registry, WIR-048.
func RegistryDigest(name string) (string, error) {
	b, err := dataFS.ReadFile("data/registries/" + name + ".json")
	if err != nil {
		return "", err
	}
	return RawDigest(b), nil
}

// KnownType tells whether the registry of record types has a name.
func KnownType(name string) bool { _, ok := reg().records[name]; return ok }

// ErrorStatus is the HTTP status of a registered error code.
func ErrorStatus(code string) (int64, bool) { n, ok := reg().errors[code]; return n, ok }

var reportClasses = sync.OnceValue(func() map[string]bool { return nameSet("report-classes", "name") })

// ReportClass accepts a registry name or a URI (MSH-067, MSH-070).
func ReportClass(name string) bool { return reportClasses()[name] || isURIName(name) }
